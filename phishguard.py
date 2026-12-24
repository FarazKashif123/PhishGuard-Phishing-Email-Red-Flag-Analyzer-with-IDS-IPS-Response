#!/usr/bin/env python3
"""
PhishGuard - Phishing Email Red-Flag Analyzer (with IDS/IPS response)
Information Security Lab (SE3711) - Mini Project

Pipeline follows the DIKW framework:
  DATA        raw .eml file (bytes + SHA-256)
  INFORMATION parsed headers, links, attachments
  KNOWLEDGE   red flags, each scored and mapped to the CIA triad
  WISDOM      verdict + action (alert, quarantine, block, awareness report)

Run only on your own lab machine with emails you created yourself.
Standard library only (Python 3.8+). ClamAV is used if installed.
"""

import argparse
import datetime as dt
import email
import hashlib
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from email import policy
from html import escape
from html.parser import HTMLParser
from urllib.parse import urlparse

BASE = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(BASE, "config.json")
QUARANTINE = os.path.join(BASE, "quarantine")
REPORTS = os.path.join(BASE, "reports")
LOGS = os.path.join(BASE, "logs")
AUDIT_LOG = os.path.join(LOGS, "audit.log")
BLOCKLIST = os.path.join(LOGS, "blocklist.json")
HOSTS_FILE = "/etc/hosts"
HOSTS_MARK = "# phishguard-block"

# Built-in malware signatures (used alongside ClamAV).
# The EICAR test file is a harmless industry-standard string that every
# antivirus detects; we use it to test malware detection safely.
SIG_HASHES = {
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f": "EICAR-Test-File",
}
SIG_STRINGS = {
    b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE": "EICAR-Test-File (string match)",
}


# --------------------------------------------------------------- terminal
class C:
    on = sys.stdout.isatty()
    R = "\033[91m" if on else ""
    G = "\033[92m" if on else ""
    Y = "\033[93m" if on else ""
    B = "\033[94m" if on else ""
    M = "\033[95m" if on else ""
    CY = "\033[96m" if on else ""
    BOLD = "\033[1m" if on else ""
    END = "\033[0m" if on else ""


def banner():
    print(f"""{C.CY}{C.BOLD}
  ____  _     _     _      ____                     _
 |  _ \\| |__ (_)___| |__  / ___|_   _  __ _ _ __ __| |
 | |_) | '_ \\| / __| '_ \\| |  _| | | |/ _` | '__/ _` |
 |  __/| | | | \\__ \\ | | | |_| | |_| | (_| | | | (_| |
 |_|   |_| |_|_|___/_| |_|\\____|\\__,_|\\__,_|_|  \\__,_|
{C.END}{C.CY}   Phishing Email Red-Flag Analyzer  |  IS Lab Mini Project{C.END}
""")


def load_config():
    with open(CONFIG_PATH) as f:
        return json.load(f)


def sha256_bytes(b):
    return hashlib.sha256(b).hexdigest()


def now():
    return dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def is_root():
    return hasattr(os, "geteuid") and os.geteuid() == 0


# --------------------------------------------------------- audit log (CIA)
def audit(event, **details):
    """Append-only, hash-chained audit log.
    Each entry stores the SHA-256 of the previous entry, so editing or
    deleting any line breaks the chain (Integrity). File is chmod 600
    (Confidentiality)."""
    os.makedirs(LOGS, exist_ok=True)
    prev = "0" * 64
    if os.path.exists(AUDIT_LOG):
        with open(AUDIT_LOG) as f:
            lines = [l for l in f.read().splitlines() if l.strip()]
        if lines:
            prev = json.loads(lines[-1])["hash"]
    entry = {"time": now(), "event": event, "details": details, "prev": prev}
    body = json.dumps(entry, sort_keys=True)
    entry["hash"] = sha256_bytes(body.encode())
    with open(AUDIT_LOG, "a") as f:
        f.write(json.dumps(entry, sort_keys=True) + "\n")
    os.chmod(AUDIT_LOG, 0o600)


def verify_log():
    if not os.path.exists(AUDIT_LOG):
        print("No audit log yet.")
        return True
    prev = "0" * 64
    ok = True
    with open(AUDIT_LOG) as f:
        lines = [l for l in f.read().splitlines() if l.strip()]
    for i, line in enumerate(lines, 1):
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            print(f"{C.R}[TAMPERED] line {i}: not valid JSON{C.END}")
            ok = False
            break
        stored = entry.pop("hash", "")
        recomputed = sha256_bytes(json.dumps(entry, sort_keys=True).encode())
        if entry.get("prev") != prev or stored != recomputed:
            print(f"{C.R}[TAMPERED] line {i} ({entry.get('event')}) - hash chain broken{C.END}")
            ok = False
            break
        prev = stored
    mode = oct(os.stat(AUDIT_LOG).st_mode & 0o777)
    if ok:
        print(f"{C.G}[OK] Audit log intact: {len(lines)} entries, chain verified. Permissions {mode}{C.END}")
    return ok


# ------------------------------------------------------------ parsing
class LinkParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []          # (href, visible_text)
        self._href = None
        self._text = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() == "a":
            self._href = dict(attrs).get("href")
            self._text = []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag.lower() == "a" and self._href is not None:
            self.links.append((self._href.strip(), "".join(self._text).strip()))
            self._href = None


URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"')\]]+", re.I)
ADDR_RE = re.compile(r"<?([^<>\s@]+@([^<>\s@]+))>?")


def addr_domain(header_value):
    if not header_value:
        return "", ""
    m = ADDR_RE.search(str(header_value))
    if not m:
        return "", ""
    return m.group(1).lower(), m.group(2).lower().rstrip(">")


def display_name(header_value):
    v = str(header_value or "")
    if "<" in v:
        return v.split("<")[0].strip().strip('"')
    return ""


def host_of(url):
    if url.lower().startswith("www."):
        url = "http://" + url
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def without_www(host):
    return host[4:] if host.startswith("www.") else host


def parse_email(raw):
    msg = email.message_from_bytes(raw, policy=policy.default)
    info = {
        "from": str(msg.get("From", "")),
        "reply_to": str(msg.get("Reply-To", "")),
        "return_path": str(msg.get("Return-Path", "")),
        "to": str(msg.get("To", "")),
        "subject": str(msg.get("Subject", "")),
        "date": str(msg.get("Date", "")),
        "auth_results": str(msg.get("Authentication-Results", "")),
        "text": "",
        "links": [],
        "attachments": [],
    }
    texts, html_parts = [], []
    for part in msg.walk():
        if part.is_multipart():
            continue
        fname = part.get_filename()
        disp = part.get_content_disposition()
        if fname or disp == "attachment":
            payload = part.get_payload(decode=True) or b""
            info["attachments"].append({
                "name": fname or "unnamed",
                "type": part.get_content_type(),
                "size": len(payload),
                "sha256": sha256_bytes(payload),
                "data": payload,
            })
            continue
        ctype = part.get_content_type()
        try:
            content = part.get_content()
        except Exception:
            content = (part.get_payload(decode=True) or b"").decode("utf-8", "replace")
        if ctype == "text/plain":
            texts.append(content)
        elif ctype == "text/html":
            html_parts.append(content)

    links = []
    for h in html_parts:
        p = LinkParser()
        p.feed(h)
        links.extend(p.links)
        texts.append(re.sub(r"<[^>]+>", " ", h))
    seen = {l[0] for l in links}
    for t in texts:
        for u in URL_RE.findall(t):
            u = u.rstrip(".,;")
            if u not in seen:
                links.append((u, u))
                seen.add(u)
    info["text"] = re.sub(r"\s+", " ", "\n".join(texts))
    info["links"] = links
    return info


# ----------------------------------------------------------- red flags
def levenshtein(a, b):
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


HOMOGLYPHS = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a"})


def normalize(domain):
    return domain.replace("rn", "m").replace("vv", "w").translate(HOMOGLYPHS).replace("l", "i")


def is_trusted(domain, trusted):
    return any(domain == t or domain.endswith("." + t) for t in trusted)


def lookalike_of(domain, trusted):
    """Return the trusted domain this one imitates, or None."""
    if not domain or is_trusted(domain, trusted):
        return None
    for t in trusted:
        if (len(t) >= 9 and levenshtein(domain, t) <= 2) or normalize(domain) == normalize(t):
            return t
        brand = t.split(".")[0]
        if len(brand) >= 3 and (brand in domain.split(".")[0].split("-") or
                                normalize(brand) in normalize(domain)):
            return t
    return None


def is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def clamav_scan(data):
    exe = shutil.which("clamscan")
    if not exe:
        return None
    with tempfile.NamedTemporaryFile(delete=False) as tf:
        tf.write(data)
        path = tf.name
    try:
        cmd = [exe, "--no-summary"]
        custom = os.path.join(BASE, "signatures")
        official = "/var/lib/clamav"
        if os.path.isdir(official) and any(f.endswith((".cvd", ".cld")) for f in os.listdir(official)):
            cmd += ["-d", "/var/lib/clamav"]          # official signatures
        if os.path.isdir(custom):
            cmd += ["-d", custom]                     # our custom .hdb signature
        r = subprocess.run(cmd + [path], capture_output=True, text=True, timeout=180)
        if r.returncode == 1:
            return r.stdout.strip().split(":", 1)[-1].replace("FOUND", "").strip()
        return ""
    except Exception:
        return None
    finally:
        os.unlink(path)


def find_words(words, text):
    """Phrases that start on a word boundary, so 'locked' is not found in 'unlocked'."""
    return [w for w in words if re.search(r"\b" + re.escape(w), text)]


def analyse(info, cfg):
    """KNOWLEDGE layer: turn parsed information into scored red flags."""
    trusted = cfg["trusted_domains"]
    findings = []

    def flag(points, category, cia, text):
        findings.append({"points": points, "category": category, "cia": cia, "text": text})

    from_addr, from_dom = addr_domain(info["from"])
    _, reply_dom = addr_domain(info["reply_to"])
    _, rp_dom = addr_domain(info["return_path"])
    name = display_name(info["from"])
    body_l = info["text"].lower()
    subj_l = info["subject"].lower()
    all_text = subj_l + " " + body_l

    # 1. Sender identity
    imitated = lookalike_of(from_dom, trusted)
    if imitated:
        flag(25, "Sender", "Confidentiality",
             f"Look-alike sender domain '{from_dom}' imitates trusted '{imitated}'")
    if name and from_dom and not is_trusted(from_dom, trusted):
        for t in trusted:
            brand = t.split(".")[0]
            if brand in name.lower().replace(" ", ""):
                flag(15, "Sender", "Confidentiality",
                     f"Display name '{name}' claims to be {t} but address is @{from_dom}")
                break
    if reply_dom and reply_dom != from_dom:
        flag(15, "Sender", "Confidentiality",
             f"Reply-To goes to a different domain (@{reply_dom}) than From (@{from_dom})")
    if rp_dom and from_dom and rp_dom != from_dom:
        flag(10, "Sender", "Integrity",
             f"Return-Path domain (@{rp_dom}) does not match From (@{from_dom})")

    # 2. Authentication headers (communications security)
    ar = info["auth_results"].lower()
    if not ar:
        flag(5, "Authentication", "Integrity", "No Authentication-Results header (SPF/DKIM unknown)")
    else:
        for mech in ("spf", "dkim", "dmarc"):
            m = re.search(mech + r"=(\w+)", ar)
            if m and m.group(1) in ("fail", "softfail", "none", "permerror"):
                flag(10, "Authentication", "Integrity",
                     f"{mech.upper()} check result: {m.group(1)} (sender not verified)")

    # 3. Content / social engineering
    hits = find_words(cfg["urgency_words"], all_text)
    if hits:
        flag(min(20, 5 * len(hits)), "Content", "Availability",
             "Urgency pressure: " + ", ".join(f"'{h}'" for h in hits))
    hits = find_words(cfg["threat_words"], all_text)
    if hits:
        flag(min(15, 5 * len(hits)), "Content", "Availability",
             "Threat / fear of loss: " + ", ".join(f"'{h}'" for h in hits))
    hits = find_words(cfg["credential_words"], all_text)
    if hits:
        flag(15, "Content", "Confidentiality",
             "Asks for credentials/personal data: " + ", ".join(f"'{h}'" for h in hits))
    if re.search(r"\b(dear|hello|hi)\s+(student|customer|user|valued customer|account holder|member|sir/madam|client)\b", body_l):
        flag(10, "Content", "Confidentiality", "Generic greeting (mass-mailed, not personalised)")

    # 4. Links
    link_pts = 0
    for href, text in info["links"]:
        h = host_of(href)
        if not h:
            continue
        shown = host_of(text) if URL_RE.match(text or "") else ""
        if shown and without_www(shown) != without_www(h) and not h.endswith("." + shown):
            pts = 20
            flag(pts, "Link", "Confidentiality",
                 f"Link text shows '{shown}' but really goes to '{h}'")
            link_pts += pts
        if is_ip(h):
            flag(20, "Link", "Confidentiality", f"Link points to a raw IP address: {href}")
        if href.lower().startswith("http://") and not is_ip(h):
            flag(10, "Link", "Confidentiality", f"Unencrypted HTTP link (no TLS): {h}")
        if h in cfg["url_shorteners"]:
            flag(10, "Link", "Confidentiality", f"URL shortener hides real destination: {href}")
        if "xn--" in h:
            flag(20, "Link", "Integrity", f"Punycode (IDN homograph) domain: {h}")
        imit = lookalike_of(h, trusted)
        if imit and h != from_dom:
            flag(20, "Link", "Confidentiality", f"Link domain '{h}' imitates '{imit}'")

    # 5. Attachments (malware)
    for att in info["attachments"]:
        n = att["name"].lower()
        exts = re.findall(r"\.[a-z0-9]{1,5}", n)
        last = exts[-1] if exts else ""
        if len(exts) >= 2 and last in cfg["dangerous_extensions"]:
            flag(30, "Attachment", "Integrity",
                 f"Double extension hides executable: {att['name']}")
        elif last in cfg["dangerous_extensions"]:
            flag(30, "Attachment", "Integrity", f"Dangerous file type: {att['name']}")
        if last in cfg["macro_extensions"]:
            flag(25, "Attachment", "Integrity", f"Macro-enabled Office file: {att['name']}")
        sig = SIG_HASHES.get(att["sha256"])
        if not sig:
            for s, label in SIG_STRINGS.items():
                if s in att["data"]:
                    sig = label
                    break
        clam = clamav_scan(att["data"])
        if clam:
            sig = f"{sig} / ClamAV: {clam}" if sig else f"ClamAV: {clam}"
        att["malware"] = sig or ""
        att["clamav"] = "not installed" if clam is None else (clam or "clean")
        if sig:
            flag(50, "Malware", "Integrity + Availability",
                 f"MALWARE SIGNATURE in '{att['name']}': {sig}")

    score = min(100, sum(f["points"] for f in findings))
    th = cfg["thresholds"]
    if score >= th["high"]:
        level = "HIGH"
        verdict = "PHISHING"
    elif score >= th["medium"]:
        level = "MEDIUM"
        verdict = "SUSPICIOUS"
    else:
        level = "LOW"
        verdict = "LIKELY SAFE"
    return {"score": score, "level": level, "verdict": verdict, "findings": findings,
            "from_domain": from_dom, "from_addr": from_addr}


# ------------------------------------------------------------- IPS actions
def load_blocklist():
    if os.path.exists(BLOCKLIST):
        with open(BLOCKLIST) as f:
            return json.load(f)
    return {"domains": [], "ips": []}


def save_blocklist(bl):
    os.makedirs(LOGS, exist_ok=True)
    with open(BLOCKLIST, "w") as f:
        json.dump(bl, f, indent=2)
    os.chmod(BLOCKLIST, 0o600)


def run(cmd, apply):
    shown = " ".join(cmd)
    if not apply:
        print(f"    {C.Y}[dry-run]{C.END} {shown}")
        return True
    r = subprocess.run(cmd, capture_output=True, text=True)
    status = f"{C.G}ok{C.END}" if r.returncode == 0 else f"{C.R}failed: {r.stderr.strip()}{C.END}"
    print(f"    $ {shown}  -> {status}")
    return r.returncode == 0


def block_targets(info, result, cfg):
    trusted = cfg["trusted_domains"]
    domains, ips = set(), set()
    if result["from_domain"] and not is_trusted(result["from_domain"], trusted):
        domains.add(result["from_domain"])
    for href, _ in info["links"]:
        h = host_of(href)
        if not h or is_trusted(h, trusted):
            continue
        if is_ip(h):
            ips.add(h)
        elif h not in cfg["url_shorteners"]:
            domains.add(h)
    return sorted(domains), sorted(ips)


def drop_ip_rule(action, ip):
    """iptables only handles IPv4, so IPv6 addresses need ip6tables."""
    tool = "ip6tables" if ipaddress.ip_address(ip).version == 6 else "iptables"
    return [tool, action, "OUTPUT", "-d", ip, "-j", "DROP"]


def ips_block(domains, ips, apply):
    """IPS: sinkhole domains in /etc/hosts and drop traffic with iptables."""
    bl = load_blocklist()
    if apply and not is_root():
        print(f"    {C.Y}Not root - showing commands only. Re-run with sudo to enforce.{C.END}")
        apply = False
    hosts_names = set()
    if os.path.exists(HOSTS_FILE):
        with open(HOSTS_FILE) as f:
            for line in f:
                hosts_names.update(line.split("#", 1)[0].split()[1:])
    for d in domains:
        if d in bl["domains"]:
            continue
        if apply:
            if d not in hosts_names:
                with open(HOSTS_FILE, "a") as f:
                    f.write(f"0.0.0.0 {d} {HOSTS_MARK}\n")
            print(f"    $ echo '0.0.0.0 {d}' >> /etc/hosts  -> {C.G}ok{C.END}")
        else:
            print(f"    {C.Y}[dry-run]{C.END} echo '0.0.0.0 {d} {HOSTS_MARK}' >> /etc/hosts")
        ok = run(["iptables", "-A", "OUTPUT", "-p", "tcp", "--dport", "80", "-m", "string",
                  "--string", d, "--algo", "bm", "-j", "DROP"], apply)
        if apply and ok:
            bl["domains"].append(d)
    for ip in ips:
        if ip in bl["ips"]:
            continue
        ok = run(drop_ip_rule("-A", ip), apply)
        if apply and ok:
            bl["ips"].append(ip)
    if apply:
        save_blocklist(bl)
        audit("BLOCK", domains=domains, ips=ips)
    return apply


def unblock():
    bl = load_blocklist()
    apply = is_root()
    if not apply:
        print(f"{C.Y}Not root - showing commands only.{C.END}")
    for d in bl["domains"]:
        run(["iptables", "-D", "OUTPUT", "-p", "tcp", "--dport", "80", "-m", "string",
             "--string", d, "--algo", "bm", "-j", "DROP"], apply)
    for ip in bl["ips"]:
        run(drop_ip_rule("-D", ip), apply)
    if apply and os.path.exists(HOSTS_FILE):
        with open(HOSTS_FILE) as f:
            lines = f.readlines()
        with open(HOSTS_FILE, "w") as f:
            f.writelines(l for l in lines if HOSTS_MARK not in l)
        print(f"    removed PhishGuard lines from {HOSTS_FILE}")
        save_blocklist({"domains": [], "ips": []})
        audit("UNBLOCK", domains=bl["domains"], ips=bl["ips"])


def quarantine(path, raw, info):
    os.makedirs(QUARANTINE, exist_ok=True)
    os.chmod(QUARANTINE, 0o700)
    name = os.path.basename(path)
    dest = os.path.join(QUARANTINE, name + ".quarantined")
    n = 1
    while os.path.exists(dest):    # keep earlier evidence with the same name
        dest = os.path.join(QUARANTINE, f"{name}.{n}.quarantined")
        n += 1
    with open(dest, "wb") as f:
        f.write(raw)
    os.chmod(dest, 0o600)          # Confidentiality: owner-only
    with open(dest + ".sha256", "w") as f:
        f.write(f"{sha256_bytes(raw)}  {os.path.basename(dest)}\n")   # Integrity
    os.chmod(dest + ".sha256", 0o600)
    if os.path.abspath(os.path.dirname(path)) != os.path.abspath(os.path.join(BASE, "samples")):
        os.remove(path)            # remove from inbox (originals in samples/ are kept)
    return dest


# --------------------------------------------------------------- reports
TIPS = {
    "Sender": "Check the real address after the @, not just the display name.",
    "Authentication": "Failed SPF/DKIM means the mail server could not confirm the sender.",
    "Content": "Urgency, threats and requests for passwords are classic pressure tricks.",
    "Link": "Hover over links before clicking; type known addresses yourself.",
    "Attachment": "Never open unexpected executables, macro files or double-extension files.",
    "Malware": "An antivirus signature matched: do not open, report to IT immediately.",
}


def write_report(path, raw, info, result, actions):
    os.makedirs(REPORTS, exist_ok=True)
    name = os.path.splitext(os.path.basename(path))[0]
    rpath = os.path.join(REPORTS, f"{name}_report.txt")
    L = []
    L.append("=" * 70)
    L.append(" PHISHGUARD AWARENESS REPORT")
    L.append("=" * 70)
    L.append(f"Generated : {now()}")
    L.append(f"File      : {os.path.basename(path)}")
    L.append("")
    L.append("[DATA]        Raw email")
    L.append(f"  Size      : {len(raw)} bytes")
    L.append(f"  SHA-256   : {sha256_bytes(raw)}")
    L.append("")
    L.append("[INFORMATION] Parsed fields")
    L.append(f"  From      : {info['from']}")
    L.append(f"  Reply-To  : {info['reply_to'] or '-'}")
    L.append(f"  Subject   : {info['subject']}")
    L.append(f"  Auth      : {info['auth_results'] or '-'}")
    L.append(f"  Links     : {len(info['links'])}")
    for href, text in info["links"]:
        L.append(f"      - shown '{text[:40]}' -> {href}")
    L.append(f"  Attach.   : {len(info['attachments'])}")
    for a in info["attachments"]:
        L.append(f"      - {a['name']} ({a['size']} B) sha256={a['sha256'][:16]}... "
                 f"ClamAV={a.get('clamav')}")
    L.append("")
    L.append("[KNOWLEDGE]   Red flags found")
    if not result["findings"]:
        L.append("  none")
    for f in result["findings"]:
        L.append(f"  +{f['points']:>2}  [{f['category']:<14}] {f['text']}")
        L.append(f"        CIA impact: {f['cia']}")
    L.append("")
    L.append("[WISDOM]      Decision")
    L.append(f"  Risk score: {result['score']}/100  ->  {result['level']} ({result['verdict']})")
    for a in actions:
        L.append(f"  Action    : {a}")
    cats = sorted({f["category"] for f in result["findings"]})
    if cats:
        L.append("")
        L.append("HOW TO SPOT THIS NEXT TIME")
        for c in cats:
            L.append(f"  * {TIPS[c]}")
    L.append("=" * 70)
    with open(rpath, "w") as f:
        f.write("\n".join(L) + "\n")
    os.chmod(rpath, 0o600)
    return rpath


def write_html_summary(rows):
    os.makedirs(REPORTS, exist_ok=True)
    path = os.path.join(REPORTS, "summary.html")
    colour = {"HIGH": "#c0392b", "MEDIUM": "#d68910", "LOW": "#1e8449"}
    trs = []
    for r in rows:
        flags = "<br>".join(f"+{f['points']} {escape(f['text'])}" for f in r["findings"]) or "-"
        trs.append(
            f"<tr><td>{escape(r['file'])}</td><td>{escape(r['subject'])}</td>"
            f"<td style='color:#fff;background:{colour[r['level']]};text-align:center'>"
            f"<b>{r['score']}</b><br>{r['level']}</td><td>{r['verdict']}</td>"
            f"<td style='font-size:12px'>{flags}</td></tr>")
    html = f"""<!DOCTYPE html><html><head><meta charset='utf-8'><title>PhishGuard Summary</title>
<style>body{{font-family:Arial,sans-serif;margin:30px;color:#222}}table{{border-collapse:collapse;width:100%}}
td,th{{border:1px solid #ccc;padding:8px;vertical-align:top}}th{{background:#1f3a5f;color:#fff}}</style></head>
<body><h2>PhishGuard Scan Summary</h2><p>Generated {now()} &middot; {len(rows)} emails scanned &middot;
{sum(r['level']=='HIGH' for r in rows)} phishing &middot; {sum(r['level']=='MEDIUM' for r in rows)} suspicious &middot;
{sum(r['level']=='LOW' for r in rows)} safe</p>
<table><tr><th>File</th><th>Subject</th><th>Score</th><th>Verdict</th><th>Red flags</th></tr>
{''.join(trs)}</table></body></html>"""
    with open(path, "w") as f:
        f.write(html)
    return path


# ------------------------------------------------------------------ core
def print_result(path, raw, info, result, verbose):
    col = {"HIGH": C.R, "MEDIUM": C.Y, "LOW": C.G}[result["level"]]
    print(f"{C.BOLD}{'-' * 70}{C.END}")
    print(f"{C.BOLD}{os.path.basename(path)}{C.END}")
    print(f" {C.B}[DATA]{C.END}        {len(raw)} bytes, sha256 {sha256_bytes(raw)[:24]}...")
    print(f" {C.B}[INFORMATION]{C.END} From: {info['from']}")
    print(f"               Subject: {info['subject']}")
    print(f"               {len(info['links'])} link(s), {len(info['attachments'])} attachment(s)")
    print(f" {C.B}[KNOWLEDGE]{C.END}   {len(result['findings'])} red flag(s)")
    shown = result["findings"] if verbose else result["findings"][:6]
    for f in shown:
        print(f"      {C.M}+{f['points']:>2}{C.END} [{f['category']}] {f['text']}  {C.CY}({f['cia']}){C.END}")
    if len(result["findings"]) > len(shown):
        print(f"      ... {len(result['findings']) - len(shown)} more (use -v)")
    print(f" {C.B}[WISDOM]{C.END}      Score {col}{C.BOLD}{result['score']}/100 -> "
          f"{result['level']} ({result['verdict']}){C.END}")


def process(path, cfg, act=False, block=False, verbose=False):
    with open(path, "rb") as f:
        raw = f.read()
    info = parse_email(raw)
    result = analyse(info, cfg)
    print_result(path, raw, info, result, verbose)
    actions = []
    if result["level"] == "HIGH":
        if act:
            dest = quarantine(path, raw, info)
            actions.append(f"Quarantined to {os.path.relpath(dest, BASE)} (chmod 600, SHA-256 saved)")
            print(f"      {C.R}>> QUARANTINED{C.END} -> {os.path.relpath(dest, BASE)}")
            domains, ips = block_targets(info, result, cfg)
            if domains or ips:
                print(f"      {C.R}>> BLOCKING{C.END} {', '.join(domains + ips)}")
                enforced = ips_block(domains, ips, block)
                actions.append(("Blocked" if enforced else "Block commands prepared for")
                               + f": {', '.join(domains + ips)}")
        else:
            actions.append("Recommend: quarantine and block sender/link domains (run with --act)")
    elif result["level"] == "MEDIUM":
        actions.append("Warn user: verify sender through an official channel before acting")
    else:
        actions.append("Deliver normally")
    rpath = write_report(path, raw, info, result, actions)
    print(f"      report: {os.path.relpath(rpath, BASE)}")
    audit("SCAN", file=os.path.basename(path), sha256=sha256_bytes(raw),
          score=result["score"], level=result["level"], actions=actions)
    return {"file": os.path.basename(path), "subject": info["subject"], **result}


def collect(target):
    if os.path.isdir(target):
        return sorted(os.path.join(target, f) for f in os.listdir(target)
                      if f.lower().endswith((".eml", ".txt")))
    return [target]


def cmd_scan(args, cfg):
    files = []
    for t in args.targets:
        if not os.path.exists(t):
            print(f"{C.Y}Skipping {t}: no such file or folder{C.END}")
            continue
        files += collect(t)
    if not files:
        print("No .eml files found.")
        return
    rows = [process(f, cfg, args.act, args.block, args.verbose) for f in files]
    print(f"{C.BOLD}{'=' * 70}{C.END}")
    hi = sum(r["level"] == "HIGH" for r in rows)
    me = sum(r["level"] == "MEDIUM" for r in rows)
    print(f" Scanned {len(rows)} | {C.R}{hi} phishing{C.END} | {C.Y}{me} suspicious{C.END} | "
          f"{C.G}{len(rows) - hi - me} safe{C.END}")
    print(f" HTML summary: {os.path.relpath(write_html_summary(rows), BASE)}")


def cmd_watch(args, cfg):
    """IDS mode: monitor an inbox folder and alert on new mail."""
    folder = args.folder
    os.makedirs(folder, exist_ok=True)
    seen = set(collect(folder))
    print(f"{C.CY}[IDS] Watching {folder} every {args.interval}s "
          f"({'IPS response ON' if args.act else 'alert only'}). Ctrl+C to stop.{C.END}")
    audit("WATCH_START", folder=folder, act=args.act)
    try:
        while True:
            current = set(collect(folder))
            for f in sorted(current - seen):
                time.sleep(0.5)  # let the file finish writing
                print(f"\n{C.CY}[{now()}] New mail arrived: {os.path.basename(f)}{C.END}")
                r = process(f, cfg, args.act, args.block, args.verbose)
                if r["level"] == "HIGH":
                    print(f"{C.R}{C.BOLD}  !!! ALERT: phishing email detected "
                          f"(score {r['score']}) !!!{C.END}\a")
                elif r["level"] == "MEDIUM":
                    print(f"{C.Y}  ! Warning: suspicious email (score {r['score']}){C.END}")
            # forget files that were quarantined, so a new mail with the same name is scanned
            seen = {f for f in current if os.path.exists(f)}
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\n[IDS] stopped.")
        audit("WATCH_STOP", folder=folder)


def main():
    ap = argparse.ArgumentParser(description="PhishGuard - phishing email red-flag analyzer")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="scan .eml files or folders")
    s.add_argument("targets", nargs="+")
    s.add_argument("--act", action="store_true", help="quarantine HIGH-risk mail")
    s.add_argument("--block", action="store_true", help="enforce iptables + /etc/hosts blocks (root)")
    s.add_argument("-v", "--verbose", action="store_true")
    w = sub.add_parser("watch", help="IDS mode: monitor an inbox folder")
    w.add_argument("folder", nargs="?", default=os.path.join(BASE, "inbox"))
    w.add_argument("--interval", type=int, default=2)
    w.add_argument("--act", action="store_true")
    w.add_argument("--block", action="store_true")
    w.add_argument("-v", "--verbose", action="store_true")
    sub.add_parser("verify-log", help="check audit log hash chain")
    sub.add_parser("unblock", help="remove all PhishGuard firewall/hosts rules")
    sub.add_parser("blocklist", help="show currently blocked domains/IPs")
    args = ap.parse_args()

    banner()
    cfg = load_config()
    if args.cmd == "scan":
        cmd_scan(args, cfg)
    elif args.cmd == "watch":
        cmd_watch(args, cfg)
    elif args.cmd == "verify-log":
        sys.exit(0 if verify_log() else 1)
    elif args.cmd == "unblock":
        unblock()
    elif args.cmd == "blocklist":
        print(json.dumps(load_blocklist(), indent=2))


if __name__ == "__main__":
    main()
