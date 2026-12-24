"""Unit tests for PhishGuard. They use temporary folders and never touch
the real firewall or /etc/hosts."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import phishguard as pg  # noqa: E402


class PhishGuardTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp)
        logs = os.path.join(self.tmp, "logs")
        self.hosts = os.path.join(self.tmp, "hosts")
        patcher = mock.patch.multiple(
            pg,
            QUARANTINE=os.path.join(self.tmp, "quarantine"),
            REPORTS=os.path.join(self.tmp, "reports"),
            LOGS=logs,
            AUDIT_LOG=os.path.join(logs, "audit.log"),
            BLOCKLIST=os.path.join(logs, "blocklist.json"),
            HOSTS_FILE=self.hosts,
            clamav_scan=lambda data: None,
        )
        patcher.start()
        self.addCleanup(patcher.stop)
        self.cfg = pg.load_config()

    def test_sample_verdicts(self):
        script = shutil.copy(os.path.join(ROOT, "make_samples.py"), self.tmp)
        subprocess.run([sys.executable, script], check=True, capture_output=True)
        expected = {"01": (0, "LOW"), "02": (0, "LOW"), "03": (100, "HIGH"),
                    "04": (100, "HIGH"), "05": (100, "HIGH"), "06": (25, "MEDIUM")}
        files = pg.collect(os.path.join(self.tmp, "samples"))
        self.assertEqual(len(files), len(expected))
        for path in files:
            with open(path, "rb") as f:
                result = pg.analyse(pg.parse_email(f.read()), self.cfg)
            key = os.path.basename(path)[:2]
            with self.subTest(sample=key):
                self.assertEqual((result["score"], result["level"]), expected[key])

    def test_lookalike_domains(self):
        trusted = self.cfg["trusted_domains"]
        self.assertEqual(pg.lookalike_of("airun1versity.edu.pk", trusted), "airuniversity.edu.pk")
        self.assertEqual(pg.lookalike_of("paypa1-payments.com", trusted), "paypal.com")
        self.assertIsNone(pg.lookalike_of("lms.au.edu.pk", trusted))

    def test_audit_log_detects_tampering(self):
        for score in (10, 90):
            pg.audit("SCAN", score=score)
        self.assertTrue(pg.verify_log())
        with open(pg.AUDIT_LOG) as f:
            text = f.read()
        with open(pg.AUDIT_LOG, "w") as f:
            f.write(text.replace('"score": 10', '"score": 5'))
        self.assertFalse(pg.verify_log())

    def test_html_summary_escapes_email_content(self):
        path = pg.write_html_summary([{
            "file": "a.eml", "subject": "<script>alert(1)</script>", "score": 0,
            "level": "LOW", "verdict": "LIKELY SAFE", "findings": []}])
        with open(path) as f:
            page = f.read()
        self.assertNotIn("<script>", page)
        self.assertIn("&lt;script&gt;", page)

    def test_quarantine_keeps_emails_with_the_same_name(self):
        for raw in (b"first", b"second"):
            path = os.path.join(self.tmp, "mail.eml")
            with open(path, "wb") as f:
                f.write(raw)
            pg.quarantine(path, raw, {})
            self.assertFalse(os.path.exists(path))
        saved = [f for f in os.listdir(pg.QUARANTINE) if f.endswith(".quarantined")]
        self.assertEqual(len(saved), 2)

    def test_block_adds_domain_when_longer_name_is_listed(self):
        with open(self.hosts, "w") as f:
            f.write("0.0.0.0 evil.com.login.xyz\n")
        with mock.patch.object(pg, "is_root", return_value=True), \
                mock.patch.object(pg, "run", return_value=True):
            pg.ips_block(["evil.com"], [], True)
        with open(self.hosts) as f:
            self.assertIn(f"0.0.0.0 evil.com {pg.HOSTS_MARK}", f.read())

    def test_watch_scans_new_mail_that_reuses_a_quarantined_name(self):
        inbox = os.path.join(self.tmp, "inbox")
        path = os.path.join(inbox, "mail.eml")
        args = mock.Mock(folder=inbox, interval=2, act=True, block=False, verbose=False)
        arrivals = [b"first", b"second"]
        scanned = []

        def fake_process(f, *_):
            with open(f, "rb") as mail:
                scanned.append(mail.read())
            os.remove(f)  # what quarantine does
            return {"level": "HIGH", "score": 100}

        def fake_sleep(seconds):
            if seconds != args.interval:
                return
            if not arrivals:
                raise KeyboardInterrupt
            with open(path, "wb") as f:
                f.write(arrivals.pop(0))

        with mock.patch.object(pg, "process", fake_process), \
                mock.patch.object(pg.time, "sleep", fake_sleep):
            pg.cmd_watch(args, self.cfg)
        self.assertEqual(scanned, [b"first", b"second"])

    def test_link_text_mismatch_ignores_www(self):
        def mismatch(href, text):
            raw = f'Content-Type: text/html\n\n<a href="{href}">{text}</a>'.encode()
            findings = pg.analyse(pg.parse_email(raw), self.cfg)["findings"]
            return any("Link text shows" in f["text"] for f in findings)

        self.assertFalse(mismatch("https://example.com/a", "www.example.com"))
        self.assertFalse(mismatch("https://www.example.com/a", "https://example.com"))
        self.assertTrue(mismatch("https://evil.xyz/a", "www.example.com"))
        self.assertTrue(mismatch("https://evil.com/a", "www.com"))

    def test_keywords_match_from_the_start_of_a_word(self):
        words = self.cfg["threat_words"]
        self.assertEqual(pg.find_words(words, "your phone is unlocked"), [])
        self.assertEqual(pg.find_words(words, "your account is blocked"), ["blocked"])
        self.assertEqual(pg.find_words(["card number"], "send card numbers"), ["card number"])

    def test_ipv6_addresses_use_ip6tables(self):
        with mock.patch.object(pg, "is_root", return_value=True), \
                mock.patch.object(pg, "run", return_value=True) as run:
            pg.ips_block([], ["192.0.2.1", "2001:db8::1"], True)
            pg.unblock()
        used = [(c.args[0][0], c.args[0][1]) for c in run.call_args_list]
        self.assertEqual(used, [("iptables", "-A"), ("ip6tables", "-A"),
                                ("iptables", "-D"), ("ip6tables", "-D")])

    def test_scan_skips_missing_files_and_scans_the_rest(self):
        good = os.path.join(self.tmp, "good.eml")
        with open(good, "w") as f:
            f.write("From: a@example.com\nSubject: Hi\n\nHello")
        args = mock.Mock(targets=[os.path.join(self.tmp, "missing.eml"), good],
                         act=False, block=False, verbose=False)
        with mock.patch.object(pg, "write_html_summary", return_value=self.tmp) as summary:
            pg.cmd_scan(args, self.cfg)
        self.assertEqual([r["file"] for r in summary.call_args.args[0]], ["good.eml"])


if __name__ == "__main__":
    unittest.main()
