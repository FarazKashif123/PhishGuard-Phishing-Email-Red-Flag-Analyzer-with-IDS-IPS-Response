# PhishGuard: Phishing Email Red-Flag Analyzer with IDS/IPS Response

PhishGuard is a Python tool that reads email files (`.eml`), checks them for the red flags a trained person would look for, and gives each email a risk score from 0 to 100. It warns about suspicious mail (IDS behaviour). For dangerous mail it can quarantine the email and block the attacker's domains and IP addresses (IPS behaviour).

Every scan is written to a tamper-evident audit log and produces a short awareness report that explains why the email was flagged.

This was built as an Information Security Lab mini project and runs on a single Kali Linux VM.

![PhishGuard architecture](docs/images/architecture.png)

## Contents

- [Features](#features)
- [Quick start](#quick-start)
- [Commands](#commands)
- [How it works](#how-it-works)
- [Red flags and scoring](#red-flags-and-scoring)
- [Security concepts applied](#security-concepts-applied)
- [Results](#results)
- [Running the tests](#running-the-tests)
- [Limitations](#limitations)
- [Challenges and solutions](#challenges-and-solutions)
- [Project files](#project-files)
- [Ethics and safety](#ethics-and-safety)

## Features

- Parses raw emails: sender, reply path, SPF/DKIM/DMARC results, links and attachments
- Detects red flags in five groups: sender, authentication, content, links and attachments
- Scans attachments with built-in signatures, plus ClamAV and custom signatures when ClamAV is installed
- Watches an inbox folder and raises alerts as mail arrives
- Quarantines high-risk mail and blocks its domains and IPs with `iptables` and `/etc/hosts`
- Keeps a hash-chained audit log and can detect edits to it
- Writes a text awareness report per email and an HTML summary
- Uses only the Python standard library (Python 3.8+)

## Quick start

On Kali Linux, from the project folder:

```bash
chmod +x setup.sh
sudo ./setup.sh                                   # installs ClamAV, makes sample emails
sudo python3 phishguard.py scan samples/ -v       # scan all samples
xdg-open reports/summary.html                     # visual summary
```

Take a VM snapshot before using `--block`, so any firewall mistake can be rolled back.

## Commands

| Command | Purpose |
|---|---|
| `python3 phishguard.py scan <file/folder> [-v]` | Analyse emails (detect only) |
| `sudo python3 phishguard.py scan inbox/ --act` | Quarantine high-risk mail and print the block commands as a dry run |
| `sudo python3 phishguard.py scan inbox/ --act --block` | Quarantine high-risk mail and block its domains and IPs |
| `sudo python3 phishguard.py watch inbox --act --block` | Monitor the inbox folder live |
| `./demo.sh` | Drop sample emails into the inbox one by one (run in a second terminal) |
| `python3 phishguard.py blocklist` | Show blocked domains and IPs |
| `sudo python3 phishguard.py unblock` | Remove every PhishGuard firewall and hosts rule |
| `sudo python3 phishguard.py verify-log` | Check the audit log for tampering |

Without `sudo`, `--act --block` only prints the block commands it would run.

## How it works

PhishGuard follows the four stages of the DIKW framework:

| Stage | What PhishGuard does |
|---|---|
| Data | Reads the raw email and records its SHA-256 hash |
| Information | Parses headers, links and attachments |
| Knowledge | Detects red flags, scores each one and maps it to the CIA triad |
| Wisdom | Gives a verdict and responds |

![Scan output for a phishing email](docs/images/scan-output.png)

### Watch mode

PhishGuard checks the inbox folder every two seconds and analyses new mail straight away. Low and medium mail is only reported. High-risk mail raises an alert and, with `--act`, is moved to quarantine. With `--block` and root access, the attacker's domains and IPs are blocked too.

![Watch mode flowchart](docs/images/watch-mode-flowchart.png)

<details>
<summary>Screenshot: watch mode during the live demo</summary>

![Watch mode demo](docs/images/watch-mode-demo.png)

</details>

### Tamper-evident audit log

Each log line is a JSON record that stores the hash of the line before it, plus its own SHA-256 hash. Changing an old line breaks the chain. `verify-log` recomputes the whole chain and reports the first line that does not match.

## Red flags and scoring

Points add up and the total is capped at 100.

| Group | Red flag | Points | CIA goal attacked |
|---|---|---|---|
| Sender | Look-alike domain (typo, homoglyph or brand name inside another domain) | 25 | Confidentiality |
| Sender | Display name claims a trusted brand but the address is elsewhere | 15 | Confidentiality |
| Sender | Reply-To domain differs from From | 15 | Confidentiality |
| Sender | Return-Path domain differs from From | 10 | Integrity |
| Authentication | SPF, DKIM or DMARC is fail, softfail, none or permerror (each) | 10 | Integrity |
| Authentication | No Authentication-Results header | 5 | Integrity |
| Content | Urgency words | 5 to 20 | Availability |
| Content | Threats or fear of loss | 5 to 15 | Availability |
| Content | Asks for passwords, card number or national ID (CNIC) | 15 | Confidentiality |
| Content | Generic greeting ("Dear Student") | 10 | Confidentiality |
| Link | Visible link text shows one domain but the link goes elsewhere | 20 | Confidentiality |
| Link | Link to a raw IP address | 20 | Confidentiality |
| Link | Plain HTTP (no TLS) | 10 | Confidentiality |
| Link | URL shortener hides the destination | 10 | Confidentiality |
| Link | Punycode (`xn--`) homograph domain | 20 | Integrity |
| Link | Link domain imitates a trusted domain | 20 | Confidentiality |
| Attachment | Dangerous file type or double extension (`file.pdf.exe`) | 30 | Integrity |
| Attachment | Macro-enabled Office file | 25 | Integrity |
| Malware | Signature match (built-in, ClamAV or custom) | 50 | Integrity and availability |

| Score | Level | Verdict | Response |
|---|---|---|---|
| 0 to 24 | LOW | Likely safe | Deliver normally |
| 25 to 49 | MEDIUM | Suspicious | Warn the user to verify through an official channel |
| 50 to 100 | HIGH | Phishing | Alert, quarantine, block sender and link domains/IPs |

Trusted domains, keyword lists and thresholds are in `config.json`, so the policy can be changed without editing code.

## Security concepts applied

| Concept | Where it appears |
|---|---|
| DIKW framework | The four-stage analysis pipeline |
| CIA triad | Every red flag is tagged with the goal it threatens. `chmod 600`, SHA-256 hashes and a safe `unblock` protect PhishGuard's own data |
| Types of security | Awareness reports (personal), audit log (operations), SPF/DKIM and HTTP checks (communications), firewall blocks (network), locked quarantine folder (physical, simulated) |
| NSTISSC (McCumber) cube | Covers email in storage, transmission and processing, using technology, policy and education |
| Malware | Attachment scanning, dangerous extensions and custom ClamAV signatures |
| Ethical hacking | Phishing samples written in the lab to test the defence, never sent |
| IDS and IPS | `watch` detects and alerts, `--act --block` quarantines and blocks |

## Results

Six test emails were scanned: two legitimate, one borderline and three phishing.

| Email | Expected | Score | Result | Red flags |
|---|---|---|---|---|
| 01 Legitimate university notice | LOW | 0 | LOW | 0 |
| 02 Legitimate course update | LOW | 0 | LOW | 0 |
| 03 Password reset phish | HIGH | 100 | HIGH | 14 |
| 04 Invoice with malware | HIGH | 100 | HIGH | 11 |
| 05 Bank phish with IP link | HIGH | 100 | HIGH | 10 |
| 06 Prize offer | MEDIUM | 25 | MEDIUM | 3 |

All six were classified as expected. Email 04 shows 10 red flags instead of 11 if ClamAV is not installed, because the custom macro signature needs it. The score is still 100.

![HTML summary report](docs/images/html-summary.png)

What we observed:

- No single red flag proves an email is phishing. Each phishing sample triggered 10 or more, so scoring the combination works better than relying on one rule.
- The sender's address matters more than the display name. Every phishing sample used a trusted brand in the display name.
- Link text can lie. In sample 03 the visible text was the real portal address, but the link went to a fake domain.
- Blocking must be reversible. The dry run and `unblock` were essential during testing.

## Running the tests

```bash
python3 -m unittest discover -s tests
```

The tests check the scores of all six sample emails, look-alike domain detection, audit log tampering, quarantine, hosts-file blocking and the HTML summary. They use temporary folders, so they need no root access and never change the real firewall or `/etc/hosts`.

## Limitations

- An administrator has to maintain the trusted-domain list. A brand that is not on it cannot be detected as imitated.
- The content rules use English keywords, so a carefully written phishing email with no urgency words could score lower.
- The `iptables` string rule only covers plain HTTP. HTTPS traffic to a blocked domain is stopped by the `/etc/hosts` entry instead.
- PhishGuard reads `.eml` files from a folder. Connecting it to a real mail server, for example as a Postfix content filter, is future work.
- The test set is six emails written for this project, so the results do not measure accuracy on real mail.

## Challenges and solutions

| Challenge | Solution |
|---|---|
| Testing malware detection without real malware | Used the harmless EICAR test string, built from parts so the script itself is not flagged |
| Homoglyph domains such as `paypa1` look correct to a person | Normalised look-alike characters, measured edit distance to trusted domains and checked for brand names inside other domains |
| Short trusted domains caused false positives with edit distance | Applied edit distance only to domains of 9 or more characters and matched short brands by name |
| Firewall rules could lock us out of the VM | Took a VM snapshot, added a dry run and wrote `unblock` to remove the exact rules |
| ClamAV failed when its official database was missing | Passed the official database only when it exists, so custom signatures still work offline |
| Watch mode could read a file while it was still being copied | Waited half a second after a new file appears |

## Project files

| File | Description |
|---|---|
| `phishguard.py` | The analyzer, inbox watcher and IPS responder |
| `config.json` | Trusted domains, keyword lists and score thresholds |
| `make_samples.py` | Generates the six test emails into `samples/` |
| `signatures/phishguard.hdb` | Custom ClamAV hash signatures |
| `setup.sh` | Installs ClamAV, creates folders, generates samples and sets permissions |
| `demo.sh` | Delivers sample emails to `inbox/` for a live demo |
| `tests/` | Unit tests |

The `samples/`, `inbox/`, `quarantine/`, `reports/` and `logs/` folders are created when you run the tool and are not committed.

## Ethics and safety

All phishing samples are fictional, were written for testing and were never sent. The malware sample is the harmless EICAR antivirus test string.

Run PhishGuard only on your own lab machine. Blocking rules change that machine's firewall and hosts file, so run `unblock` when you finish.
