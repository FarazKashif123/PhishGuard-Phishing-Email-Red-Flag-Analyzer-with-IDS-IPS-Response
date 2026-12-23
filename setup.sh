#!/bin/bash
# PhishGuard setup for Kali Linux
# Usage: sudo ./setup.sh
set -e
cd "$(dirname "$0")"

echo "[1/5] Checking tools..."
python3 --version
iptables --version
command -v clamscan >/dev/null || { echo "Installing ClamAV..."; apt-get update -q && apt-get install -y -q clamav; }
clamscan --version

echo "[2/5] Updating ClamAV signatures (needs internet; skip if offline)..."
systemctl stop clamav-freshclam 2>/dev/null || true
freshclam || echo "  freshclam failed - built-in + custom signatures will still work"

echo "[3/5] Creating folders..."
mkdir -p samples inbox quarantine reports logs signatures

echo "[4/5] Generating test emails..."
python3 make_samples.py

echo "[5/5] Locking down permissions (Confidentiality)..."
chmod 700 quarantine logs reports
chmod 600 config.json
chmod +x phishguard.py demo.sh

echo "Setup complete. Try: sudo python3 phishguard.py scan samples/"
