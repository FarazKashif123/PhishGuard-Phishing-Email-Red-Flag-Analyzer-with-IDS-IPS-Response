#!/bin/bash
# Live demo helper: drops sample emails into the inbox one by one,
# simulating mail arriving while "phishguard.py watch" is running.
# Terminal 1:  sudo python3 phishguard.py watch inbox --act --block
# Terminal 2:  ./demo.sh
cd "$(dirname "$0")"
for f in samples/01_legit_university_notice.eml \
         samples/06_suspicious_prize.eml \
         samples/03_phish_password_reset.eml \
         samples/05_phish_bank_ip_link.eml \
         samples/04_phish_invoice_attachment.eml; do
    echo "Delivering $(basename "$f") to inbox/ ..."
    cp "$f" inbox/
    sleep 6
done
echo "Done. Check quarantine/, reports/ and run: sudo python3 phishguard.py verify-log"
