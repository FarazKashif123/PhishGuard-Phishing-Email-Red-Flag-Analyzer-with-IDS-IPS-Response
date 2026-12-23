#!/usr/bin/env python3
"""
Creates the test emails used in the project (samples/*.eml).

ETHICS: these phishing emails were written by our group inside the lab
for testing only (Lab 5 approach: "analysis only, never sent").
All domains/IPs are fake or private lab addresses. Nothing is mailed.
"""
import os
from email.message import EmailMessage
from email.utils import formatdate

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "samples")
os.makedirs(OUT, exist_ok=True)

# EICAR antivirus test string - harmless, detected by every antivirus.
# Built from parts so this script itself is not flagged by ClamAV.
EICAR = ("X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-" + "ANTIVIRUS-TEST-FILE!$H+H*").encode()


def save(name, frm, subject, text, html=None, reply_to=None, return_path=None,
         auth=None, to="student@students.au.edu.pk", attachments=()):
    m = EmailMessage()
    m["From"] = frm
    m["To"] = to
    m["Subject"] = subject
    m["Date"] = formatdate(localtime=True)
    if reply_to:
        m["Reply-To"] = reply_to
    if return_path:
        m["Return-Path"] = return_path
    if auth:
        m["Authentication-Results"] = auth
    m.set_content(text)
    if html:
        m.add_alternative(html, subtype="html")
    for fname, data, mtype in attachments:
        maintype, subtype = mtype.split("/")
        m.add_attachment(data, maintype=maintype, subtype=subtype, filename=fname)
    with open(os.path.join(OUT, name), "wb") as f:
        f.write(bytes(m))
    print("created", name)


# 1. Legitimate university notice
save("01_legit_university_notice.eml",
     '"Air University IT" <it.helpdesk@au.edu.pk>',
     "Scheduled LMS maintenance on Saturday",
     "Dear Ali Khan,\n\nThe LMS will be offline for maintenance this Saturday "
     "from 10:00 to 12:00. No action is needed from you.\n\nDetails: "
     "https://lms.au.edu.pk/notices/maintenance\n\nRegards,\nIT Helpdesk, Air University",
     html='<p>Dear Ali Khan,</p><p>The LMS will be offline for maintenance this Saturday '
          'from 10:00 to 12:00. No action is needed from you.</p>'
          '<p>Details: <a href="https://lms.au.edu.pk/notices/maintenance">'
          'https://lms.au.edu.pk/notices/maintenance</a></p><p>Regards,<br>IT Helpdesk</p>',
     return_path="<it.helpdesk@au.edu.pk>",
     auth="mx.au.edu.pk; spf=pass smtp.mailfrom=au.edu.pk; dkim=pass header.d=au.edu.pk; dmarc=pass")

# 2. Legitimate course newsletter
save("02_legit_course_update.eml",
     '"Coursera" <no-reply@coursera.org>',
     "Your weekly learning summary",
     "Hi Ali,\n\nYou completed 3 lessons in 'Network Security Basics' this week.\n"
     "Continue: https://www.coursera.org/learn/network-security\n\nHappy learning!",
     return_path="<bounce@coursera.org>",
     auth="mx.au.edu.pk; spf=pass smtp.mailfrom=coursera.org; dkim=pass header.d=coursera.org")

# 3. Credential phishing - look-alike university domain + disguised link
save("03_phish_password_reset.eml",
     '"Air University IT Support" <support@airun1versity.edu.pk>',
     "URGENT: Your student account will be suspended",
     "Dear Student,\n\nWe detected unauthorized activity on your account. Verify your account "
     "within 24 hours or it will be suspended.\n\nLogin: https://portal.airuniversity.edu.pk\n",
     html='<p>Dear Student,</p><p>We detected <b>unauthorized activity</b> on your account. '
          'You must <b>verify your account</b> and confirm your password <b>within 24 hours</b> '
          'or it will be suspended.</p><p><a href="http://airun1versity.edu.pk.login-verify.xyz/sso">'
          'https://portal.airuniversity.edu.pk</a></p><p>IT Support Team</p>',
     reply_to="au.it.support.desk@gmail-helpdesk.com",
     return_path="<bounce@mailer-x9.ru>",
     auth="mx.au.edu.pk; spf=fail smtp.mailfrom=airun1versity.edu.pk; dkim=none; dmarc=fail")

# 4. Malware delivery - double-extension attachment carrying the EICAR test file
save("04_phish_invoice_attachment.eml",
     '"PayPal Billing" <billing@paypa1-payments.com>',
     "Final notice: unpaid invoice #8841",
     "Dear Customer,\n\nYour payment failed. Open the attached invoice immediately to avoid "
     "a penalty and legal action.\n\nPayPal Billing",
     return_path="<billing@paypa1-payments.com>",
     auth="mx.au.edu.pk; spf=softfail smtp.mailfrom=paypa1-payments.com; dkim=none",
     attachments=[("Invoice_8841.pdf.exe", EICAR, "application/octet-stream"),
                  ("Payment_Terms.docm", b"Simulated macro document - harmless lab file",
                   "application/vnd.ms-word.document.macroEnabled.12")])

# 5. Bank phishing - raw IP link, URL shortener, brand in domain
save("05_phish_bank_ip_link.eml",
     '"HBL Bank Security" <alerts@hbl-secure-alerts.com>',
     "Your HBL account has been locked",
     "Dear Account Holder,\n\nYour account has been locked due to unauthorized activity. "
     "Act now to restore access: http://192.168.56.66/hbl/login\n\n"
     "Or use the short link: https://bit.ly/hbl-restore\n\nEnter your card number and CNIC "
     "to verify your identity.\n\nHBL Security Team",
     reply_to="restore@hbl-secure-alerts.com",
     auth="mx.au.edu.pk; spf=softfail smtp.mailfrom=hbl-secure-alerts.com; dkim=fail")

# 6. Grey-zone email - only some red flags (shows the MEDIUM band)
save("06_suspicious_prize.eml",
     '"Campus Rewards" <rewards@campus-giveaways.net>',
     "You have been selected for a free laptop",
     "Hello Ali,\n\nCongratulations! You were selected in our campus giveaway. "
     "Claim your prize here: https://tinyurl.com/campus-laptop-2026 - offer expires today.\n",
     auth="mx.au.edu.pk; spf=none smtp.mailfrom=campus-giveaways.net")
