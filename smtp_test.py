#!/usr/bin/env python3
"""Layered SMTP check: reachable -> TLS -> auth -> accepted.
The first FAIL line tells you which layer is broken."""
import os, smtplib, socket, sys
from email.message import EmailMessage

host = os.environ.get("SMTP_HOST", "").strip()
if not host:
    sys.exit("SMTP_HOST secret is not set")
port = int(os.environ.get("SMTP_PORT") or 587)
user, pw = os.environ.get("SMTP_USER"), os.environ.get("SMTP_PASS")
to = os.environ["TEST_TO"]

try:
    s = smtplib.SMTP(host, port, timeout=15)
    print(f"1. reachable  OK   {host}:{port}")
except (socket.timeout, OSError) as e:
    sys.exit(f"1. reachable  FAIL {e}  -> relay not reachable from GitHub runners")
s.ehlo()
if port != 25:
    try:
        s.starttls(); s.ehlo(); print("2. TLS        OK")
    except Exception as e:
        sys.exit(f"2. TLS        FAIL {e}")
if user:
    try:
        s.login(user, pw); print("3. auth       OK")
    except smtplib.SMTPAuthenticationError as e:
        sys.exit(f"3. auth       FAIL {e}  -> SMTP AUTH disabled or wrong creds")
m = EmailMessage()
m["Subject"] = "[Mist Health Watchdog] SMTP test"
m["From"] = os.environ.get("SMTP_FROM") or user
m["To"] = to
m.set_content("If this arrived, the relay works from GitHub Actions.")
try:
    s.send_message(m)
    print("4. accepted   OK   -> now check inbox AND junk/quarantine")
except Exception as e:
    sys.exit(f"4. accepted   FAIL {e}")
