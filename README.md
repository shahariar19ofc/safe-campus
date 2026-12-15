# SafeCampus — Secure Student Digital Safety & Complaint Portal

A Flask-based course project demo with secure authentication and a confidential complaint workflow.

## Run locally (Windows/macOS/Linux)

1. Install Python 3.10+.
2. Extract the ZIP.
3. Open terminal inside the `SafeCampus` folder:
   ```bash
   python -m venv .venv
   ```
   Windows:
   ```bash
   .venv\Scripts\activate
   ```
   macOS/Linux:
   ```bash
   source .venv/bin/activate
   ```
4. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
5. Start:
   ```bash
   python app.py
   ```
6. Open `http://127.0.0.1:5000`

## Local admin account
Set `ADMIN_EMAIL` and `ADMIN_PASSWORD` in your environment before the first run to seed the local admin account. The app does not contain a default admin password. Set a strong `SECRET_KEY` as well; if it is omitted, a random key is generated for that server process.

## Demo OTP & email notes
OTP and password reset token are displayed in the app during local demo mode because SMTP credentials are not configured. This makes the project easy to run offline. For real email delivery, implement/configure SMTP and remove the on-screen demo codes. New-device notice is currently shown in-app as demo alert.

## Implemented
- Username/email and password registration/login
- Password hash storage using Werkzeug's secure password hashing (PBKDF2)
- OTP-based two-factor login and registration verification
- 8+ character password rule with upper/lowercase and digit requirement
- Temporary lock after 3 consecutive bad password attempts (60 seconds)
- Password recovery token, hashed at rest, 15-minute expiration and single use
- 15-minute inactivity session timeout
- New-device login detection (in-app demo notification)
- CSRF tokens via Flask-WTF
- Parameterized SQLite queries (SQL injection mitigation)
- Jinja autoescaping (XSS mitigation)
- Complaint submit and tracking
- Evidence upload with allowlist, randomized stored name, SHA-256 integrity hash and authenticated download
- Admin search/filter, complaint status management, users page and audit trail

## Notes
This is a coursework/demo app, not a production incident-response platform. Do not upload real sensitive complaint/evidence data. Add HTTPS, secure cookie settings, email OTP delivery, rate limiting, stronger admin onboarding, backups, and formal privacy controls before deployment.
