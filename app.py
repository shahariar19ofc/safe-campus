import os, sqlite3, hashlib, secrets, time, hmac
from datetime import datetime, timedelta
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, flash, session, abort, send_from_directory
from flask_wtf.csrf import CSRFProtect
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or secrets.token_urlsafe(32)
app.config["WTF_CSRF_TIME_LIMIT"] = 3600
app.config["UPLOAD_FOLDER"] = os.path.join(app.root_path, "private_uploads")
app.config["MAX_CONTENT_LENGTH"] = 8 * 1024 * 1024
csrf = CSRFProtect(app)
serializer = URLSafeTimedSerializer(app.config["SECRET_KEY"])
DB_PATH = os.path.join(app.root_path, "safecampus.db")
ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "pdf", "txt", "doc", "docx"}

os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)

def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn

def init_db():
    with db() as con:
        con.executescript("""
        CREATE TABLE IF NOT EXISTS users(
          id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL,
          email TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL,
          role TEXT NOT NULL DEFAULT 'student', created_at TEXT NOT NULL,
          verified INTEGER NOT NULL DEFAULT 0, failed_attempts INTEGER NOT NULL DEFAULT 0,
          locked_until INTEGER NOT NULL DEFAULT 0, last_device TEXT
        );
        CREATE TABLE IF NOT EXISTS otp_verification(
          id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
          otp_hash TEXT NOT NULL, expires_at INTEGER NOT NULL, purpose TEXT NOT NULL,
          FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS complaints(
          id INTEGER PRIMARY KEY AUTOINCREMENT, tracking_id TEXT UNIQUE NOT NULL,
          user_id INTEGER, category TEXT NOT NULL, title TEXT NOT NULL,
          description TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'Submitted',
          anonymous INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL, FOREIGN KEY(user_id) REFERENCES users(id)
        );
        CREATE TABLE IF NOT EXISTS evidence_files(
          id INTEGER PRIMARY KEY AUTOINCREMENT, complaint_id INTEGER NOT NULL,
          original_name TEXT NOT NULL, stored_name TEXT NOT NULL, sha256 TEXT NOT NULL,
          uploaded_at TEXT NOT NULL, FOREIGN KEY(complaint_id) REFERENCES complaints(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS login_history(
          id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, email TEXT,
          event TEXT NOT NULL, ip_address TEXT, device TEXT, created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS password_reset(
          id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
          token_hash TEXT NOT NULL, expires_at INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0,
          FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS audit_logs(
          id INTEGER PRIMARY KEY AUTOINCREMENT, actor_id INTEGER, action TEXT NOT NULL,
          details TEXT NOT NULL, created_at TEXT NOT NULL
        );
        """)
        # Seed a local admin only when credentials are supplied through the environment.
        admin_email = os.environ.get("ADMIN_EMAIL", "").strip().lower()
        admin_password = os.environ.get("ADMIN_PASSWORD", "")
        if admin_email and admin_password:
            row = con.execute("SELECT id FROM users WHERE username=?", ("admin",)).fetchone()
            if not row:
                con.execute("INSERT INTO users(username,email,password_hash,role,created_at,verified) VALUES(?,?,?,?,?,1)",
                    ("admin", admin_email, generate_password_hash(admin_password), "admin", datetime.utcnow().isoformat()))

def now_iso():
    return datetime.utcnow().isoformat(timespec="seconds")

def audit(action, details):
    with db() as con:
        con.execute("INSERT INTO audit_logs(actor_id,action,details,created_at) VALUES(?,?,?,?)",
                    (session.get("user_id"), action, details[:500], now_iso()))

def log_event(user_id, email, event):
    with db() as con:
        con.execute("INSERT INTO login_history(user_id,email,event,ip_address,device,created_at) VALUES(?,?,?,?,?,?)",
          (user_id, email, event, request.headers.get("X-Forwarded-For", request.remote_addr), request.user_agent.string[:250], now_iso()))

def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if not session.get("user_id"):
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return wrapper

def admin_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if not session.get("user_id") or session.get("role") != "admin":
            abort(403)
        return f(*args, **kwargs)
    return wrapper

def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS

@app.before_request
def session_timeout():
    if session.get("user_id"):
        last = session.get("last_activity", time.time())
        if time.time() - last > 15 * 60:
            session.clear()
            flash("Session expired due to inactivity. Please sign in again.", "warning")
        else:
            session["last_activity"] = time.time()

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        if len(username) < 3 or len(username) > 40:
            flash("Username must be 3–40 characters.", "danger")
        elif len(password) < 8:
            flash("Password must contain at least 8 characters.", "danger")
        elif not any(c.isupper() for c in password) or not any(c.islower() for c in password) or not any(c.isdigit() for c in password):
            flash("Password needs uppercase, lowercase, and a number.", "danger")
        else:
            try:
                with db() as con:
                    con.execute("INSERT INTO users(username,email,password_hash,role,created_at,verified) VALUES(?,?,?,?,?,0)",
                        (username, email, generate_password_hash(password), "student", now_iso()))
                    user = con.execute("SELECT id FROM users WHERE email=?", (email,)).fetchone()
                # Demo mode: OTP appears on screen; configure SMTP for email delivery.
                otp = f"{secrets.randbelow(900000)+100000}"
                otp_hash = generate_password_hash(otp)
                with db() as con:
                    con.execute("INSERT INTO otp_verification(user_id,otp_hash,expires_at,purpose) VALUES(?,?,?,?)",
                        (user["id"], otp_hash, int(time.time())+300, "register"))
                session["pending_user_id"] = user["id"]
                session["demo_otp"] = otp
                flash("Account created. Demo OTP is displayed on verification screen (valid 5 minutes).", "info")
                return redirect(url_for("verify_otp"))
            except sqlite3.IntegrityError:
                flash("Username or email already exists.", "danger")
    return render_template("register.html")

@app.route("/verify-otp", methods=["GET", "POST"])
def verify_otp():
    uid = session.get("pending_user_id")
    if not uid:
        return redirect(url_for("register"))
    if request.method == "POST":
        entered = request.form.get("otp", "").strip()
        with db() as con:
            record = con.execute("SELECT * FROM otp_verification WHERE user_id=? AND purpose='register' ORDER BY id DESC LIMIT 1", (uid,)).fetchone()
        if record and int(time.time()) <= record["expires_at"] and check_password_hash(record["otp_hash"], entered):
            with db() as con:
                con.execute("UPDATE users SET verified=1 WHERE id=?", (uid,))
                con.execute("DELETE FROM otp_verification WHERE user_id=? AND purpose='register'", (uid,))
            session.pop("pending_user_id", None)
            session.pop("demo_otp", None)
            flash("Email verification complete. You can now log in.", "success")
            return redirect(url_for("login"))
        flash("Invalid or expired OTP.", "danger")
    return render_template("verify_otp.html", demo_otp=session.get("demo_otp"))

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        device = request.user_agent.string[:250]
        with db() as con:
            user = con.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        if not user:
            log_event(None, email, "failed_login")
            flash("Invalid credentials.", "danger")
        elif user["locked_until"] > int(time.time()):
            flash(f"Account temporarily locked. Try again in {user['locked_until']-int(time.time())} seconds.", "danger")
        elif not check_password_hash(user["password_hash"], password):
            attempts = user["failed_attempts"] + 1
            lock_until = int(time.time()) + 60 if attempts >= 3 else 0
            with db() as con:
                con.execute("UPDATE users SET failed_attempts=?,locked_until=? WHERE id=?", (attempts if attempts < 3 else 0, lock_until, user["id"]))
            log_event(user["id"], email, "failed_login")
            flash("Invalid credentials. Three consecutive failures trigger a 60-second lockout.", "danger")
        elif not user["verified"] and user["role"] != "admin":
            flash("Please verify your email OTP before logging in.", "warning")
        else:
            with db() as con:
                con.execute("UPDATE users SET failed_attempts=0,locked_until=0 WHERE id=?", (user["id"],))
            # New device detection uses stored user-agent string. Demo email is console/flash.
            new_device = bool(user["last_device"] and user["last_device"] != device)
            with db() as con:
                con.execute("UPDATE users SET last_device=? WHERE id=?", (device, user["id"]))
            session.clear()
            session["pending_login_user"] = user["id"]
            session["pending_login_device"] = device
            session["pending_new_device"] = new_device
            log_event(user["id"], email, "password_accepted_2fa_pending")
            # Demo OTP for 2FA, shown in verification page.
            otp = f"{secrets.randbelow(900000)+100000}"
            with db() as con:
                con.execute("INSERT INTO otp_verification(user_id,otp_hash,expires_at,purpose) VALUES(?,?,?,?)",
                    (user["id"], generate_password_hash(otp), int(time.time())+300, "login"))
            session["login_demo_otp"] = otp
            return redirect(url_for("login_otp"))
    return render_template("login.html")

@app.route("/login-otp", methods=["GET", "POST"])
def login_otp():
    uid = session.get("pending_login_user")
    if not uid:
        return redirect(url_for("login"))
    if request.method == "POST":
        entered = request.form.get("otp", "").strip()
        with db() as con:
            record = con.execute("SELECT * FROM otp_verification WHERE user_id=? AND purpose='login' ORDER BY id DESC LIMIT 1", (uid,)).fetchone()
        if record and int(time.time()) <= record["expires_at"] and check_password_hash(record["otp_hash"], entered):
            with db() as con:
                user = con.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
                con.execute("DELETE FROM otp_verification WHERE user_id=? AND purpose='login'", (uid,))
            is_new_device = bool(session.get("pending_new_device"))
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]
            session["last_activity"] = time.time()
            if is_new_device:
                flash("New device login detected. In demo mode this alert is shown in-app; configure SMTP for email alerts.", "warning")
            log_event(user["id"], user["email"], "successful_login")
            audit("login", f"Successful login for user {user['username']}")
            return redirect(url_for("admin_dashboard" if user["role"] == "admin" else "student_dashboard"))
        flash("Invalid or expired OTP.", "danger")
    return render_template("login_otp.html", demo_otp=session.get("login_demo_otp"))

@app.route("/logout")
@login_required
def logout():
    audit("logout", f"User {session.get('username')} logged out")
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("index"))

@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        with db() as con:
            user = con.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        # Generic message prevents account enumeration.
        if user:
            token = secrets.token_urlsafe(32)
            with db() as con:
                con.execute("INSERT INTO password_reset(user_id,token_hash,expires_at) VALUES(?,?,?)",
                    (user["id"], hashlib.sha256(token.encode()).hexdigest(), int(time.time())+900))
            session["demo_reset_token"] = token
            session["demo_reset_user_id"] = user["id"]
        flash("If the account exists, a reset link is prepared. Demo reset token is shown below.", "info")
        return render_template("forgot_password.html", demo_token=session.get("demo_reset_token"))
    return render_template("forgot_password.html", demo_token=None)

@app.route("/reset-password", methods=["GET", "POST"])
def reset_password():
    token = request.args.get("token") or request.form.get("token", "")
    if request.method == "POST":
        password = request.form.get("password", "")
        if len(password) < 8 or not any(c.isupper() for c in password) or not any(c.islower() for c in password) or not any(c.isdigit() for c in password):
            flash("Use at least 8 characters including uppercase, lowercase, and a number.", "danger")
        else:
            token_hash = hashlib.sha256(token.encode()).hexdigest()
            with db() as con:
                row = con.execute("SELECT * FROM password_reset WHERE token_hash=? AND used=0 AND expires_at>?", (token_hash, int(time.time()))).fetchone()
                if row:
                    con.execute("UPDATE users SET password_hash=? WHERE id=?", (generate_password_hash(password), row["user_id"]))
                    con.execute("UPDATE password_reset SET used=1 WHERE id=?", (row["id"],))
                    flash("Password reset successful. Please log in.", "success")
                    return redirect(url_for("login"))
            flash("Reset token is invalid or expired.", "danger")
    return render_template("reset_password.html", token=token)

@app.route("/student")
@login_required
def student_dashboard():
    if session.get("role") != "student":
        return redirect(url_for("admin_dashboard"))
    with db() as con:
        complaints = con.execute("SELECT * FROM complaints WHERE user_id=? ORDER BY created_at DESC", (session["user_id"],)).fetchall()
    return render_template("student_dashboard.html", complaints=complaints)

@app.route("/complaint/new", methods=["GET", "POST"])
@login_required
def new_complaint():
    if session.get("role") != "student":
        abort(403)
    if request.method == "POST":
        category = request.form.get("category", "")
        title = request.form.get("title", "").strip()
        description = request.form.get("description", "").strip()
        anonymous = 1 if request.form.get("anonymous") == "on" else 0
        categories = {"Cyberbullying", "Online Harassment", "Phishing/Scam", "Fake Account", "Identity Theft", "Other"}
        if category not in categories or len(title) < 4 or len(description) < 20:
            flash("Select a category; title must be 4+ characters and description 20+ characters.", "danger")
        else:
            tracking = "SC-" + secrets.token_hex(4).upper()
            with db() as con:
                cur = con.execute("INSERT INTO complaints(tracking_id,user_id,category,title,description,status,anonymous,created_at,updated_at) VALUES(?,?,?,?,?,'Submitted',?,?,?)",
                    (tracking, session["user_id"], category, title, description, anonymous, now_iso(), now_iso()))
                cid = cur.lastrowid
                f = request.files.get("evidence")
                if f and f.filename:
                    if allowed_file(f.filename):
                        original = secure_filename(f.filename)
                        stored = secrets.token_hex(16) + "_" + original
                        path = os.path.join(app.config["UPLOAD_FOLDER"], stored)
                        f.save(path)
                        digest = hashlib.sha256(open(path, "rb").read()).hexdigest()
                        con.execute("INSERT INTO evidence_files(complaint_id,original_name,stored_name,sha256,uploaded_at) VALUES(?,?,?,?,?)",
                            (cid, original, stored, digest, now_iso()))
                    else:
                        flash("Evidence file type not allowed. Complaint submitted without attachment.", "warning")
            audit("complaint_submitted", tracking)
            flash(f"Complaint submitted. Your tracking ID is {tracking}.", "success")
            return redirect(url_for("student_dashboard"))
    return render_template("new_complaint.html")

@app.route("/complaint/<int:cid>")
@login_required
def complaint_detail(cid):
    with db() as con:
        complaint = con.execute("SELECT * FROM complaints WHERE id=?", (cid,)).fetchone()
        evidence = con.execute("SELECT * FROM evidence_files WHERE complaint_id=?", (cid,)).fetchall()
    if not complaint:
        abort(404)
    if session.get("role") != "admin" and complaint["user_id"] != session["user_id"]:
        abort(403)
    return render_template("complaint_detail.html", complaint=complaint, evidence=evidence)

@app.route("/evidence/<int:eid>")
@login_required
def evidence_download(eid):
    with db() as con:
        evidence = con.execute("SELECT e.*,c.user_id FROM evidence_files e JOIN complaints c ON c.id=e.complaint_id WHERE e.id=?", (eid,)).fetchone()
    if not evidence:
        abort(404)
    if session.get("role") != "admin" and evidence["user_id"] != session["user_id"]:
        abort(403)
    return send_from_directory(app.config["UPLOAD_FOLDER"], evidence["stored_name"], as_attachment=True, download_name=evidence["original_name"])

@app.route("/admin")
@admin_required
def admin_dashboard():
    q = request.args.get("q", "").strip()
    status = request.args.get("status", "").strip()
    with db() as con:
        total = con.execute("SELECT COUNT(*) FROM complaints").fetchone()[0]
        submitted = con.execute("SELECT COUNT(*) FROM complaints WHERE status='Submitted'").fetchone()[0]
        under_review = con.execute("SELECT COUNT(*) FROM complaints WHERE status='Under Review'").fetchone()[0]
        resolved = con.execute("SELECT COUNT(*) FROM complaints WHERE status='Resolved'").fetchone()[0]
        sql = """SELECT c.*,u.username FROM complaints c LEFT JOIN users u ON c.user_id=u.id WHERE (c.tracking_id LIKE ? OR c.title LIKE ? OR c.category LIKE ? OR u.username LIKE ?)"""
        params = [f"%{q}%"]*4
        if status in {"Submitted","Under Review","Resolved","Rejected"}:
            sql += " AND c.status=?"
            params.append(status)
        sql += " ORDER BY c.created_at DESC"
        complaints = con.execute(sql, params).fetchall()
        users = con.execute("SELECT id,username,email,role,created_at,verified FROM users ORDER BY created_at DESC").fetchall()
        logs = con.execute("SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT 25").fetchall()
    return render_template("admin_dashboard.html", complaints=complaints, users=users, logs=logs,
        total=total, submitted=submitted, under_review=under_review, resolved=resolved, q=q, status=status)

@app.route("/admin/complaint/<int:cid>/status", methods=["POST"])
@admin_required
def update_status(cid):
    status = request.form.get("status", "")
    if status not in {"Submitted", "Under Review", "Resolved", "Rejected"}:
        abort(400)
    with db() as con:
        row = con.execute("SELECT tracking_id FROM complaints WHERE id=?", (cid,)).fetchone()
        if not row:
            abort(404)
        con.execute("UPDATE complaints SET status=?,updated_at=? WHERE id=?", (status, now_iso(), cid))
    audit("complaint_status_updated", f"{row['tracking_id']} -> {status}")
    flash("Complaint status updated.", "success")
    return redirect(url_for("admin_dashboard"))

@app.route("/admin/users")
@admin_required
def admin_users():
    q = request.args.get("q", "").strip()
    with db() as con:
        users = con.execute("SELECT id,username,email,role,created_at,verified FROM users WHERE username LIKE ? OR email LIKE ? ORDER BY created_at DESC",
                            (f"%{q}%", f"%{q}%")).fetchall()
    return render_template("admin_users.html", users=users, q=q)

@app.errorhandler(403)
def forbidden(e):
    return render_template("error.html", code=403, message="You do not have permission to view this page."), 403

@app.errorhandler(404)
def not_found(e):
    return render_template("error.html", code=404, message="Page or record not found."), 404

@app.errorhandler(413)
def too_large(e):
    flash("Upload exceeds the 8 MB limit.", "danger")
    return redirect(request.referrer or url_for("student_dashboard"))

init_db()
if __name__ == "__main__":
    app.run(debug=True, host="127.0.0.1", port=5000)
