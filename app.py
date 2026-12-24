import os
import sqlite3
import uuid
import secrets
import smtplib
import hashlib

from datetime import datetime, timedelta
from email.message import EmailMessage
from functools import wraps

from flask import (
    Flask, render_template, request,
    redirect, url_for, session, flash
)

from werkzeug.utils import secure_filename
from werkzeug.security import (
    generate_password_hash, check_password_hash
)


# ---------------- APP SETTINGS ----------------

app = Flask(__name__)

app.secret_key = os.environ.get(
    "SECRET_KEY", "development-only-change-this"
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE = os.path.join(BASE_DIR, "database", "items.db")
UPLOAD_FOLDER = os.path.join(BASE_DIR, "static", "uploads")

os.makedirs(os.path.dirname(DATABASE), exist_ok=True)
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024

ADMIN_USERNAME = "admin"
DEFAULT_ADMIN_PASSWORD = "admin123"

ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "gif", "webp"}


# ---------------- DATABASE ----------------

def get_db():
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    return connection


def create_database():
    con = get_db()
    cur = con.cursor()

    cur.execute("""
        CREATE TABLE IF NOT EXISTS students (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            usn TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS items (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            item_type TEXT NOT NULL,
            item_name TEXT NOT NULL,
            description TEXT,
            location TEXT,
            date TEXT,
            contact TEXT,
            image_url TEXT,
            student_id INTEGER
        )
    """)

    columns = [
        row["name"] for row in
        cur.execute("PRAGMA table_info(items)").fetchall()
    ]

    if "student_id" not in columns:
        cur.execute(
            "ALTER TABLE items ADD COLUMN student_id INTEGER"
        )

    cur.execute("""
        CREATE TABLE IF NOT EXISTS admin_credentials (
            id INTEGER PRIMARY KEY,
            password TEXT NOT NULL
        )
    """)

    admin = cur.execute(
        "SELECT * FROM admin_credentials WHERE id = 1"
    ).fetchone()

    if not admin:
        cur.execute("""
            INSERT INTO admin_credentials (id, password)
            VALUES (1, ?)
        """, (generate_password_hash(DEFAULT_ADMIN_PASSWORD),))

    cur.execute("""
        CREATE TABLE IF NOT EXISTS password_otps (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            account_type TEXT NOT NULL,
            email TEXT NOT NULL,
            otp_hash TEXT NOT NULL,
            expires_at TEXT NOT NULL
        )
    """)

    con.commit()
    con.close()


create_database()


# ---------------- EMAIL OTP ----------------

def send_otp_email(receiver_email, otp):
    sender_email = os.environ.get("SMTP_EMAIL", "").strip()
    sender_password = os.environ.get(
        "SMTP_APP_PASSWORD", ""
    ).strip()

    if not sender_email or not sender_password:
        raise ValueError("Gmail settings are not configured.")

    message = EmailMessage()
    message["Subject"] = "Lost and Found - Password Reset OTP"
    message["From"] = sender_email
    message["To"] = receiver_email

    message.set_content(f"""
Hello,

Your Lost and Found password reset OTP is:

{otp}

This OTP is valid for 5 minutes.

If you did not request this password reset, ignore this email.

Thank you,
Lost and Found Application
""")

    with smtplib.SMTP("smtp.gmail.com", 587, timeout=20) as server:
        server.starttls()
        server.login(sender_email, sender_password)
        server.send_message(message)


# ---------------- OTP HELPERS ----------------

def hash_otp(otp):
    return hashlib.sha256(otp.encode()).hexdigest()


def create_otp(account_type, email):
    otp = str(secrets.randbelow(900000) + 100000)
    expiry = datetime.utcnow() + timedelta(minutes=5)

    con = get_db()

    con.execute("""
        DELETE FROM password_otps
        WHERE account_type = ? AND email = ?
    """, (account_type, email))

    con.execute("""
        INSERT INTO password_otps
        (account_type, email, otp_hash, expires_at)
        VALUES (?, ?, ?, ?)
    """, (
        account_type,
        email,
        hash_otp(otp),
        expiry.isoformat()
    ))

    con.commit()
    con.close()

    try:
        send_otp_email(email, otp)
    except Exception:
        con = get_db()
        con.execute("""
            DELETE FROM password_otps
            WHERE account_type = ? AND email = ?
        """, (account_type, email))
        con.commit()
        con.close()
        raise


def verify_otp(account_type, email, otp):
    con = get_db()

    record = con.execute("""
        SELECT * FROM password_otps
        WHERE account_type = ? AND email = ?
        ORDER BY id DESC LIMIT 1
    """, (account_type, email)).fetchone()

    if not record:
        con.close()
        return False

    expiry = datetime.fromisoformat(record["expires_at"])

    if datetime.utcnow() > expiry:
        con.execute(
            "DELETE FROM password_otps WHERE id = ?",
            (record["id"],)
        )
        con.commit()
        con.close()
        return False

    if not secrets.compare_digest(
        record["otp_hash"], hash_otp(otp)
    ):
        con.close()
        return False

    con.execute(
        "DELETE FROM password_otps WHERE id = ?",
        (record["id"],)
    )
    con.commit()
    con.close()

    return True


# ---------------- LOGIN PROTECTION ----------------

def student_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        if "student_id" not in session:
            return redirect(url_for("student_login"))
        return function(*args, **kwargs)
    return wrapper


def admin_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        if not session.get("admin_logged_in"):
            return redirect(url_for("login"))
        return function(*args, **kwargs)
    return wrapper


# ---------------- IMAGE VALIDATION ----------------

def allowed_file(filename):
    return (
        "." in filename and
        filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS
    )


# ---------------- SAVE LOST / FOUND ITEM ----------------

def save_item(item_type):
    item_name = request.form.get("item_name", "").strip()
    description = request.form.get("description", "").strip()
    location = request.form.get("location", "").strip()
    date = request.form.get("date", "").strip()
    contact = request.form.get("contact", "").strip()

    if not all([item_name, description, location, date, contact]):
        flash("Please fill in all required fields.")
        return redirect(
            request.referrer or url_for("student_dashboard")
        )

    image_url = None
    uploaded_file = request.files.get("item_image")

    if uploaded_file and uploaded_file.filename:
        if not allowed_file(uploaded_file.filename):
            flash("Please upload a valid image.")
            return redirect(
                request.referrer or url_for("student_dashboard")
            )

        extension = secure_filename(
            uploaded_file.filename
        ).rsplit(".", 1)[1].lower()

        filename = str(uuid.uuid4()) + "." + extension

        uploaded_file.save(
            os.path.join(UPLOAD_FOLDER, filename)
        )

        image_url = url_for(
            "static", filename="uploads/" + filename
        )

    con = get_db()

    con.execute("""
        INSERT INTO items
        (item_type, item_name, description, location,
         date, contact, image_url, student_id)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        item_type,
        item_name,
        description,
        location,
        date,
        contact,
        image_url,
        session["student_id"]
    ))

    con.commit()
    con.close()

    return render_template(
        "success.html",
        item_type=item_type,
        item_name=item_name,
        description=description,
        location=location,
        date=date,
        contact=contact,
        image_url=image_url
    )


# ---------------- HOME ----------------

@app.route("/")
def home():
    return render_template("index.html")


# ---------------- STUDENT REGISTRATION ----------------

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        usn = request.form.get("usn", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not all([name, usn, email, password]):
            return render_template(
                "register.html",
                error="Fill in all fields."
            )

        con = get_db()

        try:
            con.execute("""
                INSERT INTO students (name, usn, email, password)
                VALUES (?, ?, ?, ?)
            """, (
                name,
                usn,
                email,
                generate_password_hash(password)
            ))
            con.commit()

        except sqlite3.IntegrityError:
            con.close()
            return render_template(
                "register.html",
                error="USN or email is already registered."
            )

        con.close()
        return redirect(url_for("student_login"))

    return render_template("register.html")


# ---------------- STUDENT LOGIN ----------------

@app.route("/student_login", methods=["GET", "POST"])
def student_login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        con = get_db()
        student = con.execute(
            "SELECT * FROM students WHERE email = ?",
            (email,)
        ).fetchone()
        con.close()

        if student and check_password_hash(
            student["password"], password
        ):
            session["student_id"] = student["id"]
            session["student_name"] = student["name"]
            return redirect(url_for("student_dashboard"))

        return render_template(
            "student_login.html",
            error="Invalid email or password."
        )

    return render_template("student_login.html")


# ---------------- STUDENT DASHBOARD ----------------

@app.route("/student_dashboard")
@student_required
def student_dashboard():
    return render_template("student_dashboard.html")


@app.route("/student_profile")
@student_required
def student_profile():
    con = get_db()
    student = con.execute(
        "SELECT * FROM students WHERE id = ?",
        (session["student_id"],)
    ).fetchone()
    con.close()

    return render_template("student_profile.html", student=student)


@app.route("/student_logout")
def student_logout():
    session.pop("student_id", None)
    session.pop("student_name", None)
    return redirect(url_for("home"))


# ---------------- LOST AND FOUND REPORTS ----------------

@app.route("/report_lost")
@student_required
def report_lost():
    return render_template("report_lost.html")


@app.route("/report_found")
@student_required
def report_found():
    return render_template("report_found.html")


@app.route("/submit_lost", methods=["POST"])
@student_required
def submit_lost():
    return save_item("Lost")


@app.route("/submit_found", methods=["POST"])
@student_required
def submit_found():
    return save_item("Found")


# ---------------- SEARCH AND VIEW ITEMS ----------------

@app.route("/search")
@student_required
def search():
    query = request.args.get("q", "").strip()
    items = []
    searched = bool(query)

    if query:
        con = get_db()
        items = con.execute("""
            SELECT item_type, item_name, description,
                   location, date, contact, image_url
            FROM items
            WHERE item_name LIKE ?
            ORDER BY id DESC
        """, ("%" + query + "%",)).fetchall()
        con.close()

    return render_template(
        "search.html",
        items=items,
        searched=searched
    )


@app.route("/view_all")
@student_required
def view_all():
    con = get_db()
    items = con.execute("""
        SELECT id, item_type, item_name, description,
               location, date, contact, image_url
        FROM items ORDER BY id DESC
    """).fetchall()
    con.close()

    return render_template("view_all.html", items=items)


# ---------------- STUDENT DELETE OWN REPORT ----------------

@app.route("/student_delete_item/<int:item_id>", methods=["POST"])
@student_required
def student_delete_item(item_id):
    con = get_db()

    item = con.execute("""
        SELECT image_url FROM items
        WHERE id = ? AND student_id = ?
    """, (item_id, session["student_id"])).fetchone()

    if item:
        con.execute("""
            DELETE FROM items
            WHERE id = ? AND student_id = ?
        """, (item_id, session["student_id"]))
        con.commit()

    con.close()
    return redirect(url_for("view_all"))


# ---------------- ADMIN LOGIN ----------------

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        con = get_db()
        admin = con.execute(
            "SELECT password FROM admin_credentials WHERE id = 1"
        ).fetchone()
        con.close()

        if (
            username == ADMIN_USERNAME
            and admin
            and check_password_hash(admin["password"], password)
        ):
            session["admin_logged_in"] = True
            return redirect(url_for("admin"))

        return render_template(
            "login.html",
            error="Invalid admin username or password."
        )

    return render_template("login.html")


# ---------------- FORGOT PASSWORD ----------------

@app.route("/forgot_password/<account_type>", methods=["GET", "POST"])
def forgot_password(account_type):
    if account_type not in ["student", "admin"]:
        return "Invalid account type", 404

    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()

        if not email:
            return render_template(
                "forgot_password.html",
                account_type=account_type,
                error="Please enter your email."
            )

        if account_type == "student":
            con = get_db()
            user = con.execute(
                "SELECT id FROM students WHERE email = ?",
                (email,)
            ).fetchone()
            con.close()

            if not user:
                return render_template(
                    "forgot_password.html",
                    account_type=account_type,
                    error="Email is not registered."
                )

        else:
            admin_email = os.environ.get(
                "ADMIN_EMAIL", ""
            ).strip().lower()

            if not admin_email or email != admin_email:
                return render_template(
                    "forgot_password.html",
                    account_type=account_type,
                    error="Admin email does not match."
                )

        try:
            create_otp(account_type, email)
        except Exception:
            app.logger.exception("OTP email failed")
            return render_template(
                "forgot_password.html",
                account_type=account_type,
                error="Unable to send OTP. Check email settings."
            )

        session["reset_email"] = email
        session["reset_account_type"] = account_type
        session["otp_verified"] = False

        return render_template(
            "forgot_password.html",
            account_type=account_type,
            otp_sent=True,
            message="OTP sent to your email."
        )

    return render_template(
        "forgot_password.html",
        account_type=account_type
    )


# ---------------- VERIFY OTP ----------------

@app.route("/verify_otp/<account_type>", methods=["POST"])
def verify_otp_route(account_type):
    if account_type not in ["student", "admin"]:
        return "Invalid account type", 404

    email = session.get("reset_email")

    if (
        not email
        or session.get("reset_account_type") != account_type
    ):
        return redirect(
            url_for("forgot_password", account_type=account_type)
        )

    otp = request.form.get("otp", "").strip()

    if not verify_otp(account_type, email, otp):
        return render_template(
            "forgot_password.html",
            account_type=account_type,
            otp_sent=True,
            error="Incorrect or expired OTP."
        )

    session["otp_verified"] = True

    return render_template(
        "reset_password.html",
        account_type=account_type
    )


# ---------------- RESET PASSWORD ----------------

@app.route("/reset_password/<account_type>", methods=["POST"])
def reset_password(account_type):
    if account_type not in ["student", "admin"]:
        return "Invalid account type", 404

    if (
        not session.get("otp_verified")
        or session.get("reset_account_type") != account_type
    ):
        return redirect(
            url_for("forgot_password", account_type=account_type)
        )

    email = session.get("reset_email")
    password = request.form.get("password", "")
    confirm_password = request.form.get("confirm_password", "")

    if len(password) < 8:
        return render_template(
            "reset_password.html",
            account_type=account_type,
            error="Password must contain at least 8 characters."
        )

    if password != confirm_password:
        return render_template(
            "reset_password.html",
            account_type=account_type,
            error="Passwords do not match."
        )

    con = get_db()

    if account_type == "student":
        con.execute("""
            UPDATE students SET password = ?
            WHERE email = ?
        """, (generate_password_hash(password), email))

    else:
        con.execute("""
            UPDATE admin_credentials SET password = ?
            WHERE id = 1
        """, (generate_password_hash(password),))

    con.execute("""
        DELETE FROM password_otps
        WHERE account_type = ? AND email = ?
    """, (account_type, email))

    con.commit()
    con.close()

    session.pop("reset_email", None)
    session.pop("reset_account_type", None)
    session.pop("otp_verified", None)

    flash("Password changed successfully.")

    if account_type == "student":
        return redirect(url_for("student_login"))

    return redirect(url_for("login"))


# ---------------- ADMIN DASHBOARD ----------------

@app.route("/admin")
@admin_required
def admin():
    con = get_db()
    items = con.execute("""
        SELECT id, item_type, item_name, description,
               location, date, contact, image_url
        FROM items ORDER BY id DESC
    """).fetchall()
    con.close()

    return render_template("admin.html", items=items)


@app.route("/delete_item/<int:item_id>", methods=["GET", "POST"])
@admin_required
def delete_item(item_id):
    con = get_db()

    item = con.execute(
        "SELECT image_url FROM items WHERE id = ?",
        (item_id,)
    ).fetchone()

    if item:
        con.execute(
            "DELETE FROM items WHERE id = ?",
            (item_id,)
        )
        con.commit()

    con.close()
    return redirect(url_for("admin"))


@app.route("/logout")
def logout():
    session.pop("admin_logged_in", None)
    r
