import os
import sqlite3
import uuid

from functools import wraps
from flask import (
    Flask, render_template, request,
    redirect, url_for, session, flash
)
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash


app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY","development-only-key")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE = os.path.join(BASE_DIR, "database", "items.db")
UPLOAD_FOLDER = os.path.join(BASE_DIR, "static", "uploads")

os.makedirs(os.path.dirname(DATABASE), exist_ok=True)
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024

ADMIN_USERNAME = "admin"
ADMIN_PASSWORD = "admin123"

ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "gif", "webp"}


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

    # Add ownership column to an older items table if necessary.
    columns = [
        row["name"] for row in
        cur.execute("PRAGMA table_info(items)").fetchall()
    ]

    if "student_id" not in columns:
        cur.execute("ALTER TABLE items ADD COLUMN student_id INTEGER")

    con.commit()
    con.close()


create_database()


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


def allowed_file(filename):
    return (
        "." in filename and
        filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS
    )


def save_item(item_type):
    item_name = request.form.get("item_name", "").strip()
    description = request.form.get("description", "").strip()
    location = request.form.get("location", "").strip()
    date = request.form.get("date", "").strip()
    contact = request.form.get("contact", "").strip()

    if not all([item_name, description, location, date, contact]):
        flash("Please fill in all required fields.")
        return redirect(request.referrer or url_for("student_dashboard"))

    image_url = None
    uploaded_file = request.files.get("item_image")

    if uploaded_file and uploaded_file.filename:
        if not allowed_file(uploaded_file.filename):
            flash("Please upload a valid image.")
            return redirect(request.referrer or url_for("student_dashboard"))

        extension = secure_filename(uploaded_file.filename).rsplit(".", 1)[1].lower()
        filename = str(uuid.uuid4()) + "." + extension
        uploaded_file.save(os.path.join(UPLOAD_FOLDER, filename))
        image_url = url_for("static", filename="uploads/" + filename)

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


@app.route("/")
def home():
    return render_template("index.html")


# ---------------- STUDENT REGISTRATION ----------------

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        usn = request.form.get("usn", "").strip()
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")

        if not all([name, usn, email, password]):
            return render_template("register.html", error="Fill in all fields.")

        con = get_db()

        try:
            con.execute("""
                INSERT INTO students (name, usn, email, password)
                VALUES (?, ?, ?, ?)
            """, (
                name, usn, email,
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
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")

        con = get_db()
        student = con.execute(
            "SELECT * FROM students WHERE email = ?",
            (email,)
        ).fetchone()
        con.close()

        if student and check_password_hash(student["password"], password):
            session["student_id"] = student["id"]
            session["student_name"] = student["name"]
            return redirect(url_for("student_dashboard"))

        return render_template(
            "student_login.html",
            error="Invalid email or password."
        )

    return render_template("student_login.html")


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
    item = con.execute(
        "SELECT image_url FROM items WHERE id = ? AND student_id = ?",
        (item_id, session["student_id"])
    ).fetchone()

    if item:
        con.execute(
            "DELETE FROM items WHERE id = ? AND student_id = ?",
            (item_id, session["student_id"])
        )
        con.commit()

    con.close()
    return redirect(url_for("view_all"))


# ---------------- ADMIN LOGIN ----------------

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        if username == ADMIN_USERNAME and password == ADMIN_PASSWORD:
            session["admin_logged_in"] = True
            return redirect(url_for("admin"))

        return render_template("login.html", error="Invalid admin username or password.")

    return render_template("login.html")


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
        con.execute("DELETE FROM items WHERE id = ?", (item_id,))
        con.commit()

    con.close()
    return redirect(url_for("admin"))


@app.route("/logout")
def logout():
    session.pop("admin_logged_in", None)
    return redirect(url_for("home"))


if __name__ == "__main__":
    app.run(debug=True)
