import os
import re
import secrets
import sqlite3
from functools import wraps

from flask import (Flask, abort, flash, g, redirect, render_template,
                   request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE = os.path.join(BASE_DIR, "db.sqlite")
DEPARTMENTS = ["Computer Applications", "Business Administration",
               "Commerce", "Science", "Arts"]
FIELDS = ["usn", "name", "email", "phone", "department", "semester", "address"]
PER_PAGE = 10

app = Flask(__name__)
# A new key on each restart logs everyone out, which avoids a separate key file
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)


# ---------- Database ----------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_error):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    with app.app_context():
        db = get_db()
        db.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password TEXT NOT NULL,
                role TEXT NOT NULL CHECK (role IN ('admin', 'student'))
            );
            CREATE TABLE IF NOT EXISTS students (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                usn TEXT NOT NULL UNIQUE COLLATE NOCASE,
                name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE COLLATE NOCASE,
                phone TEXT NOT NULL,
                department TEXT NOT NULL,
                semester INTEGER NOT NULL CHECK (semester BETWEEN 1 AND 8),
                address TEXT NOT NULL DEFAULT ''
            );
        """)
        if db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
            for username, password, role in [
                    ("admin", "admin123", "admin"),
                    ("student", "student123", "student")]:
                db.execute(
                    "INSERT INTO users (username, password, role) VALUES (?,?,?)",
                    (username, generate_password_hash(password), role))
            seed_students(db)
        db.commit()


def seed_students(db):
    names = ["Aarav", "Ananya", "Bhavana", "Chetan", "Deepa", "Farhan",
             "Ganesh", "Harini", "Kiran", "Lakshmi", "Manoj", "Neha",
             "Pooja", "Rahul", "Sneha", "Tejas", "Usha", "Vikram",
             "Yash", "Zoya", "Asha", "Naveen", "Ravi", "Meera"]
    for i, name in enumerate(names, start=1):
        db.execute(
            f"INSERT INTO students ({','.join(FIELDS)}) VALUES (?,?,?,?,?,?,?)",
            (f"SAMPLE{i:03d}", f"{name} (sample)", f"sample{i}@example.com",
             "9000000000", DEPARTMENTS[i % 5], i % 8 + 1, ""))


# ---------- Security ----------
def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def check_csrf():
    if request.method == "POST":
        token = request.form.get("csrf")
        if not token or token != session.get("csrf"):
            abort(400, "Form expired. Refresh the page and try again.")


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "username" not in session:
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @wraps(view)
    @login_required
    def wrapped(*args, **kwargs):
        if session.get("role") != "admin":
            abort(403)
        return view(*args, **kwargs)
    return wrapped


# ---------- Helpers ----------
def get_student(student_id):
    row = get_db().execute("SELECT * FROM students WHERE id = ?",
                           (student_id,)).fetchone()
    if row is None:
        abort(404)
    return row


def read_form():
    data = {f: request.form.get(f, "").strip() for f in FIELDS}
    errors = []
    if not data["usn"] or not data["name"]:
        errors.append("USN and name are required.")
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", data["email"]):
        errors.append("Enter a valid email address.")
    if not re.fullmatch(r"[0-9]{10}", data["phone"]):
        errors.append("Phone number must be 10 digits.")
    if data["department"] not in DEPARTMENTS:
        errors.append("Choose a department.")
    if data["semester"] not in [str(n) for n in range(1, 9)]:
        errors.append("Semester must be from 1 to 8.")
    for message in errors:
        flash(message, "danger")
    return data, not errors


def save(sql, values):
    db = get_db()
    try:
        db.execute(sql, values)
        db.commit()
        return True
    except sqlite3.IntegrityError:
        db.rollback()
        flash("That USN or email is already used.", "danger")
        return False


# ---------- Routes ----------
@app.route("/")
def home():
    return render_template("home.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        user = get_db().execute(
            "SELECT * FROM users WHERE username = ?",
            (request.form.get("username", "").strip(),)).fetchone()
        if user and check_password_hash(user["password"],
                                        request.form.get("password", "")):
            session.clear()
            session["username"] = user["username"]
            session["role"] = user["role"]
            flash(f"Welcome, {user['username']}!", "success")
            return redirect(url_for("dashboard"))
        flash("Wrong username or password.", "danger")
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("home"))


@app.route("/dashboard")
@login_required
def dashboard():
    db = get_db()
    by_dept = dict(db.execute(
        "SELECT department, COUNT(*) FROM students GROUP BY department").fetchall())
    by_sem = dict(db.execute(
        "SELECT semester, COUNT(*) FROM students GROUP BY semester").fetchall())
    return render_template(
        "dashboard.html",
        total=sum(by_dept.values()),
        dept_labels=DEPARTMENTS,
        dept_counts=[by_dept.get(d, 0) for d in DEPARTMENTS],
        sem_labels=[f"Sem {n}" for n in range(1, 9)],
        sem_counts=[by_sem.get(n, 0) for n in range(1, 9)])


@app.route("/students")
@login_required
def view_students():
    q = request.args.get("q", "").strip()
    department = request.args.get("department", "")
    semester = request.args.get("semester", type=int)
    where, params = [], []
    if q:
        where.append("(name LIKE ? OR usn LIKE ?)")
        params += [f"%{q}%", f"%{q}%"]
    if department:
        where.append("department = ?")
        params.append(department)
    if semester:
        where.append("semester = ?")
        params.append(semester)
    condition = " WHERE " + " AND ".join(where) if where else ""

    db = get_db()
    total = db.execute("SELECT COUNT(*) FROM students" + condition,
                       params).fetchone()[0]
    pages = max(1, (total + PER_PAGE - 1) // PER_PAGE)
    page = min(max(request.args.get("page", 1, type=int), 1), pages)
    students = db.execute(
        "SELECT * FROM students" + condition + " ORDER BY usn LIMIT ? OFFSET ?",
        params + [PER_PAGE, (page - 1) * PER_PAGE]).fetchall()
    return render_template(
        "view.html", students=students, total=total, page=page, pages=pages,
        q=q, department=department, semester=semester, departments=DEPARTMENTS)


@app.route("/students/add", methods=["GET", "POST"])
@admin_required
def add_student():
    data = {}
    if request.method == "POST":
        data, valid = read_form()
        if valid and save(
                f"INSERT INTO students ({','.join(FIELDS)}) VALUES (?,?,?,?,?,?,?)",
                [data[f] for f in FIELDS]):
            flash("Student added.", "success")
            return redirect(url_for("view_students"))
    return render_template("add.html", s=data, departments=DEPARTMENTS)


@app.route("/students/<int:student_id>/update", methods=["GET", "POST"])
@admin_required
def update_student(student_id):
    data = dict(get_student(student_id))
    if request.method == "POST":
        data, valid = read_form()
        assignments = ",".join(f"{f}=?" for f in FIELDS)
        if valid and save(f"UPDATE students SET {assignments} WHERE id=?",
                          [data[f] for f in FIELDS] + [student_id]):
            flash("Student updated.", "success")
            return redirect(url_for("view_students"))
    return render_template("update.html", s=data, departments=DEPARTMENTS)


@app.route("/students/<int:student_id>/delete", methods=["GET", "POST"])
@admin_required
def delete_student(student_id):
    student = get_student(student_id)
    if request.method == "POST":
        db = get_db()
        db.execute("DELETE FROM students WHERE id = ?", (student_id,))
        db.commit()
        flash("Student deleted.", "success")
        return redirect(url_for("view_students"))
    return render_template("delete.html", s=student)


init_db()

if __name__ == "__main__":
    app.run(debug=False)