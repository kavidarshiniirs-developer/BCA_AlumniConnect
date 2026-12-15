from flask import Flask, render_template, request, redirect, session, url_for, flash
import sqlite3
import os
import re
import secrets
import hashlib
import time

from werkzeug.security import check_password_hash, generate_password_hash
from email_service import send_otp_email

app = Flask(__name__)

# Development secret key. Use a private environment variable in production.
app.secret_key = os.environ.get("SECRET_KEY", "change-this-development-key")

def get_db_connection():
    connection = sqlite3.connect("alumni.db")
    connection.row_factory = sqlite3.Row
    return connection

def update_database():

    connection = get_db_connection()

    existing_columns = [
        column["name"]
        for column in connection.execute(
            "PRAGMA table_info(users)"
        ).fetchall()
    ]

    new_columns = {
        "email_verified": "INTEGER NOT NULL DEFAULT 0",
        "reg_no": "TEXT"
    }

    for column, data_type in new_columns.items():
        if column not in existing_columns:
            connection.execute(
                f"ALTER TABLE users ADD COLUMN {column} {data_type}"
            )

    connection.commit()
    connection.close()


update_database()

@app.route("/setup-admin", methods=["GET", "POST"])
def setup_admin():

    connection = get_db_connection()

    existing_admin = connection.execute(
        "SELECT id FROM users WHERE role = 'admin'"
    ).fetchone()

    connection.close()

    if existing_admin:
        return "Admin account already exists. Setup is disabled."

    if request.method == "POST":

        name = request.form["name"].strip()
        email = request.form["email"].strip().lower()
        password = request.form["password"]
        confirm_password = request.form["confirm_password"]

        if not name or not email or not password:
            flash("All fields are required.", "error")
            return redirect(url_for("setup_admin"))

        if len(password) < 8:
            flash("Password must contain at least 8 characters.", "error")
            return redirect(url_for("setup_admin"))

        if password != confirm_password:
            flash("Passwords do not match.", "error")
            return redirect(url_for("setup_admin"))

        connection = get_db_connection()

        existing_user = connection.execute(
            "SELECT id FROM users WHERE email = ?",
            (email,)
        ).fetchone()

        if existing_user:
            connection.close()
            flash("This email is already registered.", "error")
            return redirect(url_for("setup_admin"))

        hashed_password = generate_password_hash(password)

        try:
            connection.execute("""
                INSERT INTO users
                (name, email, password, role, status)
                VALUES (?, ?, ?, ?, ?)
            """, (
                name,
                email,
                hashed_password,
                "admin",
                "approved"
            ))

            connection.commit()
            flash("Admin account created successfully! Please log in.", "success")

        except Exception:
            connection.rollback()
            flash("Unable to create Admin account.", "error")

        finally:
            connection.close()

        return redirect(url_for("login"))

    return render_template("admin_setup.html")

@app.route("/")
def home():
    return render_template("index.html")


@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        email = request.form["email"].strip().lower()
        password = request.form["password"]

        connection = get_db_connection()

        user = connection.execute(
            "SELECT * FROM users WHERE email = ?",
            (email,)
        ).fetchone()

        connection.close()

        if user and check_password_hash(user["password"], password):

            if user["status"] == "pending":
                flash("Your registration is waiting for Admin approval.")
                return redirect(url_for("login"))

            if user["status"] == "rejected":
                flash("Your registration has been rejected. Please contact the Admin.")
                return redirect(url_for("login"))

            if user["status"] == "approved":

                session.clear()
                session["user_id"] = user["id"]
                session["role"] = user["role"]

                if user["role"] == "admin":
                    return redirect(url_for("admin_dashboard"))

                elif user["role"] == "staff":
                    return redirect(url_for("staff_dashboard"))

                elif user["role"] == "alumni":
                    return redirect(url_for("alumni_dashboard"))

        flash("Invalid email or password.")

    return render_template("login.html")


@app.route("/admin-dashboard")
def admin_dashboard():

    if "user_id" not in session or session.get("role") != "admin":
        return redirect(url_for("login"))

    connection = get_db_connection()

    pending_alumni = connection.execute("""
        SELECT id, name, email, reg_no
        FROM users
        WHERE role = 'alumni' AND status = 'pending'
        ORDER BY id DESC
    """).fetchall()

    total_pending = len(pending_alumni)

    connection.close()

    return render_template(
        "admin_dashboard.html",
        pending_alumni=pending_alumni,
        total_pending=total_pending
    )

@app.route("/alumni-details")
def alumni_details():

    if "user_id" not in session or session.get("role") != "admin":
        return redirect(url_for("login"))

    connection = get_db_connection()

    search = request.args.get("search", "").strip()
    search_pattern = f"%{search}%"

    approved_alumni = connection.execute("""
        SELECT id, reg_no, name, email
        FROM users
        WHERE role = 'alumni'
        AND status = 'approved'
        AND (
            name LIKE ?
            OR email LIKE ?
            OR reg_no LIKE ?
        )
        ORDER BY name ASC
    """, (search_pattern, search_pattern, search_pattern)).fetchall()

    connection.close()

    return render_template(
        "alumni_details.html",
        approved_alumni=approved_alumni,
        search=search
    )

@app.route("/alumni-dashboard")
def alumni_dashboard():
    if "user_id" not in session or session.get("role") != "alumni":
        return redirect(url_for("login"))

    connection = get_db_connection()

    alumni = connection.execute(
        "SELECT name, email, reg_no FROM users WHERE id = ?",
        (session["user_id"],)
    ).fetchone()

    connection.close()

    return render_template("alumni_dashboard.html", alumni=alumni)

@app.route("/approve-alumni/<int:user_id>", methods=["POST"])
def approve_alumni(user_id):

    if "user_id" not in session or session.get("role") != "admin":
        return redirect(url_for("login"))

    connection = get_db_connection()

    connection.execute("""
        UPDATE users
        SET status = 'approved'
        WHERE id = ? AND role = 'alumni' AND status = 'pending'
    """, (user_id,))

    connection.commit()
    connection.close()

    flash("Alumni approved successfully!", "success")
    return redirect(url_for("admin_dashboard"))


@app.route("/reject-alumni/<int:user_id>", methods=["POST"])
def reject_alumni(user_id):

    if "user_id" not in session or session.get("role") != "admin":
        return redirect(url_for("login"))

    connection = get_db_connection()

    connection.execute("""
        UPDATE users
        SET status = 'rejected'
        WHERE id = ? AND role = 'alumni' AND status = 'pending'
    """, (user_id,))

    connection.commit()
    connection.close()

    flash("Alumni registration rejected.", "success")
    return redirect(url_for("admin_dashboard"))


@app.route("/approve-all-alumni", methods=["POST"])
def approve_all_alumni():

    if "user_id" not in session or session.get("role") != "admin":
        return redirect(url_for("login"))

    connection = get_db_connection()

    connection.execute("""
        UPDATE users
        SET status = 'approved'
        WHERE role = 'alumni' AND status = 'pending'
    """)

    connection.commit()
    connection.close()

    flash("All pending alumni have been approved!", "success")
    return redirect(url_for("admin_dashboard"))

@app.route("/send-otp", methods=["POST"])
def send_otp():

    data = request.get_json(silent=True) or {}
    email = data.get("email", "").strip().lower()

    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        return {"success": False, "message": "Enter a valid email address."}, 400

    # Prevent frequent OTP requests for the same session
    if time.time() - session.get("otp_sent_at", 0) < 60:
        return {"success": False, "message": "Please wait 60 seconds before requesting another OTP."}, 429

    otp = str(secrets.randbelow(900000) + 100000)

    try:
        send_otp_email(email, otp)

        session["otp_email"] = email
        session["otp_hash"] = hashlib.sha256(otp.encode()).hexdigest()
        session["otp_expiry"] = time.time() + 300
        session["otp_attempts"] = 0
        session["otp_sent_at"] = time.time()
        session.pop("verified_email", None)

        return {"success": True, "message": "OTP sent to your email."}

    except Exception:
        app.logger.exception("Unable to send verification email")
        return {"success": False, "message": "Unable to send OTP. Check email configuration."}, 500


@app.route("/verify-otp", methods=["POST"])
def verify_otp():

    data = request.get_json(silent=True) or {}
    email = data.get("email", "").strip().lower()
    entered_otp = data.get("otp", "").strip()

    if email != session.get("otp_email"):
        return {"success": False, "message": "Request an OTP for this email first."}, 400

    if time.time() > session.get("otp_expiry", 0):
        return {"success": False, "message": "OTP expired. Request a new OTP."}, 400

    if session.get("otp_attempts", 0) >= 5:
        return {"success": False, "message": "Too many attempts. Request a new OTP."}, 429

    session["otp_attempts"] = session.get("otp_attempts", 0) + 1

    entered_hash = hashlib.sha256(entered_otp.encode()).hexdigest()

    if entered_hash != session.get("otp_hash"):
        return {"success": False, "message": "Incorrect OTP."}, 400

    session["verified_email"] = email
    session.pop("otp_hash", None)

    return {"success": True, "message": "Email verified successfully!"}


@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        reg_no = request.form["reg_no"].strip().upper()
        email = request.form["email"].strip().lower()
        name = request.form["name"].strip()
        password = request.form["password"]
        confirm_password = request.form["confirm_password"]

        if session.get("verified_email") != email:
            flash("Please verify your email using OTP first.", "error")
            return redirect(url_for("register"))

        if not reg_no or not email or not name:
            flash("All fields are required.", "error")
            return redirect(url_for("register"))

        if password != confirm_password:
            flash("Passwords do not match.", "error")
            return redirect(url_for("register"))

        connection = get_db_connection()

        

        existing_user = connection.execute(
            "SELECT id FROM users WHERE email = ? OR reg_no = ?",
            (email, reg_no)
        ).fetchone()

        if existing_user:
            connection.close()
            flash("Email or registration number is already registered.", "error")
            return redirect(url_for("register"))

        hashed_password = generate_password_hash(password)

        try:
            connection.execute("""
    INSERT INTO users
    (name, email, password, role, status, reg_no, email_verified)
    VALUES (?, ?, ?, ?, ?, ?, ?)
""", (
    name,
    email,
    hashed_password,
    "alumni",
    "pending",
    reg_no,
    1
))
            connection.commit()

            session.pop("verified_email", None)

            flash(
                "Registration submitted! Awaiting Admin approval.",
                "success"
            )

        except Exception:
            connection.rollback()
            flash("Registration failed. Please try again.", "error")

        finally:
            connection.close()

        return redirect(url_for("register"))

    return render_template("register.html")



@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


if __name__ == "__main__":
    app.run(debug=True)
