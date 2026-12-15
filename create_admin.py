
import sqlite3
from getpass import getpass
from werkzeug.security import generate_password_hash

connection = sqlite3.connect("alumni.db")
cursor = connection.cursor()

cursor.execute("""
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    role TEXT NOT NULL,
    status TEXT NOT NULL
)
""")

email = input("Enter Admin email: ").strip().lower()
password = getpass("Create Admin password: ")

if not email or not password:
    print("Email and password are required.")
else:
    hashed_password = generate_password_hash(password)

    try:
        cursor.execute("""
        INSERT INTO users (name, email, password, role, status)
        VALUES (?, ?, ?, ?, ?)
        """, ("BCA Admin", email, hashed_password, "admin", "approved"))

        connection.commit()
        print("Admin account created successfully!")

    except sqlite3.IntegrityError:
        print("This email already exists.")

connection.close()
