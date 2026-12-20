import os
import sqlite3
import subprocess
from flask import Flask, request, render_template_string

app = Flask(__name__)

# Intentional Vulnerability 1: Hardcoded Secret (for secret scanner testing)
API_SECRET_KEY = "sk_test_demo_hardcoded_secret_12345"


def get_db():
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT, role TEXT)")
    conn.execute("INSERT INTO users (username, role) VALUES ('alice', 'admin'), ('bob', 'user')")
    conn.commit()
    return conn


@app.route("/")
def home():
    return "Demo Vulnerable App for Security Testing (Localhost Only)"


# Intentional Vulnerability 2: SQL Injection (SQLi)
@app.route("/user")
def get_user():
    username = request.args.get("username", "")
    conn = get_db()
    # Unsafe string formatting in SQL query
    query = f"SELECT id, username, role FROM users WHERE username = '{username}'"
    rows = conn.execute(query).fetchall()
    return {"users": rows}


# Intentional Vulnerability 3: Reflected Cross-Site Scripting (XSS)
@app.route("/greet")
def greet():
    name = request.args.get("name", "Guest")
    # Unsafe rendering without escaping
    template = f"<h1>Hello, {name}!</h1>"
    return render_template_string(template)


# Intentional Vulnerability 4: Command Injection
@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    # Unsafe shell=True with user input
    output = subprocess.check_output(f"ping -n 1 {host}", shell=True, text=True)
    return {"output": output}


if __name__ == "__main__":
    # Bound to localhost only for safe local testing
    app.run(host="127.0.0.1", port=5000, debug=False)
