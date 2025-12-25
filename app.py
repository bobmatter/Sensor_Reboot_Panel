from datetime import datetime, timedelta
from flask import redirect, url_for, session
import os
import sqlite3
import subprocess
from functools import wraps

from flask import (
    Flask, render_template, request, redirect,
    url_for, session, jsonify
)
from werkzeug.security import check_password_hash, generate_password_hash

# Paths
BASE_DIR = os.path.join(os.path.expanduser("~"), "sensor_panel")
DB_PATH = os.path.join(BASE_DIR, "sensor_panel.db")

ANSIBLE_DIR = "/opt/ansible"
INVENTORY = os.path.join(ANSIBLE_DIR, "inventory.ini")
VAULT_PASS_FILE = os.path.join(ANSIBLE_DIR, ".vault_pass.txt")

app = Flask(__name__)
app.permanent_session_lifetime = timedelta(minutes=5)
# Change this to a long random string in real use
app.secret_key = "change_this_flask_session_secret"


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def get_current_user():
    return session.get("user")


def login_required(f):
    @wraps(f)
    def wrapped(*args, **kwargs):
        if "user" not in session:
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return wrapped


def superadmin_required(f):
    @wraps(f)
    def wrapped(*args, **kwargs):
        user = get_current_user()
        if not user or user.get("role") != "superadmin":
            return "Forbidden", 403
        return f(*args, **kwargs)
    return wrapped


def session_timeout_check():
    if "user" in session:
       now = datetime.utcnow()

       last_activity = session.get("last-activity")
       if last_activity:
          last_activity = datetime.fromisoformat(last_activity)
          if now - last_activity > app.permanent_session_lifetime:
              session.clear()
              return redirect(url_for("login"))

       session["last_activity"] = now.isoformat()

@app.route("/")
def root():
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        conn = get_db()
        row = conn.execute(
            "SELECT id, username, password_hash, role FROM users WHERE username = ?",
            (username,)
        ).fetchone()
        conn.close()

        if row and check_password_hash(row["password_hash"], password):
            session.permanent = True
            session["user"] = {
                "id": row["id"],
                "username": row["username"],
                "role": row["role"],
            }
            return redirect(url_for("panel"))
        else:
            error = "Invalid username or password"

    return render_template("login.html", error=error)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/panel")
@login_required
def panel():
    conn = get_db()
    sensors = conn.execute(
        "SELECT id, name FROM sensors ORDER BY id"
    ).fetchall()
    conn.close()
    return render_template("index.html", sensors=sensors)


@app.route("/reboot/<int:sensor_id>", methods=["POST"])
@login_required
def reboot(sensor_id):
    conn = get_db()
    row = conn.execute(
        "SELECT * FROM sensors WHERE id = ?",
        (sensor_id,)
    ).fetchone()
    conn.close()

    if row is None:
        return jsonify({"status": "error", "details": "Unknown sensor"}), 404

    host_limit = row["ansible_host_name"]
    playbook = row["playbook_path"]

    cmd = [
        "ansible-playbook",
        playbook,
        "-i", INVENTORY,
        "--limit", host_limit,
        "--vault-password-file", VAULT_PASS_FILE,
    ]

    result = subprocess.run(cmd, capture_output=True, text=True)

    if result.returncode != 0:
        return jsonify({
            "status": "error",
            "details": result.stderr
        }), 500

    return jsonify({"status": "ok"})


@app.route("/admin/users", methods=["GET", "POST"])
@superadmin_required
def manage_users():
    conn = get_db()

    if request.method == "POST":
        # If delete_id is present, handle delete
        delete_id = request.form.get("delete_id")
        if delete_id:
            try:
                conn.execute(
                    "DELETE FROM users WHERE id = ? AND role != 'superadmin'",
                    (int(delete_id),),
                )
                conn.commit()
            except Exception:
                # ignore any delete error silently
                pass
        else:
            # Otherwise handle add user
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            role = request.form.get("role", "user")

            if username and password and role in ("superadmin", "user"):
                try:
                    conn.execute(
                        "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
                        (username, generate_password_hash(password), role)
                    )
                    conn.commit()
                except sqlite3.IntegrityError:
                    # username already exists
                    pass

    users = conn.execute(
        "SELECT id, username, role FROM users ORDER BY id"
    ).fetchall()
    conn.close()
    return render_template("users.html", users=users)


if __name__ == "__main__":
    # 0.0.0.0 so other machines on LAN can reach it
    app.run(host="0.0.0.0", port=5000)

