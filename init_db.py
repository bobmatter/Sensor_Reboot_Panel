import os
import sqlite3
from werkzeug.security import generate_password_hash

BASE_DIR = os.path.join(os.path.expanduser("~"), "sensor_panel")
DB_PATH = os.path.join(BASE_DIR, "sensor_panel.db")

os.makedirs(BASE_DIR, exist_ok=True)

conn = sqlite3.connect(DB_PATH)
cur = conn.cursor()

# Sensors table: only metadata (no passwords)
cur.execute("""
CREATE TABLE IF NOT EXISTS sensors (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    ansible_host_name TEXT NOT NULL,
    playbook_path TEXT NOT NULL
)
""")

# Users table: login users
cur.execute("""
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('superadmin', 'user'))
)
""")

# Clear existing data (optional)
cur.execute("DELETE FROM sensors")
cur.execute("DELETE FROM users")

# Initial sensors - must match inventory names
sensors_plain = [
    {"name": "Sensor 1", "ansible_host_name": "sensor1", "playbook_path": "/opt/ansible/reboot_sensor.yml"},
    {"name": "Sensor 2", "ansible_host_name": "sensor2", "playbook_path": "/opt/ansible/reboot_sensor.yml"},
    {"name": "Sensor 3", "ansible_host_name": "sensor3", "playbook_path": "/opt/ansible/reboot_sensor.yml"},
    {"name": "Sensor 4", "ansible_host_name": "sensor4", "playbook_path": "/opt/ansible/reboot_sensor.yml"},
    {"name": "Sensor 5", "ansible_host_name": "sensor5", "playbook_path": "/opt/ansible/reboot_sensor.yml"},
    {"name": "Sensor 6", "ansible_host_name": "sensor6", "playbook_path": "/opt/ansible/reboot_sensor.yml"},
    {"name": "Sensor 7", "ansible_host_name": "sensor7", "playbook_path": "/opt/ansible/reboot_sensor.yml"},
]

for s in sensors_plain:
    cur.execute(
        "INSERT INTO sensors (name, ansible_host_name, playbook_path) VALUES (?, ?, ?)",
        (s["name"], s["ansible_host_name"], s["playbook_path"])
    )

# Initial superadmin
superadmin_username = "admin"
superadmin_password = "AdminStrongPass123"  # change to strong password

cur.execute(
    "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
    (superadmin_username, generate_password_hash(superadmin_password), "superadmin")
)

conn.commit()
conn.close()

print("DB initialized at", DB_PATH)
print("Superadmin username:", superadmin_username)
print("Superadmin password:", superadmin_password)
