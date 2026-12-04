# adds one demo user for each role, run it inside the container:
# Get-Content tools/seed_demo_users.py | docker compose exec -T user_service python -
import sys
sys.path.insert(0, "/app")
import shared.db as db
from shared.security import PasswordHasher, crypto, utc_now

db.init_db()
PW = "Str0ng!Pass1"
accounts = [("admin_reina", "Security Administrator"), ("analyst_demo", "Security Analyst"),
            ("employee_demo", "Regular Employee"), ("auditor_demo", "Auditor")]
conn = db.get_db()
for uname, role in accounts:
    email = f"{uname}@aub.edu.lb"
    if conn.execute("SELECT 1 FROM users WHERE username=?", (uname,)).fetchone():
        continue
    conn.execute(
        "INSERT INTO users (full_name, username, email_encrypted, email_hash, password_hash, department, role, account_status, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
        (uname.replace("_", " ").title(), uname, crypto.encrypt(email), crypto.blind_index(email),
         PasswordHasher.hash(PW), "IT", role, "Active", utc_now()))
conn.commit()
print("seeded:", [a[0] for a in accounts])
