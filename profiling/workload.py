import os
import sys
import tempfile

# so the project folder can be imported
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import shared.config as config
import shared.db as db

_READY = False
_CLIENTS = {}
_ADMIN_HEADER = {}


# makes a temp database with an admin and 50 users, and fakes the calls to the other services
def setup():
    global _READY
    if _READY:
        return
    tmp = tempfile.mkdtemp(prefix="profile_")
    db.DATABASE_PATH = os.path.join(tmp, "profile.db")
    config.DATABASE_PATH = db.DATABASE_PATH
    os.environ["NOTIFICATION_PROVIDER"] = "mock"
    os.environ["NOTIFICATION_OUTBOX"] = os.path.join(tmp, "outbox.jsonl")
    db.init_db()

    from shared.auth import create_token
    from shared.security import PasswordHasher, crypto, utc_now

    conn = db.get_db()
    try:
        for i in range(51):
            role = "Security Administrator" if i == 0 else "Security Analyst"
            uname = "prof_admin" if i == 0 else f"prof_user_{i}"
            conn.execute(
                "INSERT INTO users (full_name, username, email_encrypted, email_hash, password_hash, "
                "department, role, account_status, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
                (uname.title(), uname, crypto.encrypt(f"{uname}@aub.edu.lb"),
                 crypto.blind_index(f"{uname}@aub.edu.lb"), PasswordHasher.hash("Str0ng!Pass1"),
                 "IT", role, "Active", utc_now()))
        conn.commit()
    finally:
        conn.close()

    admin = {"user_id": 1, "username": "prof_admin", "role": "Security Administrator"}
    token, _ = create_token(admin)
    _ADMIN_HEADER["Authorization"] = f"Bearer {token}"

    import user_service.routes as ur
    import audit_service.routes as ar
    import notification_service.routes as nr

    def _noop(*a, **k):
        return None

    def _local_get_user(uid):
        c = db.get_db()
        try:
            row = c.execute("SELECT user_id, username, role, account_status FROM users "
                            "WHERE user_id = ?", (uid,)).fetchone()
            return dict(row) if row else None
        finally:
            c.close()

    ur.log_event = _noop
    ur.notify = _noop
    nr.log_event = _noop
    nr.get_user = _local_get_user
    ar.log_event = _noop
    ar.get_users_by_role = lambda *a, **k: []
    ar.notify = _noop

    from user_service.app import app as user_app
    from audit_service.app import app as audit_app
    from notification_service.app import app as notif_app
    for a in (user_app, audit_app, notif_app):
        a.config["TESTING"] = True
    _CLIENTS["users"] = user_app.test_client()
    _CLIENTS["audit"] = audit_app.test_client()
    _CLIENTS["notifications"] = notif_app.test_client()
    _READY = True


# the route prefix of the services
def _p():
    return config.ROUTE_PREFIX


# registers, logs in and lists users many times
def user_workload(iterations=200):
    c = _CLIENTS["users"]
    for i in range(iterations):
        uname = f"load_{i}"
        c.post(f"{_p()}/users/register", json={
            "full_name": "Load Test", "username": uname, "email": f"{uname}@aub.edu.lb",
            "password": "Str0ng!Pass1", "department": "IT", "role": "Regular Employee"})
        c.post(f"{_p()}/users/login", json={"username": uname, "password": "Str0ng!Pass1"})
        c.get(f"{_p()}/users", headers=_ADMIN_HEADER)


# creates logs then lists and searches them
def audit_workload(iterations=200):
    c = _CLIENTS["audit"]
    for i in range(iterations):
        c.post(f"{_p()}/logs", headers=_ADMIN_HEADER, json={
            "user_id": 1, "action": "LOGIN_SUCCESS", "description": f"profiling row {i}",
            "severity": "Information", "related_service": "Users"})
    for _ in range(max(1, iterations // 4)):
        c.get(f"{_p()}/logs", headers=_ADMIN_HEADER)
        c.get(f"{_p()}/logs/search?severity=Information", headers=_ADMIN_HEADER)


# creates, lists and sends notifications
def notification_workload(iterations=200):
    c = _CLIENTS["notifications"]
    created = []
    for i in range(iterations):
        r = c.post(f"{_p()}/notifications", headers=_ADMIN_HEADER, json={
            "user_id": (i % 50) + 2, "title": f"Alert {i}",
            "message": "A security event requires your attention.",
            "notification_type": "Security Alert", "severity": "Medium"})
        if r.status_code == 201:
            created.append(r.get_json()["data"]["notification_id"])
    for nid in created[: max(1, iterations // 4)]:
        c.post(f"{_p()}/notifications/{nid}/dispatch", headers=_ADMIN_HEADER)


WORKLOADS = {"users": user_workload, "audit": audit_workload, "notifications": notification_workload}
