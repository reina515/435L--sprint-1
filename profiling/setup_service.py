"""
Setup used by the profiler.py scripts (Sprint 2, part 4 - same method as Lab 9).
Owner: Hayam Itani

start_service("incident") gives a Flask test client for the real service code on a temporary
database filled with synthetic data, so profiling never touches database/security.db or the real
.env secrets. The Users, Audit Logging and Notification services are replaced by testkit's fakes,
which wait 5 ms per call like a network round trip between two services.
"""
import os
import random
import sys
import tempfile
import time

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from testkit import environment  # noqa: E402

environment.configure()   # throw-away secrets and a temporary folder, before 'shared' is imported

import hashlib  # noqa: E402

import requests  # noqa: E402

import shared.db as shared_db  # noqa: E402
from shared.auth import create_token  # noqa: E402
from shared.security import crypto  # noqa: E402
from testkit.fakes import FakeServices  # noqa: E402
from testkit.fixtures import SEED_USERS, seed as seed_base_users  # noqa: E402

BASE = "/hayam-itani"
SERVICE_DELAY_SECONDS = 0.005
SEVERITIES = ["Low", "Medium", "High", "Critical"]
CATEGORIES = ["Malware", "Phishing", "Unauthorized Access", "Data Leakage", "Denial of Service",
              "Account Compromise", "Other"]


class SlowFakeServices(FakeServices):
    """The fake Users/Audit/Notification services, with a 5 ms delay per call."""

    def __call__(self, *args, **kwargs):
        time.sleep(SERVICE_DELAY_SECONDS)
        return super().__call__(*args, **kwargs)


class Service:
    """Sends requests to the service as one of the synthetic users."""

    def __init__(self, client, users):
        self.client = client
        self.headers = {name: {"Authorization": f"Bearer {create_token(user)[0]}"}
                        for name, user in users.items()}

    def call(self, method, path, user, json=None, expect=(200,)):
        response = self.client.open(path, method=method, json=json, headers=self.headers[user])
        if response.status_code not in expect:
            raise RuntimeError(f"{method} {path} as {user} -> {response.status_code} "
                               f"{(response.get_json() or {}).get('message')}")
        return response.get_json()


# ---------------------------------------------------------------- synthetic data
def _add_users(conn, users):
    for user_id, username, role in users:
        email = f"{username}@example.test"
        conn.execute(
            "INSERT INTO users (user_id, full_name, username, email_encrypted, email_hash, password_hash, "
            "department, role, account_status) VALUES (?, ?, ?, ?, ?, 'not-a-real-hash', 'Testing', ?, 'Active')",
            (user_id, f"Test {username}", username, crypto.encrypt(email), crypto.blind_index(email), role))


def seed_incidents(conn, rng):
    """1,500 incidents with ~6,000 notes. 1-10: Open, not assigned. 11-20: Open, assigned to
    'analyst'. 21-30: Under Investigation, assigned to 'analyst'. The rest are random."""
    _add_users(conn, [(9, "analyst3", "Security Analyst"), (10, "analyst4", "Security Analyst"),
                      (11, "admin3", "Security Administrator"), (12, "admin4", "Security Administrator")])
    conn.executemany("INSERT INTO assets (asset_id, asset_name, asset_type, ip_address, owner_id, department, "
                     "criticality_level) VALUES (?, ?, 'Server', ?, 1, 'IT', 'High')",
                     [(i, f"Synthetic asset {i}", f"192.0.2.{i}") for i in range(3, 11)])
    notes = []
    for incident_id in range(1, 1501):
        if incident_id <= 30:
            status = "Open" if incident_id <= 20 else "Under Investigation"
            analyst = None if incident_id <= 10 else 2
        else:
            status = rng.choice(["Open", "Under Investigation", "Mitigated", "Resolved", "Closed"])
            analyst = rng.choice([2, 5, 9, 10])
        created = f"2026-{rng.randint(1, 11):02d}-{rng.randint(1, 28):02d} 09:00:00"
        conn.execute(
            "INSERT INTO incidents (incident_id, title, description, category, severity, reporter_id, asset_id, "
            "status, assigned_analyst_id, created_at) VALUES (?, ?, ?, ?, ?, 3, ?, ?, ?, ?)",
            (incident_id, f"Synthetic incident {incident_id}", "Synthetic description for profiling only.",
             rng.choice(CATEGORIES), rng.choice(SEVERITIES), rng.randint(1, 10), status, analyst, created))
        notes += [(incident_id, analyst or 1, f"Synthetic note {n + 1}.", created) for n in range(rng.randint(0, 8))]
    conn.executemany("INSERT INTO investigation_notes (incident_id, analyst_id, content, created_at) "
                     "VALUES (?, ?, ?, ?)", notes)


def seed_threats(conn, rng):
    """6,000 indicators (IP addresses, domains, file hashes, malware signatures) and 12 analysts."""
    _add_users(conn, [(9 + i, f"analyst{3 + i}", "Security Analyst") for i in range(10)])
    rows = [("IP Address", f"10.{i // 250}.{(i * 37) % 250}.{i % 250}") for i in range(2500)]
    rows += [("Domain", f"{rng.choice(['login', 'secure', 'billing', 'cdn'])}-{i}.example") for i in range(2000)]
    rows += [("File Hash", hashlib.sha256(f"sample-{i}".encode()).hexdigest()) for i in range(1200)]
    rows += [("Malware Signature", f"Synthetic family {i % 40} variant {i}") for i in range(300)]
    conn.executemany(
        "INSERT INTO threats (threat_type, threat_value, description, severity, source, date_added) "
        "VALUES (?, ?, 'Synthetic indicator for profiling only.', ?, ?, '2026-11-01 12:00:00')",
        [(t, v, rng.choice(SEVERITIES), rng.choice(["Partner CERT feed", "Internal SOC", "OSINT blocklist"]))
         for t, v in rows])


def seed_playbooks(conn, rng):
    """300 playbooks with 10 steps each. Playbooks 1-10: every step still Pending."""
    _add_users(conn, [(9, "analyst3", "Security Analyst"), (10, "analyst4", "Security Analyst")])
    actions = []
    for playbook_id in range(1, 301):
        category = rng.choice(CATEGORIES)
        conn.execute("INSERT INTO playbooks (playbook_id, name, description, incident_category, severity, "
                     "created_by, created_at) VALUES (?, ?, 'Synthetic playbook for profiling only.', ?, ?, 1, "
                     "'2026-10-01 09:00:00')",
                     (playbook_id, f"{category} response v{playbook_id}", category, rng.choice(SEVERITIES)))
        done = 0 if playbook_id <= 10 else rng.randint(0, 10)
        for step in range(1, 11):
            status = "Completed" if step <= done else "Pending"
            actions.append((playbook_id, f"Synthetic step {step}", step, status, rng.choice([None, 2, 5, 9]),
                            "2026-11-01 10:00:00" if status == "Completed" else None))
    conn.executemany("INSERT INTO response_actions (playbook_id, description, step_number, status, "
                     "assigned_user_id, completed_at) VALUES (?, ?, ?, ?, ?, ?)", actions)


SEEDS = {"incident": seed_incidents, "threat": seed_threats, "playbook": seed_playbooks}


# ---------------------------------------------------------------- start
def start_service(name):
    """Fresh database + fakes + the service's Flask app. Returns a Service."""
    import sqlite3

    shared_db.DATABASE_PATH = os.path.join(tempfile.mkdtemp(prefix=f"profiling-{name}-"), "profiling.db")
    shared_db.init_db()
    seed_base_users(shared_db.DATABASE_PATH)
    conn = sqlite3.connect(shared_db.DATABASE_PATH)
    SEEDS[name](conn, random.Random(435))     # same data on every run
    conn.commit()
    users = {username: {"user_id": uid, "username": username, "role": role, "account_status": status}
             for uid, username, role, status in SEED_USERS}
    users.update({row[1]: {"user_id": row[0], "username": row[1], "role": row[2], "account_status": "Active"}
                  for row in conn.execute("SELECT user_id, username, role FROM users WHERE user_id > 8")})
    conn.close()

    requests.request = SlowFakeServices(shared_db.DATABASE_PATH)   # shared/service_client.py uses it
    app = __import__(f"{name}_service.app", fromlist=["app"]).app
    return Service(app.test_client(), users)
