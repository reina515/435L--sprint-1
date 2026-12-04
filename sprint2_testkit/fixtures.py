# pytest fixtures used by the asset, report and vulnerability tests
import itertools

import pytest

_counter = itertools.count(1)
ROLES = {"admin": "Security Administrator", "analyst": "Security Analyst",
         "employee": "Regular Employee", "auditor": "Auditor"}


@pytest.fixture(autouse=True)
def fresh_database(tmp_path, monkeypatch):
    # every test gets its own empty database built from database/schema.sql
    import shared.db as db
    monkeypatch.setattr(db, "DATABASE_PATH", str(tmp_path / "test.db"))
    db.init_db()
    yield


@pytest.fixture(autouse=True)
def clean_state():
    # so one test cannot leave a counter or an open circuit for the next one
    from shared.circuit_breaker import registry
    from shared.ratelimit import limiter
    limiter.reset()
    for breaker in registry.values():
        breaker.reset()
    yield


@pytest.fixture
def audit_events():
    # collects the audit events in a list instead of sending them to the audit service
    from shared import audit_client
    events = []
    audit_client.configure("test", lambda **payload: events.append(payload))
    yield events
    audit_client.configure("test", None)


def _insert_user(role_key):
    from shared.db import get_db
    n = next(_counter)
    username = f"{role_key}_{n}"
    conn = get_db()
    try:
        cur = conn.execute(
            "INSERT INTO users (full_name, username, email_encrypted, email_hash, password_hash, "
            "department, role) VALUES (?,?,?,?,?,?,?)",
            (f"Test {role_key}", username, "enc", f"hash{n}", "x", "IT", ROLES[role_key]))
        conn.commit()
        return {"user_id": cur.lastrowid, "username": username, "role": ROLES[role_key]}
    finally:
        conn.close()


@pytest.fixture
def auth():
    # auth('admin') makes a user with that role in the test database and gives back its Bearer header
    from shared.auth import create_token

    def make(role_key="admin"):
        user = _insert_user(role_key)
        token, _ = create_token(user)
        return {"Authorization": f"Bearer {token}"}
    return make


@pytest.fixture
def seed():
    # small helpers that insert rows straight into the test database
    from shared.db import get_db

    class Seed:
        def run(self, sql, params=()):
            conn = get_db()
            try:
                cur = conn.execute(sql, params)
                conn.commit()
                return cur.lastrowid
            finally:
                conn.close()

        def asset(self, name="Server 1", ip="10.0.0.1", criticality="High", department="IT",
                  asset_type="Server", status="Active"):
            return self.run(
                "INSERT INTO assets (asset_name, asset_type, ip_address, department, criticality_level, "
                "status) VALUES (?,?,?,?,?,?)", (name, asset_type, ip, department, criticality, status))

        def vulnerability(self, asset_id, cve="CVE-2021-44228", severity="Critical", cvss=9.8,
                          status="Open", title="Log4Shell"):
            return self.run(
                "INSERT INTO vulnerabilities (title, description, cve_id, cvss_score, severity, asset_id, "
                "discovery_source, status) VALUES (?,?,?,?,?,?,?,?)",
                (title, "test description", cve, cvss, severity, asset_id, "scanner", status))

        def incident(self, asset_id=None, severity="High", status="Open"):
            return self.run("INSERT INTO incidents (title, description, category, severity, asset_id, status) "
                            "VALUES (?,?,?,?,?,?)", ("Phishing", "desc", "Phishing", severity, asset_id, status))

        def threat(self, value, severity="High", threat_type="Domain", date="2026-01-01 00:00:00"):
            return self.run("INSERT INTO threats (threat_type, threat_value, severity, source, date_added) "
                            "VALUES (?,?,?,?,?)", (threat_type, value, severity, "feed", date))

        def log(self, action):
            return self.run("INSERT INTO logs (action, description, timestamp, severity, related_service, "
                            "integrity_hash) VALUES (?,?,?,?,?,?)",
                            (action, "d", "2026-01-01 00:00:00", "Information", "Test", "h"))
    return Seed()
