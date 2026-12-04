"""
Reusable pytest fixtures. Import them into a conftest with ``from testkit.fixtures import *``
(after ``testkit.environment.configure()``).

  database   a brand-new SQLite file per test (schema + synthetic users and assets); the real
             database/security.db is never opened
  services   FakeServices patched in place of the Users, Audit and Notification services
  users      {username: user dict} of the seeded synthetic accounts
  auth       auth("admin") -> {"Authorization": "Bearer <valid JWT for admin>"}
  client     Flask test client of the service under test (needs an ``app`` fixture in the conftest)
"""
import sqlite3
from datetime import datetime, timedelta, timezone

import jwt
import pytest

from testkit.fakes import FakeServices

# Synthetic accounts only (no real people). Same roles as database/seed.py plus the extra
# accounts the ownership and status rules need.
SEED_USERS = [
    # (user_id, username, role, account_status)
    (1, "admin", "Security Administrator", "Active"),
    (2, "analyst", "Security Analyst", "Active"),
    (3, "employee", "Regular Employee", "Active"),
    (4, "auditor", "Auditor", "Active"),
    (5, "analyst2", "Security Analyst", "Active"),
    (6, "employee2", "Regular Employee", "Active"),
    (7, "suspended_analyst", "Security Analyst", "Suspended"),
    (8, "admin2", "Security Administrator", "Active"),
]

SEED_ASSETS = [
    # (asset_id, asset_name, asset_type, ip_address, criticality_level)
    (1, "Test web server", "Server", "192.0.2.10", "High"),
    (2, "Test laptop", "Workstation", "192.0.2.20", "Low"),
]


def seed(db_path):
    """Insert the synthetic users and assets into a fresh database."""
    from shared.security import crypto
    conn = sqlite3.connect(db_path)
    try:
        for user_id, username, role, status in SEED_USERS:
            email = f"{username}@example.test"
            conn.execute(
                "INSERT INTO users (user_id, full_name, username, email_encrypted, email_hash, "
                "password_hash, department, role, account_status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (user_id, f"Test {username}", username, crypto.encrypt(email), crypto.blind_index(email),
                 "not-a-real-hash", "Testing", role, status))
        for asset_id, name, asset_type, ip, criticality in SEED_ASSETS:
            conn.execute(
                "INSERT INTO assets (asset_id, asset_name, asset_type, ip_address, owner_id, department, "
                "criticality_level) VALUES (?, ?, ?, ?, 1, 'Testing', ?)",
                (asset_id, name, asset_type, ip, criticality))
        conn.commit()
    finally:
        conn.close()


@pytest.fixture
def database(tmp_path, monkeypatch):
    """A new, isolated database file for this test only."""
    import shared.db as db
    path = str(tmp_path / "test.db")
    monkeypatch.setattr(db, "DATABASE_PATH", path)
    db.init_db()
    seed(path)
    return path


@pytest.fixture
def services(database, monkeypatch):
    """Fake Users / Audit / Notification services reading the test database."""
    import shared.service_client as service_client
    fake = FakeServices(database)
    monkeypatch.setattr(service_client.requests, "request", fake)
    return fake


@pytest.fixture
def users():
    return {username: {"user_id": uid, "username": username, "role": role, "account_status": status}
            for uid, username, role, status in SEED_USERS}


@pytest.fixture
def auth(users):
    """auth('analyst') -> Authorization header with a valid token for that seeded user."""
    from shared.auth import create_token

    def _headers(username):
        token, _ = create_token(users[username])
        return {"Authorization": f"Bearer {token}"}
    return _headers


@pytest.fixture
def expired_token(users):
    """A correctly signed token whose expiry is in the past."""
    from shared.config import JWT_ALGORITHM, JWT_SECRET
    past = datetime.now(timezone.utc) - timedelta(hours=2)
    claims = {"sub": "1", "username": "admin", "role": users["admin"]["role"], "jti": "expired-test",
              "iat": past, "exp": past + timedelta(minutes=5)}
    return jwt.encode(claims, JWT_SECRET, algorithm=JWT_ALGORITHM)


@pytest.fixture
def client(app, database, services):
    """Flask test client wired to the isolated database and the fake services."""
    return app.test_client()
