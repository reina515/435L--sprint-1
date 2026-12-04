import os
import sys
import tempfile

import pytest

# so the project folder can be imported
ROOT = os.path.dirname(os.path.abspath(__file__))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

# all the tests use a temporary database and not the real security.db
import shared.config as config
import shared.db as db

_TMP_DIR = tempfile.mkdtemp(prefix="sprint2_tests_")
_TEST_DB = os.path.join(_TMP_DIR, "test_security.db")
db.DATABASE_PATH = _TEST_DB
config.DATABASE_PATH = _TEST_DB

from shared.security import PasswordHasher, crypto, utc_now


# empties every table before each test
def _reset_database():
    db.init_db()
    conn = db.get_db()
    try:
        conn.execute("PRAGMA foreign_keys = OFF")
        tables = [r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' "
            "AND name NOT LIKE 'sqlite_%'").fetchall()]
        for table in tables:
            conn.execute(f"DELETE FROM {table}")
        conn.execute("PRAGMA foreign_keys = ON")
        conn.commit()
    finally:
        conn.close()


# every test starts with a clean database
@pytest.fixture(autouse=True)
def fresh_db():
    _reset_database()
    yield


# creates a user directly in the database for a test
@pytest.fixture
def make_user():
    def _make(username="admin", role="Security Administrator", password="Str0ng!Pass1",
              status="Active", full_name=None, email=None):
        full_name = full_name or username.title()
        email = email or f"{username}@aub.edu.lb"
        conn = db.get_db()
        try:
            cur = conn.execute(
                "INSERT INTO users (full_name, username, email_encrypted, email_hash, "
                "password_hash, department, role, account_status, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (full_name, username, crypto.encrypt(email), crypto.blind_index(email),
                 PasswordHasher.hash(password), "IT", role, status, utc_now()),
            )
            conn.commit()
            return {"user_id": cur.lastrowid, "username": username, "role": role,
                    "password": password, "email": email, "account_status": status}
        finally:
            conn.close()
    return _make


# makes the Authorization header with a token for a user
@pytest.fixture
def auth_header():
    from shared.auth import create_token

    def _header(user):
        token, _ = create_token(user)
        return {"Authorization": f"Bearer {token}"}
    return _header
