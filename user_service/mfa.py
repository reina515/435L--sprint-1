import uuid
from datetime import datetime, timedelta, timezone

import jwt
import pyotp

from shared.config import JWT_ALGORITHM, JWT_SECRET
from shared.db import get_db
from shared.security import crypto, utc_now

# name shown in the authenticator app and how long the mfa session lasts
MFA_ISSUER = "SIDR Platform (Reina Hani)"
MFA_SESSION_MINUTES = 5


# saves the mfa secret of each user in the user_mfa table
class MFARepository:
    # gets the mfa row of a user
    def get(self, user_id):
        conn = get_db()
        try:
            row = conn.execute("SELECT * FROM user_mfa WHERE user_id = ?", (user_id,)).fetchone()
            return dict(row) if row else None
        finally:
            conn.close()

    # checks if the user finished turning on mfa
    def is_enabled(self, user_id):
        row = self.get(user_id)
        return bool(row and row["enabled"])

    # saves a new secret, mfa stays off until the first code is checked
    def enroll(self, user_id, secret):
        conn = get_db()
        try:
            conn.execute(
                "INSERT INTO user_mfa (user_id, secret, enabled, created_at) VALUES (?, ?, 0, ?) "
                "ON CONFLICT(user_id) DO UPDATE SET secret = excluded.secret, enabled = 0, "
                "created_at = excluded.created_at, enabled_at = NULL",
                (user_id, crypto.encrypt(secret), utc_now()))
            conn.commit()
        finally:
            conn.close()

    # returns the decrypted secret of the user
    def secret_of(self, user_id):
        row = self.get(user_id)
        return crypto.decrypt(row["secret"]) if row else None

    # turns mfa on
    def enable(self, user_id):
        conn = get_db()
        try:
            conn.execute("UPDATE user_mfa SET enabled = 1, enabled_at = ? WHERE user_id = ?",
                         (utc_now(), user_id))
            conn.commit()
        finally:
            conn.close()

    # removes the mfa of the user
    def disable(self, user_id):
        conn = get_db()
        try:
            cur = conn.execute("DELETE FROM user_mfa WHERE user_id = ?", (user_id,))
            conn.commit()
            return cur.rowcount > 0
        finally:
            conn.close()


# makes a new random secret
def new_secret():
    return pyotp.random_base32()


# link the user adds to google authenticator
def provisioning_uri(secret, username):
    return pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name=MFA_ISSUER)


# checks a 6 digit code, one step before or after is allowed if the clock is a bit off
def verify_code(secret, code):
    if not isinstance(code, str) or not code.strip().isdigit():
        return False
    return pyotp.TOTP(secret).verify(code.strip(), valid_window=1)


# short token (5 minutes) given when the password is right but mfa is still needed
def issue_mfa_session(user_id):
    now = datetime.now(timezone.utc)
    claims = {"sub": str(user_id), "scope": "mfa",
              "jti": uuid.uuid4().hex, "iat": now,
              "exp": now + timedelta(minutes=MFA_SESSION_MINUTES)}
    return jwt.encode(claims, JWT_SECRET, algorithm=JWT_ALGORITHM)


# reads the mfa session and returns the user id, or None if it is wrong or expired
def decode_mfa_session(token):
    try:
        claims = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM],
                            options={"require": ["exp", "sub"]})
    except jwt.InvalidTokenError:
        return None
    if claims.get("scope") != "mfa":
        return None
    return int(claims["sub"])
