from shared.db import get_db
from shared.security import crypto, utc_now
from user_service.models import User

UPDATABLE_COLUMNS = {"full_name", "email", "department", "role", "account_status"}


class UserRepository:
    # inserts a new user with the email encrypted and returns the new id
    def create(self, full_name, username, email, password_hash, department, role,
               account_status="Active"):
        conn = get_db()
        try:
            cur = conn.execute(
                "INSERT INTO users (full_name, username, email_encrypted, email_hash, password_hash, "
                "department, role, account_status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (full_name, username, crypto.encrypt(email), crypto.blind_index(email), password_hash,
                 department, role, account_status, utc_now()),
            )
            conn.commit()
            return cur.lastrowid
        finally:
            conn.close()

    # runs a query and wraps the row in a User
    def _fetch_one(self, sql, params):
        conn = get_db()
        try:
            row = conn.execute(sql, params).fetchone()
            return User(row) if row else None
        finally:
            conn.close()

    # finds a user by id
    def get_by_id(self, user_id):
        return self._fetch_one("SELECT * FROM users WHERE user_id = ?", (user_id,))

    # finds a user by username, capital letters do not matter
    def get_by_username(self, username):
        return self._fetch_one("SELECT * FROM users WHERE username = ?", (username,))

    # finds a user by email using the email hash
    def get_by_email(self, email):
        return self._fetch_one("SELECT * FROM users WHERE email_hash = ?", (crypto.blind_index(email),))

    # checks if some other user already uses this email
    def email_taken(self, email, exclude_user_id=None):
        user = self.get_by_email(email)
        return user is not None and user.user_id != exclude_user_id

    # lists users with paging, and can filter by role or status
    def list_all(self, limit=100, offset=0, role=None, status=None):
        sql, params = "SELECT * FROM users WHERE 1=1", []
        if role:
            sql += " AND role = ?"
            params.append(role)
        if status:
            sql += " AND account_status = ?"
            params.append(status)
        sql += " ORDER BY user_id LIMIT ? OFFSET ?"
        params += [limit, offset]
        conn = get_db()
        try:
            return [User(r) for r in conn.execute(sql, params).fetchall()]
        finally:
            conn.close()

    # how many users there are in total
    def count(self):
        conn = get_db()
        try:
            return conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        finally:
            conn.close()

    # lists users with paging and also gets the total count, all in one connection
    def list_with_total(self, limit=100, offset=0, role=None, status=None):
        clause, params = "1=1", []
        if role:
            clause += " AND role = ?"
            params.append(role)
        if status:
            clause += " AND account_status = ?"
            params.append(status)
        conn = get_db()
        try:
            rows = [User(r) for r in conn.execute(
                f"SELECT * FROM users WHERE {clause} ORDER BY user_id LIMIT ? OFFSET ?",
                params + [limit, offset]).fetchall()]
            total = conn.execute(f"SELECT COUNT(*) FROM users WHERE {clause}", params).fetchone()[0]
            return rows, total
        finally:
            conn.close()

    # saves the changed fields of a user and updates updated_at
    def update(self, user_id, changes):
        columns, params = [], []
        for column, value in changes.items():
            if column not in UPDATABLE_COLUMNS:
                raise ValueError(f"Column {column} cannot be updated")
            if column == "email":
                columns += ["email_encrypted = ?", "email_hash = ?"]
                params += [crypto.encrypt(value), crypto.blind_index(value)]
            else:
                columns.append(f"{column} = ?")
                params.append(value)
        columns.append("updated_at = ?")
        params += [utc_now(), user_id]
        conn = get_db()
        try:
            conn.execute(f"UPDATE users SET {', '.join(columns)} WHERE user_id = ?", params)
            conn.commit()
        finally:
            conn.close()

    # deletes the user and returns True if a row was removed
    def delete(self, user_id):
        conn = get_db()
        try:
            cur = conn.execute("DELETE FROM users WHERE user_id = ?", (user_id,))
            conn.commit()
            return cur.rowcount > 0
        finally:
            conn.close()

    # adds one to the failed login counter and returns the new count
    def record_failed_login(self, user_id):
        conn = get_db()
        try:
            conn.execute("UPDATE users SET failed_login_attempts = failed_login_attempts + 1 "
                         "WHERE user_id = ?", (user_id,))
            conn.commit()
            return conn.execute("SELECT failed_login_attempts FROM users WHERE user_id = ?",
                                (user_id,)).fetchone()[0]
        finally:
            conn.close()

    # after a good login the counter goes back to 0 and last_login is saved
    def record_successful_login(self, user_id):
        conn = get_db()
        try:
            conn.execute("UPDATE users SET failed_login_attempts = 0, last_login = ? WHERE user_id = ?",
                         (utc_now(), user_id))
            conn.commit()
        finally:
            conn.close()
