"""
In-process stand-ins for the Users, Audit Logging and Notification services.

``shared/service_client.py`` sends every service-to-service call through ``requests.request``.
The ``services`` fixture replaces that one function with a ``FakeServices`` object, so the real client
code (user_client, audit_client, notification_client) still runs, but nothing leaves the process.

  fake.audit_events     every audit event a service tried to write (dicts)
  fake.notifications    every notification a service tried to send (dicts)
  fake.calls            (method, path) of every call, in order
  fake.take_down("users")   simulate the Users service being unreachable (-> 503 paths)
"""
import sqlite3
from urllib.parse import urlparse

import requests

SERVICES = ("users", "audit", "notifications")


class FakeResponse:
    """The two things ServiceClient reads from a response: status_code and json()."""

    def __init__(self, status_code, body):
        self.status_code = status_code
        self._body = body

    def json(self):
        return self._body


class FakeServices:
    """Answers service-to-service calls from the test database, like the real services would."""

    def __init__(self, db_path):
        self.db_path = db_path
        self.audit_events = []
        self.notifications = []
        self.calls = []
        self.down = set()

    # ------------------------------------------------------------------ control
    def take_down(self, service):
        assert service in SERVICES, f"unknown service {service}"
        self.down.add(service)

    def bring_up(self, service):
        self.down.discard(service)

    def actions(self):
        """Audit actions written so far, e.g. ['INCIDENT_CREATED', ...]."""
        return [event["action"] for event in self.audit_events]

    # ------------------------------------------------------------------ requests.request replacement
    def __call__(self, method, url, headers=None, json=None, params=None, **_):
        path = urlparse(url).path
        self.calls.append((method, path))
        service = self._service_for(path)
        if service in self.down:
            raise requests.ConnectionError(f"{service} service is down (simulated by the test)")
        if service == "audit":
            self.audit_events.append(dict(json or {}))
            return FakeResponse(201, {"status": "success", "data": {"log_id": len(self.audit_events)}})
        if service == "notifications":
            self.notifications.append(dict(json or {}))
            return FakeResponse(201, {"status": "success",
                                      "data": {"notification_id": len(self.notifications)}})
        if service == "users":
            return self._users(path, params or {})
        return FakeResponse(404, {"status": "error", "message": "Endpoint not found"})

    @staticmethod
    def _service_for(path):
        if "/internal/users" in path:
            return "users"
        if path.endswith("/logs"):
            return "audit"
        if path.endswith("/notifications"):
            return "notifications"
        return None

    def _users(self, path, params):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        try:
            columns = "user_id, username, full_name, role, account_status"
            last = path.rstrip("/").rsplit("/", 1)[-1]
            if last.isdigit():                                  # GET /internal/users/{id}
                row = conn.execute(f"SELECT {columns} FROM users WHERE user_id = ?", (int(last),)).fetchone()
                if row is None:
                    return FakeResponse(404, {"status": "error", "message": "User not found"})
                return FakeResponse(200, {"status": "success", "data": dict(row)})
            where, args = [], []                                # GET /internal/users?role=&status=
            for column, key in (("role", "role"), ("account_status", "status")):
                if params.get(key):
                    where.append(f"{column} = ?")
                    args.append(params[key])
            clause = " AND ".join(where) or "1=1"
            rows = conn.execute(f"SELECT {columns} FROM users WHERE {clause}", args).fetchall()
            return FakeResponse(200, {"status": "success", "data": [dict(r) for r in rows]})
        finally:
            conn.close()
