import os
import tempfile

import pytest

from shared.config import ROUTE_PREFIX
from notification_service.app import app

P = ROUTE_PREFIX


# flask test client for the notification service
@pytest.fixture
def client():
    app.config["TESTING"] = True
    return app.test_client()


# fakes the users service and writes the outbox in a temp file
@pytest.fixture(autouse=True)
def stub_and_outbox(monkeypatch):
    import shared.db as db
    import notification_service.routes as routes

    def fake_get_user(user_id):
        conn = db.get_db()
        try:
            row = conn.execute("SELECT user_id, username, role, account_status FROM users "
                               "WHERE user_id = ?", (user_id,)).fetchone()
            return dict(row) if row else None
        finally:
            conn.close()

    monkeypatch.setattr(routes, "get_user", fake_get_user)
    monkeypatch.setenv("NOTIFICATION_PROVIDER", "mock")
    monkeypatch.setenv("NOTIFICATION_OUTBOX", os.path.join(tempfile.mkdtemp(), "outbox.jsonl"))


# creates a notification to send in the tests
def _make_notification(client, make_user, auth_header):
    admin = make_user(username="admin", role="Security Administrator")
    target = make_user(username="analyst", role="Security Analyst")
    nid = client.post(f"{P}/notifications", headers=auth_header(admin), json={
        "user_id": target["user_id"], "title": "Critical alert",
        "message": "A critical incident needs your attention.",
        "notification_type": "Security Alert", "severity": "Critical",
    }).get_json()["data"]["notification_id"]
    return admin, target, nid


# sending works and is saved as Sent
def test_dispatch_success_records_sent(client, make_user, auth_header):
    admin, target, nid = _make_notification(client, make_user, auth_header)
    r = client.post(f"{P}/notifications/{nid}/dispatch", headers=auth_header(admin))
    assert r.status_code == 201
    body = r.get_json()
    assert body["delivered"] is True
    assert body["data"]["status"] == "Sent"
    assert body["data"]["channel"] == "mock-email"


# a failed send is saved as Failed and does not crash
def test_dispatch_failure_is_handled_gracefully(client, make_user, auth_header):
    admin, target, nid = _make_notification(client, make_user, auth_header)
    r = client.post(f"{P}/notifications/{nid}/dispatch", headers=auth_header(admin),
                    json={"destination": "broken@fail.test"})
    assert r.status_code == 200
    body = r.get_json()
    assert body["delivered"] is False
    assert body["data"]["status"] == "Failed"
    assert "fail" in body["data"]["detail"].lower()


# the delivery history shows the tries
def test_delivery_history_lists_attempts(client, make_user, auth_header):
    admin, target, nid = _make_notification(client, make_user, auth_header)
    client.post(f"{P}/notifications/{nid}/dispatch", headers=auth_header(admin))
    client.post(f"{P}/notifications/{nid}/dispatch", headers=auth_header(admin),
                json={"destination": "x@fail.test"})
    r = client.get(f"{P}/notifications/{nid}/deliveries", headers=auth_header(admin))
    assert r.status_code == 200
    assert r.get_json()["count"] == 2


# sending a notification that does not exist gives 404
def test_dispatch_nonexistent_returns_404(client, make_user, auth_header):
    admin = make_user(username="admin2", role="Security Administrator")
    assert client.post(f"{P}/notifications/999999/dispatch",
                       headers=auth_header(admin)).status_code == 404


# an employee cannot send notifications (403)
def test_employee_cannot_dispatch_returns_403(client, make_user, auth_header):
    admin, target, nid = _make_notification(client, make_user, auth_header)
    emp = make_user(username="emp", role="Regular Employee")
    assert client.post(f"{P}/notifications/{nid}/dispatch",
                       headers=auth_header(emp)).status_code == 403
