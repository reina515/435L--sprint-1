import pytest

from shared.config import ROUTE_PREFIX
from notification_service.app import app
from notification_service.repository import NotificationRepository

P = ROUTE_PREFIX
repo = NotificationRepository()


# flask test client for the notification service
@pytest.fixture
def client():
    app.config["TESTING"] = True
    return app.test_client()


# fakes the users service so the tests do not need it running
@pytest.fixture(autouse=True)
def stub_user_lookup(monkeypatch):
    import shared.db as db
    import notification_service.routes as routes

    def fake_get_user(user_id):
        conn = db.get_db()
        try:
            row = conn.execute(
                "SELECT user_id, username, role, account_status FROM users WHERE user_id = ?",
                (user_id,)).fetchone()
            return dict(row) if row else None
        finally:
            conn.close()

    monkeypatch.setattr(routes, "get_user", fake_get_user)


# a valid notification body, any field can be changed
def _payload(user_id, **over):
    body = {
        "user_id": user_id,
        "title": "Incident assigned to you",
        "message": "You have been assigned incident #5 for investigation.",
        "notification_type": "Incident Assignment",
        "severity": "Medium",
    }
    body.update(over)
    return body


# the message is saved encrypted in the database
def test_repository_stores_message_encrypted_at_rest(make_user):
    import shared.db as db
    user = make_user(username="recv", role="Security Analyst")
    nid = repo.create(user["user_id"], "Title", "secret-body", "System Notification", "Low")
    conn = db.get_db()
    try:
        raw = conn.execute("SELECT message FROM notifications WHERE notification_id = ?", (nid,)).fetchone()[0]
    finally:
        conn.close()
    assert raw != "secret-body"
    assert repo.get_by_id(nid).message == "secret-body"


# the admin can create a notification (201)
def test_create_notification_as_admin_returns_201(client, make_user, auth_header):
    admin = make_user(username="admin", role="Security Administrator")
    target = make_user(username="analyst", role="Security Analyst")
    r = client.post(f"{P}/notifications", headers=auth_header(admin), json=_payload(target["user_id"]))
    assert r.status_code == 201


# a notification for a user that does not exist gives 404
def test_create_for_unknown_user_returns_404(client, make_user, auth_header):
    admin = make_user(username="admin2", role="Security Administrator")
    r = client.post(f"{P}/notifications", headers=auth_header(admin), json=_payload(999999))
    assert r.status_code == 404


# a wrong notification type gives 400
def test_create_invalid_type_returns_400(client, make_user, auth_header):
    admin = make_user(username="admin3", role="Security Administrator")
    target = make_user(username="u3", role="Security Analyst")
    r = client.post(f"{P}/notifications", headers=auth_header(admin),
                    json=_payload(target["user_id"], notification_type="Spam"))
    assert r.status_code == 400


# an employee cannot create notifications (403)
def test_employee_cannot_create_notification_returns_403(client, make_user, auth_header):
    emp = make_user(username="emp", role="Regular Employee")
    r = client.post(f"{P}/notifications", headers=auth_header(emp), json=_payload(emp["user_id"]))
    assert r.status_code == 403


# an analyst can read his own notifications
def test_analyst_can_read_own_notifications_returns_200(client, make_user, auth_header):
    admin = make_user(username="admin4", role="Security Administrator")
    analyst = make_user(username="ana", role="Security Analyst")
    client.post(f"{P}/notifications", headers=auth_header(admin), json=_payload(analyst["user_id"]))
    r = client.get(f"{P}/notifications/user/{analyst['user_id']}", headers=auth_header(analyst))
    assert r.status_code == 200
    assert r.get_json()["total"] >= 1


# an analyst cannot read the notifications of someone else (403)
def test_analyst_cannot_read_other_users_notifications_returns_403(client, make_user, auth_header):
    analyst = make_user(username="ana2", role="Security Analyst")
    other = make_user(username="other", role="Security Analyst")
    r = client.get(f"{P}/notifications/user/{other['user_id']}", headers=auth_header(analyst))
    assert r.status_code == 403


# marking a notification as read works
def test_mark_notification_read_returns_200(client, make_user, auth_header):
    admin = make_user(username="admin5", role="Security Administrator")
    analyst = make_user(username="ana3", role="Security Analyst")
    nid = client.post(f"{P}/notifications", headers=auth_header(admin),
                      json=_payload(analyst["user_id"])).get_json()["data"]["notification_id"]
    r = client.put(f"{P}/notifications/{nid}/read", headers=auth_header(analyst))
    assert r.status_code == 200
    assert r.get_json()["data"]["status"] == "Read"


# marking a notification that does not exist gives 404
def test_mark_read_not_found_returns_404(client, make_user, auth_header):
    admin = make_user(username="admin6", role="Security Administrator")
    assert client.put(f"{P}/notifications/999999/read", headers=auth_header(admin)).status_code == 404


# the auditor cannot mark notifications as read (403)
def test_auditor_cannot_mark_read_returns_403(client, make_user, auth_header):
    admin = make_user(username="admin7", role="Security Administrator")
    auditor = make_user(username="aud", role="Auditor")
    analyst = make_user(username="ana4", role="Security Analyst")
    nid = client.post(f"{P}/notifications", headers=auth_header(admin),
                      json=_payload(analyst["user_id"])).get_json()["data"]["notification_id"]
    assert client.put(f"{P}/notifications/{nid}/read", headers=auth_header(auditor)).status_code == 403


# the admin can delete a notification
def test_admin_deletes_notification_returns_200(client, make_user, auth_header):
    admin = make_user(username="admin8", role="Security Administrator")
    analyst = make_user(username="ana5", role="Security Analyst")
    nid = client.post(f"{P}/notifications", headers=auth_header(admin),
                      json=_payload(analyst["user_id"])).get_json()["data"]["notification_id"]
    assert client.delete(f"{P}/notifications/{nid}", headers=auth_header(admin)).status_code == 200


# an analyst cannot delete notifications (403)
def test_analyst_cannot_delete_notification_returns_403(client, make_user, auth_header):
    admin = make_user(username="admin9", role="Security Administrator")
    analyst = make_user(username="ana6", role="Security Analyst")
    nid = client.post(f"{P}/notifications", headers=auth_header(admin),
                      json=_payload(analyst["user_id"])).get_json()["data"]["notification_id"]
    assert client.delete(f"{P}/notifications/{nid}", headers=auth_header(analyst)).status_code == 403


# deleting a notification that does not exist gives 404
def test_delete_nonexistent_notification_returns_404(client, make_user, auth_header):
    admin = make_user(username="admin10", role="Security Administrator")
    assert client.delete(f"{P}/notifications/999999", headers=auth_header(admin)).status_code == 404
