import pytest

from shared.config import ROUTE_PREFIX
from shared.errors import ValidationError
from audit_service.app import app
from audit_service.routes import normalize_action

P = ROUTE_PREFIX


# flask test client for the audit service
@pytest.fixture
def client():
    app.config["TESTING"] = True
    return app.test_client()


# a valid log body, any field can be changed
def _log_payload(user_id, **over):
    body = {
        "user_id": user_id,
        "action": "INCIDENT_CREATED",
        "description": "An incident was created during testing",
        "severity": "Information",
        "related_service": "Incidents",
    }
    body.update(over)
    return body


# the action is changed to capital letters with underscores
def test_normalize_action_uppercases_and_underscores():
    assert normalize_action("login failed") == "LOGIN_FAILED"


# a very short action raises an error
def test_normalize_action_rejects_too_short():
    with pytest.raises(ValidationError):
        normalize_action("a")


# an action that is not text raises an error
def test_normalize_action_rejects_non_string():
    with pytest.raises(ValidationError):
        normalize_action(12345)


# the admin can create a log (201)
def test_create_log_as_admin_returns_201(client, make_user, auth_header):
    admin = make_user(username="adm", role="Security Administrator")
    r = client.post(f"{P}/logs", headers=auth_header(admin), json=_log_payload(admin["user_id"]))
    assert r.status_code == 201
    assert r.get_json()["data"]["integrity"] == "verified"


# a wrong severity gives 400
def test_create_log_invalid_severity_returns_400(client, make_user, auth_header):
    admin = make_user(username="adm2", role="Security Administrator")
    r = client.post(f"{P}/logs", headers=auth_header(admin),
                    json=_log_payload(admin["user_id"], severity="Catastrophic"))
    assert r.status_code == 400


# a missing field gives 400
def test_create_log_missing_field_returns_400(client, make_user, auth_header):
    admin = make_user(username="adm3", role="Security Administrator")
    body = _log_payload(admin["user_id"])
    del body["action"]
    r = client.post(f"{P}/logs", headers=auth_header(admin), json=body)
    assert r.status_code == 400


# the auditor cannot create logs (403)
def test_auditor_cannot_create_log_returns_403(client, make_user, auth_header):
    auditor = make_user(username="aud", role="Auditor")
    r = client.post(f"{P}/logs", headers=auth_header(auditor), json=_log_payload(auditor["user_id"]))
    assert r.status_code == 403


# the admin can list the logs
def test_list_logs_as_admin_returns_200(client, make_user, auth_header):
    admin = make_user(username="adm4", role="Security Administrator")
    client.post(f"{P}/logs", headers=auth_header(admin), json=_log_payload(admin["user_id"]))
    r = client.get(f"{P}/logs", headers=auth_header(admin))
    assert r.status_code == 200
    assert r.get_json()["total"] >= 1


# an analyst cannot list all the logs (403)
def test_analyst_cannot_list_logs_returns_403(client, make_user, auth_header):
    analyst = make_user(username="ana", role="Security Analyst")
    assert client.get(f"{P}/logs", headers=auth_header(analyst)).status_code == 403


# a log that does not exist gives 404
def test_get_nonexistent_log_returns_404(client, make_user, auth_header):
    admin = make_user(username="adm5", role="Security Administrator")
    assert client.get(f"{P}/logs/999999", headers=auth_header(admin)).status_code == 404


# getting a log that exists works
def test_get_existing_log_returns_200(client, make_user, auth_header):
    admin = make_user(username="adm6", role="Security Administrator")
    created = client.post(f"{P}/logs", headers=auth_header(admin),
                          json=_log_payload(admin["user_id"])).get_json()["data"]
    r = client.get(f"{P}/logs/{created['log_id']}", headers=auth_header(admin))
    assert r.status_code == 200


# searching without any filter gives 400
def test_search_without_criteria_returns_400(client, make_user, auth_header):
    admin = make_user(username="adm7", role="Security Administrator")
    assert client.get(f"{P}/logs/search", headers=auth_header(admin)).status_code == 400


# an unknown search filter gives 400
def test_search_unknown_param_returns_400(client, make_user, auth_header):
    admin = make_user(username="adm8", role="Security Administrator")
    assert client.get(f"{P}/logs/search?colour=red", headers=auth_header(admin)).status_code == 400


# searching by severity works
def test_search_by_severity_returns_200(client, make_user, auth_header):
    admin = make_user(username="adm9", role="Security Administrator")
    client.post(f"{P}/logs", headers=auth_header(admin),
                json=_log_payload(admin["user_id"], severity="Warning"))
    r = client.get(f"{P}/logs/search?severity=Warning", headers=auth_header(admin))
    assert r.status_code == 200


# the admin can delete a log
def test_admin_deletes_log_returns_200(client, make_user, auth_header):
    admin = make_user(username="adm10", role="Security Administrator")
    created = client.post(f"{P}/logs", headers=auth_header(admin),
                          json=_log_payload(admin["user_id"])).get_json()["data"]
    r = client.delete(f"{P}/logs/{created['log_id']}", headers=auth_header(admin))
    assert r.status_code == 200


# an analyst cannot delete logs (403)
def test_analyst_cannot_delete_log_returns_403(client, make_user, auth_header):
    admin = make_user(username="adm11", role="Security Administrator")
    analyst = make_user(username="ana2", role="Security Analyst")
    created = client.post(f"{P}/logs", headers=auth_header(admin),
                          json=_log_payload(admin["user_id"])).get_json()["data"]
    r = client.delete(f"{P}/logs/{created['log_id']}", headers=auth_header(analyst))
    assert r.status_code == 403


# deleting a log that does not exist gives 404
def test_delete_nonexistent_log_returns_404(client, make_user, auth_header):
    admin = make_user(username="adm12", role="Security Administrator")
    assert client.delete(f"{P}/logs/999999", headers=auth_header(admin)).status_code == 404


# getting the logs of one user works
def test_logs_by_user_returns_records(client, make_user, auth_header):
    admin = make_user(username="adm13", role="Security Administrator")
    client.post(f"{P}/logs", headers=auth_header(admin), json=_log_payload(admin["user_id"]))
    r = client.get(f"{P}/logs/user/{admin['user_id']}", headers=auth_header(admin))
    assert r.status_code == 200
    assert r.get_json()["user_exists"] is True
