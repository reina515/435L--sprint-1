"""
API tests - Incident Management Service endpoints through the Flask test client.
Owner: Hayam Itani (Sprint 2)

Covers: success paths, validation (400), authentication (401), role and ownership rules (403),
missing resources (404), conflicts (409), dependency outage (503), audit events and notifications.
"""
import pytest

from incident_service.tests.conftest import BASE, VALID_INCIDENT

INCIDENTS = f"{BASE}/incidents"


# --------------------------------------------------------------------------- create
def test_employee_reports_an_incident(client, auth, services):
    response = client.post(INCIDENTS, json=VALID_INCIDENT, headers=auth("employee"))
    body = response.get_json()
    assert response.status_code == 201
    assert body["data"]["status"] == "Open"
    assert body["data"]["reporter_id"] == 3            # the caller, never taken from the body
    assert body["data"]["next_allowed_status"] == "Under Investigation"
    assert "INCIDENT_CREATED" in services.actions()


def test_critical_incident_alerts_every_active_administrator(client, auth, services):
    client.post(INCIDENTS, json={**VALID_INCIDENT, "severity": "Critical"}, headers=auth("employee"))
    alerted = sorted(n["user_id"] for n in services.notifications)
    assert alerted == [1, 8]
    assert all(n["notification_type"] == "Security Alert" for n in services.notifications)


def test_critical_incident_alerts_the_administrators_at_the_same_time(client, auth, services, monkeypatch):
    """Sprint 2 optimisation: each alert waits at a barrier until the other one arrives, so this
    only passes when both alerts are in flight together (one after another would time out)."""
    import threading

    import shared.service_client as service_client
    both_in_flight = threading.Barrier(2, timeout=5)

    def notification_service_waits_for_both(method, url, **kwargs):
        if url.endswith("/notifications"):
            both_in_flight.wait()
        return services(method, url, **kwargs)

    monkeypatch.setattr(service_client.requests, "request", notification_service_waits_for_both)
    response = client.post(INCIDENTS, json={**VALID_INCIDENT, "severity": "Critical"},
                           headers=auth("employee"))
    assert response.status_code == 201
    assert sorted(n["user_id"] for n in services.notifications) == [1, 8]


def test_critical_incident_is_still_saved_when_users_service_is_down(client, auth, services):
    services.take_down("users")
    response = client.post(INCIDENTS, json={**VALID_INCIDENT, "severity": "Critical"},
                           headers=auth("employee"))
    assert response.status_code == 201
    assert services.notifications == []


@pytest.mark.parametrize("change, message", [
    ({"title": None}, "Missing required field"),
    ({"category": "Alien invasion"}, "Invalid category"),
    ({"severity": "Extreme"}, "Invalid severity"),
    ({"title": "ab"}, "at least 3"),
    ({"description": "<script>alert(1)</script>"}, "must not contain"),
    ({"asset_id": 0}, "positive integer"),
    ({"asset_id": "abc"}, "positive integer"),
    ({"asset_id": True}, "positive integer"),
    ({"priority": "high"}, "Unexpected field"),
])
def test_create_rejects_invalid_input_with_400(client, auth, change, message):
    body = {**VALID_INCIDENT, **change}
    body = {k: v for k, v in body.items() if v is not None}
    response = client.post(INCIDENTS, json=body, headers=auth("employee"))
    assert response.status_code == 400
    assert message in response.get_json()["message"]


def test_create_rejects_an_empty_body(client, auth):
    response = client.post(INCIDENTS, json={}, headers=auth("employee"))
    assert response.status_code == 400


def test_create_rejects_malformed_json(client, auth):
    response = client.post(INCIDENTS, data="{not json", content_type="application/json",
                           headers=auth("employee"))
    assert response.status_code == 400


def test_create_requires_a_json_content_type(client, auth):
    response = client.post(INCIDENTS, data="title=x", content_type="text/plain", headers=auth("employee"))
    assert response.status_code == 415


def test_create_with_unknown_asset_returns_404(client, auth):
    response = client.post(INCIDENTS, json={**VALID_INCIDENT, "asset_id": 999}, headers=auth("employee"))
    assert response.status_code == 404


@pytest.mark.parametrize("role", ["analyst", "auditor"])
def test_roles_without_create_permission_get_403(client, auth, services, role):
    response = client.post(INCIDENTS, json=VALID_INCIDENT, headers=auth(role))
    assert response.status_code == 403
    assert "UNAUTHORIZED_ACCESS" in services.actions()


# --------------------------------------------------------------------------- authentication
def test_missing_token_returns_401(client, services):
    response = client.get(INCIDENTS)
    assert response.status_code == 401
    assert "UNAUTHENTICATED_ACCESS" in services.actions()


@pytest.mark.parametrize("header", ["Bearer", "Token abc", "Bearer not.a.jwt"])
def test_malformed_or_invalid_token_returns_401(client, header):
    assert client.get(INCIDENTS, headers={"Authorization": header}).status_code == 401


def test_expired_token_returns_401(client, expired_token):
    response = client.get(INCIDENTS, headers={"Authorization": f"Bearer {expired_token}"})
    assert response.status_code == 401
    assert "expired" in response.get_json()["message"]


def test_suspended_account_is_refused_with_403(client, auth):
    assert client.get(INCIDENTS, headers=auth("suspended_analyst")).status_code == 403


# --------------------------------------------------------------------------- list and view
def test_admin_sees_all_incidents_and_employees_only_their_own(client, auth, new_incident):
    new_incident("employee")
    new_incident("employee2")
    assert client.get(INCIDENTS, headers=auth("admin")).get_json()["total"] == 2
    own = client.get(INCIDENTS, headers=auth("employee")).get_json()
    assert own["total"] == 1 and own["data"][0]["reporter_id"] == 3


def test_analyst_only_sees_assigned_incidents(client, auth, assigned_incident, new_incident):
    new_incident()   # not assigned to anyone
    mine = client.get(INCIDENTS, headers=auth("analyst")).get_json()
    assert [i["incident_id"] for i in mine["data"]] == [assigned_incident["incident_id"]]
    assert client.get(INCIDENTS, headers=auth("analyst2")).get_json()["total"] == 0


def test_list_filters_by_severity(client, auth, new_incident):
    new_incident(severity="Low")
    new_incident(severity="High")
    data = client.get(f"{INCIDENTS}?severity=high", headers=auth("admin")).get_json()
    assert data["total"] == 1 and data["data"][0]["severity"] == "High"


@pytest.mark.parametrize("query", ["?colour=red", "?status=Done", "?limit=0", "?offset=-1", "?limit=x"])
def test_list_rejects_bad_query_parameters(client, auth, query):
    assert client.get(f"{INCIDENTS}{query}", headers=auth("admin")).status_code == 400


def test_view_one_incident_with_notes(client, auth, assigned_incident):
    incident_id = assigned_incident["incident_id"]
    client.post(f"{INCIDENTS}/{incident_id}/notes", json={"content": "Checked mail gateway logs"},
                headers=auth("analyst"))
    data = client.get(f"{INCIDENTS}/{incident_id}", headers=auth("auditor")).get_json()["data"]
    assert data["notes"][0]["content"] == "Checked mail gateway logs"


def test_view_missing_incident_returns_404(client, auth):
    assert client.get(f"{INCIDENTS}/999", headers=auth("admin")).status_code == 404


@pytest.mark.parametrize("bad_id", ["abc", "0", "-5"])
def test_view_with_a_non_numeric_id_returns_400(client, auth, bad_id):
    assert client.get(f"{INCIDENTS}/{bad_id}", headers=auth("admin")).status_code == 400


def test_employee_cannot_view_someone_elses_incident(client, auth, new_incident):
    incident = new_incident("employee")
    response = client.get(f"{INCIDENTS}/{incident['incident_id']}", headers=auth("employee2"))
    assert response.status_code == 403


# --------------------------------------------------------------------------- assign
def test_admin_assigns_an_analyst_who_is_notified(client, auth, services, new_incident):
    incident = new_incident()
    response = client.put(f"{INCIDENTS}/{incident['incident_id']}/assign", json={"analyst_id": 2},
                          headers=auth("admin"))
    assert response.status_code == 200
    assert response.get_json()["data"]["assigned_analyst_id"] == 2
    assert services.notifications[-1]["user_id"] == 2
    assert services.notifications[-1]["notification_type"] == "Incident Assignment"
    assert "INCIDENT_ASSIGNED" in services.actions()


@pytest.mark.parametrize("analyst_id, status, message", [
    (3, 400, "not a Security Analyst"),     # employee
    (7, 400, "suspended"),                  # suspended analyst
    (999, 404, "not found"),                # no such user
])
def test_assign_validates_the_analyst(client, auth, new_incident, analyst_id, status, message):
    incident = new_incident()
    response = client.put(f"{INCIDENTS}/{incident['incident_id']}/assign",
                          json={"analyst_id": analyst_id}, headers=auth("admin"))
    assert response.status_code == status
    assert message in response.get_json()["message"]


def test_assign_returns_503_when_users_service_is_down(client, auth, services, new_incident):
    incident = new_incident()
    services.take_down("users")
    response = client.put(f"{INCIDENTS}/{incident['incident_id']}/assign", json={"analyst_id": 2},
                          headers=auth("admin"))
    assert response.status_code == 503
    assert "Users service is unavailable" in response.get_json()["message"]


def test_assign_missing_incident_returns_404(client, auth):
    response = client.put(f"{INCIDENTS}/999/assign", json={"analyst_id": 2}, headers=auth("admin"))
    assert response.status_code == 404


def test_only_admins_can_assign(client, auth, new_incident):
    incident = new_incident()
    response = client.put(f"{INCIDENTS}/{incident['incident_id']}/assign", json={"analyst_id": 2},
                          headers=auth("analyst"))
    assert response.status_code == 403


# --------------------------------------------------------------------------- status lifecycle
def move(client, auth, incident_id, status, user="analyst"):
    return client.put(f"{INCIDENTS}/{incident_id}/status", json={"status": status}, headers=auth(user))


def test_full_lifecycle_up_to_closed_by_an_admin(client, auth, assigned_incident):
    incident_id = assigned_incident["incident_id"]
    for status in ("Under Investigation", "Mitigated", "Resolved"):
        assert move(client, auth, incident_id, status).status_code == 200
    closed = move(client, auth, incident_id, "Closed", user="admin").get_json()
    assert closed["data"]["status"] == "Closed"
    assert closed["data"]["resolved_at"] is not None
    assert closed["previous_status"] == "Resolved"


def test_skipping_a_step_returns_400_and_is_audited(client, auth, services, assigned_incident):
    response = move(client, auth, assigned_incident["incident_id"], "Resolved")
    assert response.status_code == 400
    assert "Next allowed status: Under Investigation" in response.get_json()["message"]
    assert "INVALID_STATUS_TRANSITION" in services.actions()


def test_investigation_cannot_start_without_an_assigned_analyst(client, auth, new_incident):
    incident = new_incident()
    response = move(client, auth, incident["incident_id"], "Under Investigation", user="admin")
    assert response.status_code == 400
    assert "Assign the incident" in response.get_json()["message"]


def test_analyst_cannot_close_an_incident(client, auth, assigned_incident):
    incident_id = assigned_incident["incident_id"]
    for status in ("Under Investigation", "Mitigated", "Resolved"):
        move(client, auth, incident_id, status)
    assert move(client, auth, incident_id, "Closed").status_code == 403


def test_unassigned_analyst_cannot_change_the_status(client, auth, assigned_incident):
    response = move(client, auth, assigned_incident["incident_id"], "Under Investigation", user="analyst2")
    assert response.status_code == 403


def test_status_change_rejects_an_unknown_status(client, auth, assigned_incident):
    assert move(client, auth, assigned_incident["incident_id"], "Finished").status_code == 400


# --------------------------------------------------------------------------- notes
def test_assigned_analyst_adds_a_note(client, auth, services, assigned_incident):
    response = client.post(f"{INCIDENTS}/{assigned_incident['incident_id']}/notes",
                           json={"content": "Isolated the host"}, headers=auth("analyst"))
    assert response.status_code == 201
    assert response.get_json()["data"]["note"]["analyst_id"] == 2
    assert "INCIDENT_NOTE_ADDED" in services.actions()


def test_note_content_cannot_be_blank(client, auth, assigned_incident):
    response = client.post(f"{INCIDENTS}/{assigned_incident['incident_id']}/notes",
                           json={"content": "   "}, headers=auth("analyst"))
    assert response.status_code == 400


def test_notes_cannot_be_added_to_a_closed_incident(client, auth, assigned_incident):
    incident_id = assigned_incident["incident_id"]
    for status in ("Under Investigation", "Mitigated", "Resolved"):
        move(client, auth, incident_id, status)
    move(client, auth, incident_id, "Closed", user="admin")
    response = client.post(f"{INCIDENTS}/{incident_id}/notes", json={"content": "Late note"},
                           headers=auth("admin"))
    assert response.status_code == 409


def test_unknown_endpoint_returns_404_json(client, auth):
    response = client.get(f"{BASE}/no-such-endpoint", headers=auth("admin"))
    assert response.status_code == 404
    assert response.get_json()["status"] == "error"
