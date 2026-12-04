"""
API tests - Threat Intelligence Service endpoints through the Flask test client.
Owner: Hayam Itani (Sprint 2)
"""
import pytest

from threat_service.tests.conftest import BASE, VALID_THREAT

THREATS = f"{BASE}/threats"


# --------------------------------------------------------------------------- create
def test_admin_adds_an_indicator(client, auth, services):
    response = client.post(THREATS, json=VALID_THREAT, headers=auth("admin"))
    assert response.status_code == 201
    assert response.get_json()["data"]["threat_value"] == "login-update.example"
    assert "THREAT_CREATED" in services.actions()
    assert services.notifications == []               # Medium: no alert


@pytest.mark.parametrize("severity", ["High", "Critical"])
def test_high_and_critical_indicators_alert_every_active_analyst(client, auth, services, severity):
    client.post(THREATS, json={**VALID_THREAT, "severity": severity}, headers=auth("admin"))
    alerted = sorted(n["user_id"] for n in services.notifications)
    assert alerted == [2, 5]                          # the suspended analyst (7) is not alerted
    assert {n["notification_type"] for n in services.notifications} == {"Threat Alert"}


def test_analysts_are_alerted_at_the_same_time(client, auth, services, monkeypatch):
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
    response = client.post(THREATS, json={**VALID_THREAT, "severity": "Critical"}, headers=auth("admin"))
    assert response.status_code == 201
    assert sorted(n["user_id"] for n in services.notifications) == [2, 5]


def test_indicator_is_saved_even_if_the_alert_cannot_be_sent(client, auth, services):
    services.take_down("users")
    response = client.post(THREATS, json={**VALID_THREAT, "severity": "Critical"}, headers=auth("admin"))
    assert response.status_code == 201


def test_duplicate_indicator_returns_409_even_with_different_letter_case(client, auth, new_threat):
    existing = new_threat()
    response = client.post(THREATS, json={**VALID_THREAT, "threat_value": "LOGIN-UPDATE.Example."},
                           headers=auth("admin"))
    assert response.status_code == 409
    assert f"threat id {existing['threat_id']}" in response.get_json()["message"]


@pytest.mark.parametrize("change, message", [
    ({"threat_type": "Phone Number"}, "Invalid threat_type"),
    ({"threat_type": "IP Address", "threat_value": "999.1.1.1"}, "Invalid IP address"),
    ({"threat_type": "File Hash", "threat_value": "abc"}, "Invalid file hash"),
    ({"severity": "Severe"}, "Invalid severity"),
    ({"source": "x"}, "at least 2"),
    ({"confidence": 90}, "Unexpected field"),
])
def test_create_rejects_invalid_input_with_400(client, auth, change, message):
    response = client.post(THREATS, json={**VALID_THREAT, **change}, headers=auth("admin"))
    assert response.status_code == 400
    assert message in response.get_json()["message"]


def test_create_reports_every_missing_field(client, auth):
    response = client.post(THREATS, json={"threat_type": "Domain"}, headers=auth("admin"))
    assert response.status_code == 400
    assert "threat_value" in response.get_json()["message"]


@pytest.mark.parametrize("role", ["analyst", "auditor", "employee"])
def test_only_admins_can_add_indicators(client, auth, role):
    assert client.post(THREATS, json=VALID_THREAT, headers=auth(role)).status_code == 403


def test_adding_without_a_token_returns_401(client):
    assert client.post(THREATS, json=VALID_THREAT).status_code == 401


# --------------------------------------------------------------------------- list, view, search
@pytest.mark.parametrize("role, status", [("admin", 200), ("analyst", 200), ("auditor", 200),
                                          ("employee", 403)])
def test_list_permissions(client, auth, new_threat, role, status):
    new_threat()
    assert client.get(THREATS, headers=auth(role)).status_code == status


def test_list_is_empty_on_a_new_database(client, auth):
    body = client.get(THREATS, headers=auth("analyst")).get_json()
    assert body["total"] == 0 and body["message"] == "No threat indicators stored yet"


def test_view_one_and_missing(client, auth, new_threat):
    threat = new_threat()
    assert client.get(f"{THREATS}/{threat['threat_id']}", headers=auth("analyst")).status_code == 200
    assert client.get(f"{THREATS}/999", headers=auth("analyst")).status_code == 404
    assert client.get(f"{THREATS}/abc", headers=auth("analyst")).status_code == 400


def test_search_by_type_and_partial_value(client, auth, new_threat):
    new_threat()
    new_threat(threat_type="IP Address", threat_value="203.0.113.9")
    body = client.get(f"{THREATS}/search?type=domain&value=login", headers=auth("analyst")).get_json()
    assert body["total"] == 1 and body["filters"]["threat_type"] == "Domain"


def test_search_without_criteria_returns_400(client, auth):
    assert client.get(f"{THREATS}/search", headers=auth("analyst")).status_code == 400


def test_search_with_unknown_parameter_returns_400(client, auth):
    response = client.get(f"{THREATS}/search?country=LB", headers=auth("analyst"))
    assert response.status_code == 400
    assert "allowed_parameters" in response.get_json()["details"]


def test_search_with_no_match_returns_200_and_an_empty_list(client, auth, new_threat):
    new_threat()
    body = client.get(f"{THREATS}/search?value=nothing-like-this", headers=auth("analyst")).get_json()
    assert body["data"] == [] and body["total"] == 0


def test_sql_injection_attempt_in_search_is_treated_as_text(client, auth, new_threat):
    new_threat()
    response = client.get(f"{THREATS}/search?value=' OR '1'='1", headers=auth("analyst"))
    assert response.status_code == 200
    assert response.get_json()["total"] == 0


# --------------------------------------------------------------------------- update
def test_update_returns_the_previous_values(client, auth, services, new_threat):
    threat = new_threat()
    response = client.put(f"{THREATS}/{threat['threat_id']}", json={"severity": "Critical"},
                          headers=auth("admin"))
    body = response.get_json()
    assert response.status_code == 200
    assert body["data"]["severity"] == "Critical" and body["previous"] == {"severity": "Medium"}
    assert "THREAT_UPDATED" in services.actions()


def test_update_with_identical_values_changes_nothing(client, auth, services, new_threat):
    threat = new_threat()
    response = client.put(f"{THREATS}/{threat['threat_id']}", json={"severity": "medium"},
                          headers=auth("admin"))
    assert response.status_code == 200
    assert response.get_json()["message"].startswith("No changes")
    assert "THREAT_UPDATED" not in services.actions()


@pytest.mark.parametrize("body", [{"threat_value": "other.example"}, {"threat_type": "IP Address"}])
def test_identifying_fields_cannot_be_updated(client, auth, new_threat, body):
    threat = new_threat()
    response = client.put(f"{THREATS}/{threat['threat_id']}", json=body, headers=auth("admin"))
    assert response.status_code == 400
    assert "cannot be changed" in response.get_json()["message"]


def test_update_missing_indicator_returns_404(client, auth):
    assert client.put(f"{THREATS}/999", json={"severity": "Low"}, headers=auth("admin")).status_code == 404


def test_analyst_cannot_update(client, auth, new_threat):
    threat = new_threat()
    response = client.put(f"{THREATS}/{threat['threat_id']}", json={"severity": "Low"},
                          headers=auth("analyst"))
    assert response.status_code == 403


# --------------------------------------------------------------------------- delete
def test_delete_then_the_indicator_is_gone(client, auth, services, new_threat):
    threat = new_threat()
    assert client.delete(f"{THREATS}/{threat['threat_id']}", headers=auth("admin")).status_code == 200
    assert client.get(f"{THREATS}/{threat['threat_id']}", headers=auth("admin")).status_code == 404
    assert "THREAT_DELETED" in services.actions()


def test_deleting_twice_returns_404_the_second_time(client, auth, services, new_threat):
    threat = new_threat()
    first = client.delete(f"{THREATS}/{threat['threat_id']}", headers=auth("admin"))
    assert first.get_json()["data"]["threat_value"] == threat["threat_value"]
    assert client.delete(f"{THREATS}/{threat['threat_id']}", headers=auth("admin")).status_code == 404
    assert services.actions().count("THREAT_DELETED") == 1


def test_analyst_cannot_delete_and_the_attempt_is_audited(client, auth, services, new_threat):
    threat = new_threat()
    assert client.delete(f"{THREATS}/{threat['threat_id']}", headers=auth("analyst")).status_code == 403
    assert "UNAUTHORIZED_ACCESS" in services.actions()
