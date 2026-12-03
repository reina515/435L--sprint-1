"""
API tests - Security Playbook and Response Automation Service endpoints.
Owner: Hayam Itani (Sprint 2)
"""
import pytest

from playbook_service.tests.conftest import BASE, VALID_PLAYBOOK

PLAYBOOKS = f"{BASE}/playbooks"
ACTIONS = f"{BASE}/actions"


def set_status(client, auth, action_id, user="analyst", **body):
    return client.put(f"{ACTIONS}/{action_id}/status", json=body, headers=auth(user))


# --------------------------------------------------------------------------- playbooks
def test_admin_creates_a_playbook(client, auth, services):
    response = client.post(PLAYBOOKS, json=VALID_PLAYBOOK, headers=auth("admin"))
    data = response.get_json()["data"]
    assert response.status_code == 201
    assert data["created_by"] == 1 and data["progress"] == {"completed": 0, "total": 0}
    assert "PLAYBOOK_CREATED" in services.actions()


@pytest.mark.parametrize("change, message", [
    ({"incident_category": "Weather"}, "Invalid incident_category"),
    ({"severity": "Urgent"}, "Invalid severity"),
    ({"name": "ab"}, "at least 3"),
    ({"owner": "me"}, "Unexpected field"),
])
def test_create_rejects_invalid_input(client, auth, change, message):
    response = client.post(PLAYBOOKS, json={**VALID_PLAYBOOK, **change}, headers=auth("admin"))
    assert response.status_code == 400
    assert message in response.get_json()["message"]


@pytest.mark.parametrize("role", ["analyst", "auditor", "employee"])
def test_only_admins_create_playbooks(client, auth, role):
    assert client.post(PLAYBOOKS, json=VALID_PLAYBOOK, headers=auth(role)).status_code == 403


def test_list_with_filters(client, auth, new_playbook):
    new_playbook()
    new_playbook(incident_category="Malware", severity="Critical")
    body = client.get(f"{PLAYBOOKS}?incident_category=malware", headers=auth("auditor")).get_json()
    assert body["total"] == 1 and body["data"][0]["incident_category"] == "Malware"
    assert "actions" not in body["data"][0]


def test_list_rejects_unknown_parameters(client, auth):
    assert client.get(f"{PLAYBOOKS}?owner=1", headers=auth("admin")).status_code == 400


def test_employees_cannot_read_playbooks(client, auth, new_playbook):
    new_playbook()
    assert client.get(PLAYBOOKS, headers=auth("employee")).status_code == 403


def test_view_playbook_with_ordered_steps(client, auth, new_playbook, add_step):
    playbook = new_playbook()
    add_step(playbook["playbook_id"], 2)
    add_step(playbook["playbook_id"], 1)
    data = client.get(f"{PLAYBOOKS}/{playbook['playbook_id']}", headers=auth("analyst")).get_json()["data"]
    assert [a["step_number"] for a in data["actions"]] == [1, 2]


def test_view_missing_playbook_returns_404(client, auth):
    assert client.get(f"{PLAYBOOKS}/999", headers=auth("analyst")).status_code == 404


def test_delete_removes_the_playbook_and_its_steps(client, auth, services, new_playbook, add_step):
    playbook = new_playbook()
    action = add_step(playbook["playbook_id"], 1)
    response = client.delete(f"{PLAYBOOKS}/{playbook['playbook_id']}", headers=auth("admin"))
    assert response.status_code == 200 and response.get_json()["data"]["actions_deleted"] == 1
    assert set_status(client, auth, action["action_id"], status="In Progress").status_code == 404
    assert "PLAYBOOK_DELETED" in services.actions()


def test_analyst_cannot_delete(client, auth, new_playbook):
    playbook = new_playbook()
    assert client.delete(f"{PLAYBOOKS}/{playbook['playbook_id']}", headers=auth("analyst")).status_code == 403


# --------------------------------------------------------------------------- adding steps
def test_step_with_an_assignee_notifies_that_user(client, auth, services, new_playbook):
    playbook = new_playbook()
    response = client.post(f"{PLAYBOOKS}/{playbook['playbook_id']}/actions",
                           json={"description": "Block sender domain", "step_number": 1,
                                 "assigned_user_id": 2}, headers=auth("analyst"))
    assert response.status_code == 201
    assert response.get_json()["data"]["action"]["status"] == "Pending"
    assert services.notifications[-1]["user_id"] == 2
    assert "RESPONSE_ACTION_ADDED" in services.actions()


def test_duplicate_step_number_returns_409(client, auth, new_playbook, add_step):
    playbook = new_playbook()
    add_step(playbook["playbook_id"], 1)
    response = client.post(f"{PLAYBOOKS}/{playbook['playbook_id']}/actions",
                           json={"description": "Again", "step_number": 1}, headers=auth("admin"))
    assert response.status_code == 409


@pytest.mark.parametrize("assignee, status", [(999, 404), (7, 400)])   # unknown user, suspended user
def test_assignee_must_exist_and_be_active(client, auth, new_playbook, assignee, status):
    playbook = new_playbook()
    response = client.post(f"{PLAYBOOKS}/{playbook['playbook_id']}/actions",
                           json={"description": "Reset passwords", "step_number": 1,
                                 "assigned_user_id": assignee}, headers=auth("admin"))
    assert response.status_code == status


def test_adding_an_assigned_step_returns_503_when_users_service_is_down(client, auth, services, new_playbook):
    playbook = new_playbook()
    services.take_down("users")
    response = client.post(f"{PLAYBOOKS}/{playbook['playbook_id']}/actions",
                           json={"description": "Reset passwords", "step_number": 1,
                                 "assigned_user_id": 2}, headers=auth("admin"))
    assert response.status_code == 503


@pytest.mark.parametrize("step_number", [0, -1, "first", 1.5])
def test_step_number_must_be_a_positive_integer(client, auth, new_playbook, step_number):
    playbook = new_playbook()
    response = client.post(f"{PLAYBOOKS}/{playbook['playbook_id']}/actions",
                           json={"description": "Bad step", "step_number": step_number}, headers=auth("admin"))
    assert response.status_code == 400


def test_adding_a_step_to_a_missing_playbook_returns_404(client, auth):
    response = client.post(f"{PLAYBOOKS}/999/actions", json={"description": "Orphan", "step_number": 1},
                           headers=auth("admin"))
    assert response.status_code == 404


def test_auditor_cannot_add_steps(client, auth, new_playbook):
    playbook = new_playbook()
    response = client.post(f"{PLAYBOOKS}/{playbook['playbook_id']}/actions",
                           json={"description": "Look only", "step_number": 1}, headers=auth("auditor"))
    assert response.status_code == 403


# --------------------------------------------------------------------------- step status workflow
def test_step_moves_pending_to_in_progress_to_completed(client, auth, services, new_playbook, add_step):
    action = add_step(new_playbook()["playbook_id"], 1)
    assert set_status(client, auth, action["action_id"], status="In Progress").status_code == 200
    done = set_status(client, auth, action["action_id"], status="Completed").get_json()
    assert done["data"]["status"] == "Completed" and done["data"]["completed_at"]
    assert done["previous_status"] == "In Progress"
    assert services.actions().count("RESPONSE_ACTION_UPDATED") == 2


def test_skipping_in_progress_returns_400(client, auth, new_playbook, add_step):
    action = add_step(new_playbook()["playbook_id"], 1)
    response = set_status(client, auth, action["action_id"], status="Completed")
    assert response.status_code == 400
    assert "Next allowed status: In Progress" in response.get_json()["message"]


def test_a_step_cannot_start_before_earlier_steps_are_completed(client, auth, new_playbook, add_step):
    playbook_id = new_playbook()["playbook_id"]
    add_step(playbook_id, 1)
    second = add_step(playbook_id, 2)
    response = set_status(client, auth, second["action_id"], status="In Progress")
    assert response.status_code == 400
    assert "Complete step(s) 1" in response.get_json()["message"]


def test_completed_steps_are_final(client, auth, new_playbook, add_step):
    action = add_step(new_playbook()["playbook_id"], 1)
    set_status(client, auth, action["action_id"], status="In Progress")
    set_status(client, auth, action["action_id"], status="Completed")
    assert set_status(client, auth, action["action_id"], assigned_user_id=5).status_code == 409


@pytest.mark.parametrize("completion_date, message", [
    ("2999-01-01", "cannot be in the future"),
    ("2000-01-01", "before the playbook was created"),
    ("01/12/2026", "YYYY-MM-DD"),
])
def test_completion_date_rules(client, auth, new_playbook, add_step, completion_date, message):
    action = add_step(new_playbook()["playbook_id"], 1)
    set_status(client, auth, action["action_id"], status="In Progress")
    response = set_status(client, auth, action["action_id"], status="Completed",
                          completion_date=completion_date)
    assert response.status_code == 400
    assert message in response.get_json()["message"]


def test_completion_date_needs_the_completed_status(client, auth, new_playbook, add_step):
    action = add_step(new_playbook()["playbook_id"], 1)
    response = set_status(client, auth, action["action_id"], status="In Progress",
                          completion_date="2026-12-01")
    assert response.status_code == 400


def test_reassigning_a_step_notifies_the_new_assignee(client, auth, services, new_playbook, add_step):
    action = add_step(new_playbook()["playbook_id"], 1, assigned_user_id=2)
    response = set_status(client, auth, action["action_id"], assigned_user_id=5)
    assert response.status_code == 200 and response.get_json()["data"]["assigned_user_id"] == 5
    assert services.notifications[-1]["user_id"] == 5


def test_sending_the_same_values_changes_nothing(client, auth, new_playbook, add_step):
    action = add_step(new_playbook()["playbook_id"], 1)
    response = set_status(client, auth, action["action_id"], status="Pending")
    assert response.status_code == 200 and response.get_json()["message"].startswith("No changes")


def test_updating_a_missing_action_returns_404(client, auth):
    assert set_status(client, auth, 999, status="In Progress").status_code == 404


def test_update_with_an_empty_body_returns_400(client, auth, new_playbook, add_step):
    action = add_step(new_playbook()["playbook_id"], 1)
    assert client.put(f"{ACTIONS}/{action['action_id']}/status", json={},
                      headers=auth("analyst")).status_code == 400
