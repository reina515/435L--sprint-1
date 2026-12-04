"""
Tests - Incomplete Workflow Alerts (Sprint 2 enhancement), Playbook service part: response steps that
could start but are still Pending after WORKFLOW_PENDING_STEP_MINUTES.
Owner: Hayam Itani

Playbooks and steps are created through the real API; to make a step "old", its times are moved back
in the temporary test database.
"""
import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

from shared import workflow_alerts
from shared.config import SERVICE_API_KEY
from shared.service_client import SERVICE_KEY_HEADER
from playbook_service.tests.conftest import BASE

RUN = f"{BASE}/playbooks/workflow-alerts/run"
ALERTS = f"{BASE}/playbooks/workflow-alerts"
LIMIT = workflow_alerts.LIMITS["PENDING_RESPONSE_STEP"]


def minutes_ago(minutes):
    return (datetime.now(timezone.utc) - timedelta(minutes=minutes)).strftime("%Y-%m-%d %H:%M:%S")


def sql(database, statement, *args):
    conn = sqlite3.connect(database)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(statement, args).fetchall()
        conn.commit()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def make_old(database, action_id, minutes, column="created_at"):
    sql(database, f"UPDATE response_actions SET {column} = ? WHERE action_id = ?", minutes_ago(minutes), action_id)


def run_check(client, auth, user="admin"):
    response = client.post(RUN, headers=auth(user))
    assert response.status_code == 200, response.get_json()
    return response.get_json()


def set_status(client, auth, action_id, status):
    response = client.put(f"{BASE}/actions/{action_id}/status", json={"status": status}, headers=auth("admin"))
    assert response.status_code == 200, response.get_json()


@pytest.fixture
def playbook(new_playbook):
    return new_playbook(name="Malware containment", incident_category="Malware", severity="Critical")


def test_new_steps_record_when_they_were_added(database, playbook, add_step):
    action = add_step(playbook["playbook_id"], 1)
    row = sql(database, "SELECT created_at FROM response_actions WHERE action_id = ?", action["action_id"])[0]
    assert row["created_at"] is not None and "created_at" not in action    # response unchanged


def test_assigned_step_still_pending_alerts_the_assigned_user(client, auth, database, services, playbook, add_step):
    action = add_step(playbook["playbook_id"], 1, assigned_user_id=2,
                      description="Isolate the affected host from the network")
    make_old(database, action["action_id"], LIMIT + 30)

    body = run_check(client, auth)
    assert body["message"] == "Playbook workflow check finished: 1 alert(s) sent, 0 already sent before, 0 failed"
    sent = body["data"]["sent"][0]
    assert (sent["alert_type"], sent["item_id"], sent["user_id"]) == ("PENDING_RESPONSE_STEP", action["action_id"], 2)
    notification = services.notifications[-1]
    assert notification["title"] == "Step 1 of playbook 'Malware containment' is still Pending"
    assert notification["severity"] == "Critical" and notification["notification_type"] == "System Notification"
    wait = workflow_alerts.describe_wait(LIMIT + 30)
    assert f"could start {wait} ago and has not been started: Isolate the affected host" in notification["message"]
    assert "WORKFLOW_CHECK_RUN" in services.actions()


def test_step_nobody_is_assigned_to_alerts_the_administrators(client, auth, database, services, playbook, add_step):
    action = add_step(playbook["playbook_id"], 1)
    make_old(database, action["action_id"], LIMIT + 30)
    body = run_check(client, auth)
    assert sorted(a["user_id"] for a in body["data"]["sent"]) == [1, 8]
    assert services.notifications[-1]["message"].endswith("Nobody is assigned to it.")


def test_recent_steps_are_not_late(client, auth, playbook, add_step):
    add_step(playbook["playbook_id"], 1, assigned_user_id=2)
    assert run_check(client, auth)["counts"] == {"sent": 0, "already_sent": 0, "failed": 0}


def test_a_step_waiting_for_an_earlier_step_is_not_late(client, auth, database, playbook, add_step):
    first = add_step(playbook["playbook_id"], 1, assigned_user_id=2)
    second = add_step(playbook["playbook_id"], 2, assigned_user_id=5)
    make_old(database, first["action_id"], LIMIT + 30)
    make_old(database, second["action_id"], LIMIT + 30)
    sent = run_check(client, auth)["data"]["sent"]
    assert [(a["item_id"], a["user_id"]) for a in sent] == [(first["action_id"], 2)]


def test_a_step_is_ready_from_when_the_step_before_was_completed(client, auth, database, playbook, add_step):
    first = add_step(playbook["playbook_id"], 1)
    second = add_step(playbook["playbook_id"], 2, assigned_user_id=5)
    make_old(database, first["action_id"], LIMIT + 60)
    make_old(database, second["action_id"], LIMIT + 60)
    set_status(client, auth, first["action_id"], "In Progress")
    set_status(client, auth, first["action_id"], "Completed")          # step 2 can start only from now
    assert run_check(client, auth)["counts"]["sent"] == 0

    make_old(database, first["action_id"], LIMIT + 5, "completed_at")
    sent = run_check(client, auth)["data"]["sent"]
    assert [(a["item_id"], a["user_id"]) for a in sent] == [(second["action_id"], 5)]


@pytest.mark.parametrize("statuses", [["In Progress"], ["In Progress", "Completed"]])
def test_started_and_completed_steps_are_not_late(client, auth, database, playbook, add_step, statuses):
    action = add_step(playbook["playbook_id"], 1, assigned_user_id=2)
    for status in statuses:
        set_status(client, auth, action["action_id"], status)
    make_old(database, action["action_id"], LIMIT + 30)
    assert run_check(client, auth)["counts"]["sent"] == 0


def test_step_from_before_sprint2_counts_from_the_playbook_creation(client, auth, database, playbook):
    sql(database, "UPDATE playbooks SET created_at = ? WHERE playbook_id = ?", minutes_ago(LIMIT + 30),
        playbook["playbook_id"])
    sql(database, "INSERT INTO response_actions (playbook_id, description, step_number, status, assigned_user_id) "
                  "VALUES (?, 'Old step without created_at', 1, 'Pending', 2)", playbook["playbook_id"])
    assert run_check(client, auth)["counts"]["sent"] == 1


def test_the_same_alert_is_sent_only_once(client, auth, database, services, playbook, add_step):
    action = add_step(playbook["playbook_id"], 1, assigned_user_id=2)
    make_old(database, action["action_id"], LIMIT + 30)
    run_check(client, auth)
    count = len(services.notifications)
    assert run_check(client, auth)["counts"] == {"sent": 0, "already_sent": 1, "failed": 0}
    assert len(services.notifications) == count


def test_failed_notification_is_retried_at_the_next_check(client, auth, database, services, playbook, add_step):
    action = add_step(playbook["playbook_id"], 1, assigned_user_id=2)
    make_old(database, action["action_id"], LIMIT + 30)
    services.take_down("notifications")
    assert run_check(client, auth)["counts"] == {"sent": 0, "already_sent": 0, "failed": 1}
    assert sql(database, "SELECT COUNT(*) AS n FROM workflow_alerts")[0]["n"] == 0
    services.bring_up("notifications")
    assert run_check(client, auth)["counts"]["sent"] == 1


@pytest.mark.parametrize("role", ["analyst", "auditor", "employee"])
def test_only_administrators_run_the_check(client, auth, role):
    assert client.post(RUN, headers=auth(role)).status_code == 403


def test_a_scheduler_can_run_the_check_with_the_service_key(client):
    assert client.post(RUN, headers={SERVICE_KEY_HEADER: SERVICE_API_KEY}).status_code == 200


def test_run_rejects_query_parameters(client, auth):
    assert client.post(f"{RUN}?now=1", headers=auth("admin")).status_code == 400


def test_list_alerts(client, auth, database, playbook, add_step):
    assert client.get(ALERTS, headers=auth("admin")).get_json()["message"] == "No workflow alerts have been sent"
    action = add_step(playbook["playbook_id"], 1, assigned_user_id=2)
    make_old(database, action["action_id"], LIMIT + 30)
    run_check(client, auth)
    body = client.get(ALERTS, headers=auth("auditor")).get_json()
    assert body["total"] == 1 and body["data"][0]["alert_type"] == "PENDING_RESPONSE_STEP"
    assert body["data"][0]["notification_id"] is not None


@pytest.mark.parametrize("query, status", [("?alert_type=PENDING_RESPONSE_STEP", 400), ("?limit=abc", 400)])
def test_list_rejects_bad_queries(client, auth, query, status):
    assert client.get(f"{ALERTS}{query}", headers=auth("admin")).status_code == status


@pytest.mark.parametrize("role", ["analyst", "employee"])
def test_list_is_for_administrators_and_auditors(client, auth, role):
    assert client.get(ALERTS, headers=auth(role)).status_code == 403


def test_alert_routes_do_not_clash_with_playbook_ids(client, auth, playbook):
    assert client.get(f"{BASE}/playbooks/{playbook['playbook_id']}", headers=auth("admin")).status_code == 200
