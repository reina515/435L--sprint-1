"""
Tests - Incomplete Workflow Alerts (Sprint 2 enhancement), Incident service part and the shared module.
Owner: Hayam Itani

Incidents are created through the real API; to make them "old", their times are moved back in the
temporary test database. Notifications and the Users service are the fakes from testkit/.
"""
import sqlite3
import threading
import types
from datetime import datetime, timedelta, timezone

import pytest

from shared import db, workflow_alerts
from shared.config import SERVICE_API_KEY
from shared.service_client import SERVICE_KEY_HEADER
from incident_service.tests.conftest import BASE

RUN = f"{BASE}/incidents/workflow-alerts/run"
ALERTS = f"{BASE}/incidents/workflow-alerts"
UNASSIGNED = workflow_alerts.LIMITS["UNASSIGNED_INCIDENT"]
STALLED = workflow_alerts.LIMITS["STALLED_INVESTIGATION"]


# --------------------------------------------------------------------------- helpers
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


def make_old(database, incident_id, minutes, *columns):
    """Move the given time columns of an incident back by `minutes`."""
    assignments = ", ".join(f"{c} = ?" for c in columns)
    sql(database, f"UPDATE incidents SET {assignments} WHERE incident_id = ?",
        *([minutes_ago(minutes)] * len(columns)), incident_id)


def run_check(client, auth, user="admin"):
    response = client.post(RUN, headers=auth(user))
    assert response.status_code == 200, response.get_json()
    return response.get_json()


def last_activity(database, incident_id):
    return sql(database, "SELECT last_activity_at FROM incidents WHERE incident_id = ?", incident_id)[0][
        "last_activity_at"]


# --------------------------------------------------------------------------- last activity
def test_report_assign_status_and_note_all_record_activity(client, auth, database, new_incident):
    incident = new_incident()
    incident_id = incident["incident_id"]
    assert last_activity(database, incident_id) == incident["created_at"]

    for change in (
        lambda: client.put(f"{BASE}/incidents/{incident_id}/assign", json={"analyst_id": 2}, headers=auth("admin")),
        lambda: client.put(f"{BASE}/incidents/{incident_id}/status", json={"status": "Under Investigation"},
                           headers=auth("analyst")),
        lambda: client.post(f"{BASE}/incidents/{incident_id}/notes", json={"content": "Checked the logs"},
                            headers=auth("analyst")),
    ):
        make_old(database, incident_id, 600, "last_activity_at")
        old = last_activity(database, incident_id)
        assert change().status_code in (200, 201)
        assert last_activity(database, incident_id) > old


def test_new_fields_do_not_change_the_incident_response(new_incident):
    assert "last_activity_at" not in new_incident()


# --------------------------------------------------------------------------- unassigned incidents
def test_unassigned_incident_alerts_every_administrator(client, auth, database, services, new_incident):
    incident_id = new_incident(severity="High")["incident_id"]
    make_old(database, incident_id, UNASSIGNED + 5, "created_at", "last_activity_at")

    body = run_check(client, auth)
    assert body["message"] == "Incident workflow check finished: 2 alert(s) sent, 0 already sent before, 0 failed"
    assert sorted(a["user_id"] for a in body["data"]["sent"]) == [1, 8]          # admin, admin2
    sent = body["data"]["sent"][0]
    assert sent["alert_type"] == "UNASSIGNED_INCIDENT" and sent["item_id"] == incident_id
    assert sent["waiting_minutes"] >= UNASSIGNED
    assert body["data"]["time_limits_minutes"] == {"unassigned_incident": UNASSIGNED,
                                                   "stalled_investigation": STALLED}
    notification = services.notifications[-1]
    assert notification["notification_type"] == "System Notification" and notification["severity"] == "High"
    assert notification["title"] == f"Incident #{incident_id} still has no analyst"
    assert "is not assigned to a Security Analyst yet" in notification["message"]
    assert "WORKFLOW_CHECK_RUN" in services.actions()


def test_recent_incidents_are_not_late(client, auth, new_incident, assigned_incident):
    new_incident()
    body = run_check(client, auth)
    assert body["counts"] == {"sent": 0, "already_sent": 0, "failed": 0}


def test_the_same_alert_is_sent_only_once(client, auth, database, services, new_incident):
    incident_id = new_incident()["incident_id"]
    make_old(database, incident_id, UNASSIGNED + 5, "created_at", "last_activity_at")
    run_check(client, auth)
    sent_before = len(services.notifications)

    body = run_check(client, auth)
    assert body["counts"] == {"sent": 0, "already_sent": 2, "failed": 0}
    assert len(services.notifications) == sent_before
    assert sql(database, "SELECT COUNT(*) AS n FROM workflow_alerts")[0]["n"] == 2


@pytest.mark.parametrize("status", ["Resolved", "Closed"])
def test_finished_incidents_are_never_late(client, auth, database, new_incident, status):
    incident_id = new_incident()["incident_id"]
    sql(database, "UPDATE incidents SET status = ? WHERE incident_id = ?", status, incident_id)
    make_old(database, incident_id, UNASSIGNED + STALLED, "created_at", "last_activity_at")
    assert run_check(client, auth)["counts"]["sent"] == 0


# --------------------------------------------------------------------------- stalled investigations
def test_stalled_investigation_alerts_the_assigned_analyst(client, auth, database, services, assigned_incident):
    incident_id = assigned_incident["incident_id"]
    make_old(database, incident_id, STALLED + 30, "created_at", "last_activity_at")

    body = run_check(client, auth)
    assert [(a["alert_type"], a["user_id"]) for a in body["data"]["sent"]] == [("STALLED_INVESTIGATION", 2)]
    notification = services.notifications[-1]
    assert notification["user_id"] == 2
    assert notification["title"] == f"No progress on incident #{incident_id}"
    wait = workflow_alerts.describe_wait(STALLED + 30)
    assert f"has had no status change or note for {wait}" in notification["message"]


def test_new_activity_stops_the_alert_and_a_new_wait_is_reported_again(client, auth, database, services,
                                                                       assigned_incident):
    incident_id = assigned_incident["incident_id"]
    make_old(database, incident_id, STALLED + 30, "created_at", "last_activity_at")
    assert run_check(client, auth)["counts"]["sent"] == 1

    client.post(f"{BASE}/incidents/{incident_id}/notes", json={"content": "Still working on it"},
                headers=auth("analyst"))
    assert run_check(client, auth)["counts"] == {"sent": 0, "already_sent": 0, "failed": 0}

    make_old(database, incident_id, STALLED + 1, "last_activity_at")      # stuck again later
    assert run_check(client, auth)["counts"]["sent"] == 1
    assert sql(database, "SELECT COUNT(*) AS n FROM workflow_alerts")[0]["n"] == 2


# --------------------------------------------------------------------------- failures
def test_failed_notification_is_retried_at_the_next_check(client, auth, database, services, assigned_incident):
    incident_id = assigned_incident["incident_id"]
    make_old(database, incident_id, STALLED + 30, "created_at", "last_activity_at")
    services.take_down("notifications")
    body = run_check(client, auth)
    assert body["counts"] == {"sent": 0, "already_sent": 0, "failed": 1}
    assert "will be tried again" in body["data"]["failed"][0]["reason"]
    assert sql(database, "SELECT COUNT(*) AS n FROM workflow_alerts")[0]["n"] == 0     # claim released
    assert services.audit_events[-1]["severity"] == "Warning"

    services.bring_up("notifications")
    assert run_check(client, auth)["counts"]["sent"] == 1


def test_users_service_down_only_affects_the_administrator_alerts(client, auth, database, services,
                                                                    new_incident, assigned_incident):
    unassigned_id = new_incident()["incident_id"]
    make_old(database, unassigned_id, UNASSIGNED + 5, "created_at", "last_activity_at")
    make_old(database, assigned_incident["incident_id"], STALLED + 5, "created_at", "last_activity_at")
    services.take_down("users")
    body = run_check(client, auth)
    assert [a["alert_type"] for a in body["data"]["sent"]] == ["STALLED_INVESTIGATION"]
    assert body["data"]["failed"][0]["reason"].startswith("Users service is unavailable")


# --------------------------------------------------------------------------- access
@pytest.mark.parametrize("role", ["analyst", "auditor", "employee"])
def test_only_administrators_run_the_check(client, auth, role):
    assert client.post(RUN, headers=auth(role)).status_code == 403


def test_a_scheduler_can_run_the_check_with_the_service_key(client, services):
    response = client.post(RUN, headers={SERVICE_KEY_HEADER: SERVICE_API_KEY})
    assert response.status_code == 200
    assert services.audit_events[-1]["description"].startswith("The automatic check checked")


def test_run_rejects_query_parameters(client, auth):
    assert client.post(f"{RUN}?minutes=1", headers=auth("admin")).status_code == 400


def test_list_alerts(client, auth, database, new_incident, assigned_incident):
    make_old(database, new_incident()["incident_id"], UNASSIGNED + 5, "created_at", "last_activity_at")
    make_old(database, assigned_incident["incident_id"], STALLED + 5, "created_at", "last_activity_at")
    run_check(client, auth)

    body = client.get(ALERTS, headers=auth("auditor")).get_json()
    assert body["total"] == 3 and body["message"] == "Workflow alerts retrieved successfully"
    assert {"alert_id", "alert_type", "item_id", "user_id", "since", "title", "notification_id",
            "sent_at"} <= set(body["data"][0])
    body = client.get(f"{ALERTS}?alert_type=stalled_investigation", headers=auth("admin")).get_json()
    assert body["total"] == 1 and body["filters"] == {"alert_type": "STALLED_INVESTIGATION"}


def test_list_when_nothing_was_sent(client, auth):
    body = client.get(ALERTS, headers=auth("admin")).get_json()
    assert body["message"] == "No workflow alerts have been sent" and body["data"] == []


@pytest.mark.parametrize("query", ["?alert_type=LATE", "?colour=red", "?limit=0"])
def test_list_rejects_bad_queries(client, auth, query):
    assert client.get(f"{ALERTS}{query}", headers=auth("admin")).status_code == 400


@pytest.mark.parametrize("role", ["analyst", "employee"])
def test_list_is_for_administrators_and_auditors(client, auth, role):
    assert client.get(ALERTS, headers=auth(role)).status_code == 403


def test_alert_routes_do_not_clash_with_incident_ids(client, auth, new_incident):
    incident_id = new_incident()["incident_id"]
    assert client.get(f"{BASE}/incidents/{incident_id}", headers=auth("admin")).status_code == 200


# --------------------------------------------------------------------------- shared module
def test_describe_wait():
    assert [workflow_alerts.describe_wait(m) for m in (1, 45, 60, 300, 1440, 1500, 3000)] == [
        "1 minute", "45 minutes", "1 hour", "5 hours", "1 day", "1 day 1 hour", "2 days 2 hours"]


def test_cutoff_and_waiting_minutes():
    now = "2026-12-04 12:00:00"
    assert workflow_alerts.cutoff("UNASSIGNED_INCIDENT", now) == \
        (datetime(2026, 12, 4, 12) - timedelta(minutes=UNASSIGNED)).strftime("%Y-%m-%d %H:%M:%S")
    assert workflow_alerts.waiting_minutes("2026-12-04 10:30:00", now) == 90


@pytest.mark.parametrize("value", ["abc", "0", "-5", "1.5", ""])
def test_wrong_time_limit_settings_stop_the_service(monkeypatch, value):
    monkeypatch.setenv("WORKFLOW_STALLED_MINUTES", value)
    with pytest.raises(RuntimeError, match="WORKFLOW_STALLED_MINUTES"):
        workflow_alerts._minutes("WORKFLOW_STALLED_MINUTES", 1440)


def test_automatic_check_is_off_by_default():
    assert workflow_alerts.CHECK_EVERY_MINUTES == 0
    assert workflow_alerts.start_background_checks("incident_service", lambda: None) is None


def test_automatic_check_keeps_running_after_a_failure(monkeypatch):
    calls, done, waits = [], threading.Event(), []

    def check():
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("database locked")       # must not stop the next checks
        done.set()

    def sleep(seconds):
        waits.append(seconds)
        if done.is_set():
            threading.Event().wait()                     # park the test thread (daemon) after two checks

    monkeypatch.setattr(workflow_alerts, "CHECK_EVERY_MINUTES", 15)
    monkeypatch.setattr(workflow_alerts, "time", types.SimpleNamespace(sleep=sleep))
    thread = workflow_alerts.start_background_checks("incident_service", check)
    assert done.wait(5) and thread.daemon
    assert len(calls) == 2 and waits[0] == 15 * 60


# --------------------------------------------------------------------------- older databases
SPRINT1_TABLES = """
CREATE TABLE incidents (incident_id INTEGER PRIMARY KEY, title TEXT, created_at TEXT, resolved_at TEXT);
CREATE TABLE investigation_notes (note_id INTEGER PRIMARY KEY, incident_id INTEGER, created_at TEXT);
CREATE TABLE playbooks (playbook_id INTEGER PRIMARY KEY, created_at TEXT);
CREATE TABLE response_actions (action_id INTEGER PRIMARY KEY, playbook_id INTEGER, step_number INTEGER);
INSERT INTO incidents VALUES (1, 'with notes', '2026-10-01 08:00:00', NULL),
                             (2, 'resolved', '2026-10-01 08:00:00', '2026-10-03 09:00:00'),
                             (3, 'nothing else', '2026-10-05 08:00:00', NULL);
INSERT INTO investigation_notes VALUES (1, 1, '2026-10-02 10:00:00'), (2, 1, '2026-10-04 11:00:00');
INSERT INTO playbooks VALUES (1, '2026-09-01 07:00:00');
INSERT INTO response_actions VALUES (1, 1, 1), (2, 1, 2);
"""


def test_older_database_gets_the_new_columns_filled(tmp_path):
    conn = sqlite3.connect(tmp_path / "sprint1.db")
    conn.row_factory = sqlite3.Row
    try:
        conn.executescript(SPRINT1_TABLES)
        db.add_missing_columns(conn)
        db.add_missing_columns(conn)                     # a second start changes nothing
        incidents = [r[0] for r in conn.execute("SELECT last_activity_at FROM incidents ORDER BY incident_id")]
        steps = {r[0] for r in conn.execute("SELECT created_at FROM response_actions")}
    finally:
        conn.close()
    assert incidents == ["2026-10-04 11:00:00", "2026-10-03 09:00:00", "2026-10-05 08:00:00"]
    assert steps == {"2026-09-01 07:00:00"}


def test_two_services_adding_the_same_column_at_once(monkeypatch):
    """The second service gets 'duplicate column name' from SQLite; it is ignored, the filling still runs."""
    executed = []

    class RaceConnection:
        def execute(self, statement):
            executed.append(statement.split()[0])
            if statement.startswith("PRAGMA"):
                return []                                # did not see the column yet
            if statement.startswith("ALTER"):
                raise sqlite3.OperationalError("duplicate column name: created_at")
            return None

    monkeypatch.setattr(db, "ADDED_COLUMNS", [("response_actions", "created_at", "TEXT", "UPDATE x")])
    db.add_missing_columns(RaceConnection())
    assert executed == ["PRAGMA", "ALTER", "UPDATE"]


def test_other_database_errors_are_not_hidden(monkeypatch):
    class BrokenConnection:
        def execute(self, statement):
            if statement.startswith("ALTER"):
                raise sqlite3.OperationalError("no such table: response_actions")
            return []

    monkeypatch.setattr(db, "ADDED_COLUMNS", [("response_actions", "created_at", "TEXT", None)])
    with pytest.raises(sqlite3.OperationalError, match="no such table"):
        db.add_missing_columns(BrokenConnection())
