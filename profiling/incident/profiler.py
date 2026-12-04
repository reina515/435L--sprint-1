"""
Profiling - Incident Management Service (Sprint 2, same method as Lab 9)
Owner: Hayam Itani

Each function below is one thing users do with the service. They run the real service code
(routes, permission checks, repository, SQLite) on a temporary database with 1,500 synthetic
incidents - see ../setup_service.py.

    python -m cProfile -s time profiler.py
"""
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))
from profiling.setup_service import start_service  # noqa: E402

service = start_service("incident")
INCIDENTS = "/hayam-itani/incidents"


def list_incidents():
    """The admin opens 10 pages of the incident list (100 incidents per page)."""
    for page in range(10):
        service.call("GET", f"{INCIDENTS}?limit=100&offset={page * 100}", "admin")


def view_incidents():
    """The admin opens 50 incidents one by one (each with its notes)."""
    for incident_id in range(31, 81):
        service.call("GET", f"{INCIDENTS}/{incident_id}", "admin")


def report_incidents():
    """An employee reports 10 incidents; 5 are Critical, which alerts every administrator."""
    for i in range(10):
        service.call("POST", INCIDENTS, "employee", expect=(201,), json={
            "title": f"Suspicious login {i}", "description": "Several failed logins, then a success.",
            "category": "Unauthorized Access", "severity": "Critical" if i % 2 == 0 else "Medium",
            "asset_id": 1 + i % 10})


def assign_incidents():
    """The admin assigns 10 open incidents to an analyst."""
    for incident_id in range(1, 11):
        service.call("PUT", f"{INCIDENTS}/{incident_id}/assign", "admin", json={"analyst_id": 2})


def update_statuses():
    """The analyst starts the investigation of the 10 incidents assigned to them."""
    for incident_id in range(11, 21):
        service.call("PUT", f"{INCIDENTS}/{incident_id}/status", "analyst",
                     json={"status": "Under Investigation"})


def add_notes():
    """The analyst writes an investigation note on 10 incidents."""
    for incident_id in range(21, 31):
        service.call("POST", f"{INCIDENTS}/{incident_id}/notes", "analyst", expect=(201,),
                     json={"content": "Checked the firewall logs and isolated the host."})


def main():
    list_incidents()
    view_incidents()
    report_incidents()
    assign_incidents()
    update_statuses()
    add_notes()


if __name__ == "__main__":
    main()
