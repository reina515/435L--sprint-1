"""
Profiling - Security Playbook and Response Automation Service (Sprint 2, same method as Lab 9)
Owner: Hayam Itani

Each function below is one thing users do with the service. They run the real service code
(routes, permission checks, repository, SQLite) on a temporary database with 300 synthetic
playbooks of 10 steps each - see ../setup_service.py.

    python -m cProfile -s time profiler.py
"""
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))
from profiling.setup_service import start_service  # noqa: E402

service = start_service("playbook")
PLAYBOOKS = "/hayam-itani/playbooks"
ACTIONS = "/hayam-itani/actions"


def list_playbooks():
    """An analyst opens 10 pages of the playbook list (100 playbooks per page)."""
    for page in range(10):
        service.call("GET", f"{PLAYBOOKS}?limit=100&offset={(page % 3) * 100}", "analyst")


def view_playbooks():
    """An analyst opens 50 playbooks one by one (each with its steps)."""
    for playbook_id in range(11, 61):
        service.call("GET", f"{PLAYBOOKS}/{playbook_id}", "analyst")


def create_playbooks():
    """The admin creates 10 playbooks."""
    for i in range(10):
        service.call("POST", PLAYBOOKS, "admin", expect=(201,), json={
            "name": f"Ransomware response {i}", "description": "Contain, eradicate and recover.",
            "incident_category": "Malware", "severity": "High"})


def add_steps():
    """The admin adds step 11 to 10 playbooks; half of the steps are assigned to an analyst."""
    for playbook_id in range(281, 291):
        body = {"description": "Restore the affected hosts from backup.", "step_number": 11}
        if playbook_id % 2 == 0:
            body["assigned_user_id"] = 2
        service.call("POST", f"{PLAYBOOKS}/{playbook_id}/actions", "admin", expect=(201,), json=body)


def update_steps():
    """An analyst works on step 1 of 5 playbooks: In Progress, then Completed."""
    for playbook_id in range(1, 6):
        action_id = (playbook_id - 1) * 10 + 1     # step 1 of the playbook
        for status in ("In Progress", "Completed"):
            service.call("PUT", f"{ACTIONS}/{action_id}/status", "analyst", json={"status": status})


def delete_playbooks():
    """The admin deletes 5 old playbooks (and their steps)."""
    for playbook_id in range(296, 301):
        service.call("DELETE", f"{PLAYBOOKS}/{playbook_id}", "admin")


def main():
    list_playbooks()
    view_playbooks()
    create_playbooks()
    add_steps()
    update_steps()
    delete_playbooks()


if __name__ == "__main__":
    main()
