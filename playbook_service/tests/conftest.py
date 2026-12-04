"""
Pytest configuration - Security Playbook and Response Automation Service.
Owner: Hayam Itani (Sprint 2)

Controlled test configuration: temporary database per test, throw-away secrets, and fake
Users / Audit / Notification services (see testkit/). The real database/security.db is never used.
"""
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))

from testkit import environment  # noqa: E402

environment.configure()          # before anything from 'shared' is imported

import pytest                    # noqa: E402

from testkit.fixtures import *   # noqa: E402,F401,F403  database, services, users, auth, client ...

BASE = "/hayam-itani"

VALID_PLAYBOOK = {
    "name": "Phishing response",
    "description": "Steps to contain a phishing campaign",
    "incident_category": "Phishing",
    "severity": "High",
}


@pytest.fixture(scope="session")
def app():
    from playbook_service.app import app as flask_app
    return flask_app


@pytest.fixture
def new_playbook(client, auth):
    """new_playbook(**fields) -> created playbook (dict), via the real API as admin."""
    def _create(**overrides):
        response = client.post(f"{BASE}/playbooks", json={**VALID_PLAYBOOK, **overrides},
                               headers=auth("admin"))
        assert response.status_code == 201, response.get_json()
        return response.get_json()["data"]
    return _create


@pytest.fixture
def add_step(client, auth):
    """add_step(playbook_id, step_number, **fields) -> created action (dict)."""
    def _add(playbook_id, step_number, **overrides):
        body = {"description": f"Step {step_number} of the response", "step_number": step_number,
                **overrides}
        response = client.post(f"{BASE}/playbooks/{playbook_id}/actions", json=body, headers=auth("admin"))
        assert response.status_code == 201, response.get_json()
        return response.get_json()["data"]["action"]
    return _add
