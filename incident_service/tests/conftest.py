"""
Pytest configuration - Incident Management Service.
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

VALID_INCIDENT = {
    "title": "Phishing email received",
    "description": "An employee received an email with a suspicious login link.",
    "category": "Phishing",
    "severity": "Medium",
    "asset_id": 1,
}


@pytest.fixture(scope="session")
def app():
    from incident_service.app import app as flask_app
    return flask_app


@pytest.fixture
def new_incident(client, auth):
    """new_incident(user="employee", **fields) -> created incident (dict), via the real API."""
    def _create(user="employee", **overrides):
        body = {**VALID_INCIDENT, **overrides}
        response = client.post(f"{BASE}/incidents", json=body, headers=auth(user))
        assert response.status_code == 201, response.get_json()
        return response.get_json()["data"]
    return _create


@pytest.fixture
def assigned_incident(client, auth, new_incident):
    """An incident reported by 'employee' and assigned to 'analyst'."""
    incident = new_incident()
    response = client.put(f"{BASE}/incidents/{incident['incident_id']}/assign",
                          json={"analyst_id": 2}, headers=auth("admin"))
    assert response.status_code == 200, response.get_json()
    return response.get_json()["data"]
