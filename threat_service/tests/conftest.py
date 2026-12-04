"""
Pytest configuration - Threat Intelligence Service.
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

VALID_THREAT = {
    "threat_type": "Domain",
    "threat_value": "login-update.example",
    "description": "Phishing domain seen in reported emails",
    "severity": "Medium",
    "source": "Internal SOC",
}


@pytest.fixture(scope="session")
def app():
    from threat_service.app import app as flask_app
    return flask_app


@pytest.fixture
def new_threat(client, auth):
    """new_threat(**fields) -> created threat indicator (dict), via the real API as admin."""
    def _create(**overrides):
        response = client.post(f"{BASE}/threats", json={**VALID_THREAT, **overrides}, headers=auth("admin"))
        assert response.status_code == 201, response.get_json()
        return response.get_json()["data"]
    return _create
