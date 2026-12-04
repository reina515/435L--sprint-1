import os
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, ROOT)

from sprint2_testkit import bootstrap  # noqa: E402

bootstrap()  # temp database + test secrets, must run before the service is imported

import pytest  # noqa: E402
from sprint2_testkit.fixtures import *  # noqa: E402,F401,F403


@pytest.fixture
def client():
    from report_service.app import app
    app.config["TESTING"] = False  # keep real error handlers so 500/503 behave as in production
    return app.test_client()
