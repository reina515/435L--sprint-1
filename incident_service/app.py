"""
Incident Management Service  ->  http://127.0.0.1:5003
Run from the project root:   python incident_service/app.py
Implemented by: Hayam Itani

Boilerplate: same shape as Reina's notification_service/app.py.
"""
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from shared.app_factory import create_app, run              # noqa: E402
from shared.config import INCIDENT_SERVICE_PORT              # noqa: E402  (add it in Phase 2 first)
from shared.workflow_alerts import start_background_checks  # noqa: E402
from incident_service.routes import bp, check_incident_workflows   # noqa: E402

# audit_name must match SERVICES in shared/security.py exactly
app = create_app("Incident Management Service", "incident_service", bp,
                 audit_name="Incidents")

if __name__ == "__main__":
    start_background_checks("incident_service", check_incident_workflows)   # Sprint 2, off by default
    run(app, INCIDENT_SERVICE_PORT)
