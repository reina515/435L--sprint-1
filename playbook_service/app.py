"""
Security Playbook and Response Automation Service  ->  http://127.0.0.1:5009
Run from the project root:   python playbook_service/app.py
Implemented by: Hayam Itani

Boilerplate: same shape as Reina's notification_service/app.py.
"""
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from shared.app_factory import create_app, run              # noqa: E402
from shared.config import PLAYBOOK_SERVICE_PORT              # noqa: E402  (add it in Phase 2 first)
from shared.workflow_alerts import start_background_checks  # noqa: E402
from playbook_service.routes import bp, check_playbook_workflows   # noqa: E402

# audit_name must match SERVICES in shared/security.py exactly
app = create_app("Security Playbook and Response Automation Service", "playbook_service", bp,
                 audit_name="Playbooks")

if __name__ == "__main__":
    start_background_checks("playbook_service", check_playbook_workflows)   # Sprint 2, off by default
    run(app, PLAYBOOK_SERVICE_PORT)
