import os
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)

from shared.config import (AUDIT_SERVICE_URL, NOTIFICATION_SERVICE_URL,
                           USER_SERVICE_URL, INCIDENT_SERVICE_URL, THREAT_SERVICE_URL, PLAYBOOK_SERVICE_URL,
                           ASSET_SERVICE_URL, VULNERABILITY_SERVICE_URL, REPORT_SERVICE_URL)
from shared.db import init_db

SERVICES = [
    ("Users", os.path.join(ROOT, "user_service", "app.py"), USER_SERVICE_URL),
    ("Audit Logging", os.path.join(ROOT, "audit_service", "app.py"), AUDIT_SERVICE_URL),
    ("Notifications", os.path.join(ROOT, "notification_service", "app.py"), NOTIFICATION_SERVICE_URL),
    ("Incidents", os.path.join(ROOT, "incident_service", "app.py"), INCIDENT_SERVICE_URL),
    ("Threats", os.path.join(ROOT, "threat_service", "app.py"), THREAT_SERVICE_URL),
    ("Playbooks", os.path.join(ROOT, "playbook_service", "app.py"), PLAYBOOK_SERVICE_URL),
    ("Assets", os.path.join(ROOT, "asset_service", "app.py"), ASSET_SERVICE_URL),
    ("Vulnerabilities", os.path.join(ROOT, "vulnerability_service", "app.py"), VULNERABILITY_SERVICE_URL),
    ("Reports", os.path.join(ROOT, "report_service", "app.py"), REPORT_SERVICE_URL),
    # Sprint 2 (Hayam Itani): stand-in for the outside feed used by POST /threats/{id}/enrich
    ("Mock threat feed", os.path.join(ROOT, "mock_threat_feed", "app.py"),
     os.getenv("THREAT_FEED_URL", "http://127.0.0.1:5010")),
]


# runs my three services at the same time and stops them all with ctrl c
def main():
    init_db()
    processes = []
    for name, script, url in SERVICES:
        processes.append(subprocess.Popen([sys.executable, script], cwd=ROOT))
        print(f"Started {name:14} -> {url}")
    print("All services running. Press Ctrl+C to stop.")
    try:
        while True:
            for (name, _, _), proc in zip(SERVICES, processes):
                if proc.poll() is not None:
                    print(f"{name} service stopped with exit code {proc.returncode}")
                    raise KeyboardInterrupt
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nStopping services...")
        for proc in processes:
            proc.terminate()
        for proc in processes:
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()


if __name__ == "__main__":
    main()
