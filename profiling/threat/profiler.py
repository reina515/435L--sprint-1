"""
Profiling - Threat Intelligence Service (Sprint 2, same method as Lab 9)
Owner: Hayam Itani

Each function below is one thing users do with the service. They run the real service code
(routes, permission checks, repository, SQLite) on a temporary database with 6,000 synthetic
threat indicators and 12 active analysts - see ../setup_service.py.

    python -m cProfile -s time profiler.py
"""
import os
import sys
from urllib.parse import urlencode

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))
from profiling.setup_service import start_service  # noqa: E402

service = start_service("threat")
THREATS = "/hayam-itani/threats"


def list_threats():
    """An analyst opens 10 pages of the indicator list (100 indicators per page)."""
    for page in range(10):
        service.call("GET", f"{THREATS}?limit=100&offset={page * 100}", "analyst")


def search_threats():
    """An analyst runs 20 searches (part of an IP or domain, source, type + severity, hash)."""
    searches = [{"value": "10.1."}, {"source": "cert"}, {"type": "Domain", "severity": "High"},
                {"value": "login"}, {"type": "File Hash", "value": "ab"}]
    for i in range(20):
        service.call("GET", f"{THREATS}/search?{urlencode(searches[i % 5])}", "analyst")


def view_threats():
    """An analyst opens 50 indicators one by one."""
    for threat_id in range(1, 51):
        service.call("GET", f"{THREATS}/{threat_id}", "analyst")


def add_threats():
    """The admin adds 10 High or Critical indicators; each one alerts every active analyst."""
    for i in range(10):
        service.call("POST", THREATS, "admin", expect=(201,), json={
            "threat_type": "IP Address", "threat_value": f"172.16.0.{i + 1}",
            "severity": "Critical" if i % 2 == 0 else "High", "source": "Internal SOC",
            "description": "Seen scanning our public servers."})


def add_duplicate_threats():
    """The admin re-submits 5 indicators that already exist (409 Conflict)."""
    for ip in ["10.0.100.50", "10.0.200.100", "10.0.50.150", "10.0.150.200", "10.1.0.0"]:
        service.call("POST", THREATS, "admin", expect=(409,), json={
            "threat_type": "IP Address", "threat_value": ip,
            "severity": "Low", "source": "Internal SOC", "description": "Already known."})


def update_threats():
    """The admin changes the severity of 10 indicators."""
    for threat_id in range(100, 110):
        service.call("PUT", f"{THREATS}/{threat_id}", "admin", json={"severity": "Critical"})


def delete_threats():
    """The admin deletes 5 indicators."""
    for threat_id in range(5000, 5005):
        service.call("DELETE", f"{THREATS}/{threat_id}", "admin")


def main():
    list_threats()
    search_threats()
    view_threats()
    add_threats()
    add_duplicate_threats()
    update_threats()
    delete_threats()


if __name__ == "__main__":
    main()
