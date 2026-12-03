"""
Unit tests - ThreatRepository against an isolated temporary SQLite database.
Owner: Hayam Itani (Sprint 2)
"""
import sqlite3

import pytest

from threat_service.repository import ThreatRepository


@pytest.fixture
def repo(database):
    return ThreatRepository()


def add(repo, threat_type="IP Address", value="203.0.113.5", severity="High", source="Internal SOC"):
    return repo.create(threat_type, value, "Seen in firewall logs", severity, source).threat_id


def test_create_and_read_back(repo):
    threat = repo.get_by_id(add(repo))
    assert (threat.threat_type, threat.threat_value, threat.severity) == ("IP Address", "203.0.113.5", "High")
    assert threat.date_added


def test_create_returns_the_stored_row(repo):
    created = repo.create("Domain", "login-update.example", "Phishing page", "Medium", "OSINT blocklist")
    assert created.to_dict() == repo.get_by_id(created.threat_id).to_dict()


def test_unique_type_and_value_is_enforced_by_the_database(repo):
    add(repo)
    with pytest.raises(sqlite3.IntegrityError):
        add(repo)


def test_same_value_with_another_type_is_allowed(repo):
    add(repo, "Other", "203.0.113.5")
    add(repo, "IP Address", "203.0.113.5")


def test_find_by_type_and_value(repo):
    threat_id = add(repo)
    assert repo.find_by_type_and_value("IP Address", "203.0.113.5").threat_id == threat_id
    assert repo.find_by_type_and_value("Domain", "203.0.113.5") is None


def test_search_combines_exact_and_partial_filters(repo):
    add(repo, value="203.0.113.5", severity="High", source="Partner CERT feed")
    add(repo, value="203.0.113.6", severity="Low", source="Partner CERT feed")
    add(repo, value="198.51.100.1", severity="High", source="Internal SOC")
    threats, total = repo.search({"threat_value": "203.0.113", "severity": "High"}, 10, 0)
    assert total == 1 and threats[0].threat_value == "203.0.113.5"
    _, total = repo.search({"source": "cert"}, 10, 0)            # LIKE is case-insensitive
    assert total == 2


def test_search_treats_percent_and_underscore_literally(repo):
    add(repo, "Other", "100% match", source="Manual")
    add(repo, "Other", "1000 matches", source="Manual")
    threats, total = repo.search({"threat_value": "100%"}, 10, 0)
    assert total == 1 and threats[0].threat_value == "100% match"


def test_search_pagination_reports_the_full_total(repo):
    for i in range(5):
        add(repo, value=f"203.0.113.{i}")
    threats, total = repo.search({}, limit=2, offset=0)
    assert len(threats) == 2 and total == 5
    assert threats[0].threat_value == "203.0.113.4"             # newest first


def test_update_only_touches_the_allowed_columns(repo):
    threat_id = add(repo)
    repo.update(threat_id, {"severity": "Critical", "threat_value": "6.6.6.6"})
    threat = repo.get_by_id(threat_id)
    assert threat.severity == "Critical"
    assert threat.threat_value == "203.0.113.5"                  # not updatable


def test_update_returns_the_row_after_the_change(repo):
    threat_id = add(repo)
    updated = repo.update(threat_id, {"source": "Partner CERT feed"})
    assert updated.source == "Partner CERT feed"
    assert updated.to_dict() == repo.get_by_id(threat_id).to_dict()
    assert repo.update(999, {"source": "Partner CERT feed"}) is None


def test_delete_returns_the_deleted_threat_once(repo):
    threat_id = add(repo)
    deleted = repo.delete(threat_id)
    assert (deleted.threat_id, deleted.threat_value) == (threat_id, "203.0.113.5")
    assert repo.delete(threat_id) is None
    assert repo.get_by_id(threat_id) is None
