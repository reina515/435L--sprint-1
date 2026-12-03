"""
Unit tests - IncidentRepository against an isolated temporary SQLite database.
Owner: Hayam Itani (Sprint 2)
"""
import sqlite3

import pytest

from incident_service.repository import IncidentRepository


@pytest.fixture
def repo(database):
    return IncidentRepository()


def create(repo, severity="High", reporter_id=3, asset_id=1):
    return repo.create("Malware alert", "Antivirus flagged a file", "Malware", severity, reporter_id, asset_id)


def test_create_starts_open_with_a_timestamp(repo):
    incident = repo.get_by_id(create(repo))
    assert incident.status == "Open"
    assert incident.created_at and incident.resolved_at is None
    assert incident.notes == []


def test_get_by_id_returns_none_for_a_missing_incident(repo):
    assert repo.get_by_id(999) is None


def test_list_filters_and_counts_before_pagination(repo):
    for severity in ("High", "High", "Low"):
        create(repo, severity=severity)
    incidents, total = repo.list({"severity": "High"}, limit=1, offset=0)
    assert total == 2 and len(incidents) == 1
    assert incidents[0].severity == "High"


def test_list_is_newest_first(repo):
    first, second = create(repo), create(repo)
    incidents, _ = repo.list({}, limit=10, offset=0)
    assert [i.incident_id for i in incidents] == [second, first]


def test_list_does_not_load_notes_but_get_by_id_does(repo):
    incident_id = create(repo)
    repo.add_note(incident_id, 2, "First note")
    incidents, _ = repo.list({}, limit=10, offset=0)
    assert incidents[0].notes == []                  # the list endpoint never returns notes
    assert [n.content for n in repo.get_by_id(incident_id).notes] == ["First note"]


def test_update_status_uses_optimistic_locking(repo):
    incident_id = create(repo)
    assert repo.update_status(incident_id, "Open", "Under Investigation") is True
    # a second request that still believes the incident is Open must not overwrite the change
    assert repo.update_status(incident_id, "Open", "Under Investigation") is False


def test_resolved_at_is_set_once_and_kept_when_closing(repo):
    incident_id = create(repo)
    for old, new in [("Open", "Under Investigation"), ("Under Investigation", "Mitigated"),
                     ("Mitigated", "Resolved")]:
        repo.update_status(incident_id, old, new)
    resolved_at = repo.get_by_id(incident_id).resolved_at
    assert resolved_at is not None
    repo.update_status(incident_id, "Resolved", "Closed")
    assert repo.get_by_id(incident_id).resolved_at == resolved_at


def test_notes_are_returned_oldest_first(repo):
    incident_id = create(repo)
    repo.add_note(incident_id, 2, "First note")
    repo.add_note(incident_id, 2, "Second note")
    assert [n.content for n in repo.get_by_id(incident_id).notes] == ["First note", "Second note"]


def test_note_for_a_missing_incident_violates_the_foreign_key(repo):
    with pytest.raises(sqlite3.IntegrityError):
        repo.add_note(999, 2, "Orphan note")


def test_asset_exists(repo):
    assert repo.asset_exists(1) is True
    assert repo.asset_exists(999) is False


def test_database_rejects_an_unknown_severity(repo):
    with pytest.raises(sqlite3.IntegrityError):
        create(repo, severity="Extreme")
