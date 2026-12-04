"""
Unit tests - Incident model (lifecycle rules), no database or HTTP involved.
Owner: Hayam Itani (Sprint 2)
"""
import pytest

from incident_service.models import Incident, InvestigationNote


def make_incident(status="Open", **overrides):
    row = {"incident_id": 1, "title": "Test", "description": "Test incident", "category": "Malware",
           "severity": "High", "reporter_id": 3, "asset_id": 1, "status": status,
           "assigned_analyst_id": None, "created_at": "2026-12-01 10:00:00", "resolved_at": None}
    row.update(overrides)
    return Incident(row)


@pytest.mark.parametrize("current, expected", [
    ("Open", "Under Investigation"),
    ("Under Investigation", "Mitigated"),
    ("Mitigated", "Resolved"),
    ("Resolved", "Closed"),
    ("Closed", None),
])
def test_next_status_follows_the_lifecycle(current, expected):
    assert make_incident(current).next_status() == expected


@pytest.mark.parametrize("current, requested", [
    ("Open", "Mitigated"),               # skipping a step
    ("Open", "Closed"),                  # skipping to the end
    ("Mitigated", "Under Investigation"),  # going back
    ("Resolved", "Resolved"),            # same status
    ("Closed", "Open"),                  # re-opening a closed incident
])
def test_invalid_transitions_are_refused(current, requested):
    assert make_incident(current).can_move_to(requested) is False


def test_only_the_next_step_is_allowed():
    assert make_incident("Under Investigation").can_move_to("Mitigated") is True


def test_every_status_except_closed_has_a_next_step():
    assert set(Incident.NEXT_STATUS) == set(Incident.STATUSES) - {"Closed"}


def test_to_dict_exposes_next_allowed_status_and_notes():
    data = make_incident("Open").to_dict()
    assert data["next_allowed_status"] == "Under Investigation"
    assert data["notes"] == []

    incident = make_incident()
    incident.notes = [InvestigationNote({"note_id": 4, "incident_id": 1, "analyst_id": 2,
                                         "content": "Checked logs", "created_at": "2026-12-01 11:00:00"})]
    assert incident.to_dict()["notes"][0]["content"] == "Checked logs"


def test_to_dict_can_leave_notes_out_for_lists():
    assert "notes" not in make_incident().to_dict(include_notes=False)
