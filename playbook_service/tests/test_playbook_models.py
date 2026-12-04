"""
Unit tests - Playbook and ResponseAction models (no database, no HTTP).
Owner: Hayam Itani (Sprint 2)
"""
import pytest

from playbook_service.models import Playbook, ResponseAction


def action(step, status="Pending"):
    return ResponseAction({"action_id": step, "playbook_id": 1, "description": f"Step {step}",
                           "step_number": step, "status": status, "assigned_user_id": None,
                           "completed_at": None})


def playbook(actions=None):
    return Playbook({"playbook_id": 1, "name": "Malware", "description": "Contain malware",
                     "incident_category": "Malware", "severity": "High", "created_by": 1,
                     "created_at": "2026-12-01 09:00:00"}, actions)


@pytest.mark.parametrize("current, requested, allowed", [
    ("Pending", "In Progress", True),
    ("In Progress", "Completed", True),
    ("Pending", "Completed", False),        # skipping a step
    ("In Progress", "Pending", False),      # going back
    ("Completed", "In Progress", False),    # completed is final
    ("Completed", "Completed", False),
])
def test_actions_only_move_forward_one_step(current, requested, allowed):
    assert action(1, current).can_move_to(requested) is allowed


def test_is_completed():
    assert action(1, "Completed").is_completed is True
    assert action(1, "In Progress").is_completed is False


def test_progress_counts_completed_steps():
    pb = playbook([action(1, "Completed"), action(2, "In Progress"), action(3)])
    assert pb.progress() == {"completed": 1, "total": 3}


def test_empty_playbook_has_zero_progress():
    assert playbook().progress() == {"completed": 0, "total": 0}


def test_to_dict_with_and_without_actions():
    pb = playbook([action(1)])
    assert pb.to_dict()["actions"][0]["step_number"] == 1
    summary = pb.to_dict(include_actions=False)
    assert "actions" not in summary and summary["action_count"] == 1


def test_step_counts_from_the_database_give_the_same_summary_as_the_actions():
    with_actions = playbook([action(1, "Completed"), action(2, "In Progress"), action(3)])
    counted = Playbook({"playbook_id": 1, "name": "Malware", "description": "Contain malware",
                        "incident_category": "Malware", "severity": "High", "created_by": 1,
                        "created_at": "2026-12-01 09:00:00"}, step_counts=(1, 3))
    assert counted.to_dict(include_actions=False) == with_actions.to_dict(include_actions=False)
