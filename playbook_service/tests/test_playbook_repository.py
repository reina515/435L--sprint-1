"""
Unit tests - PlaybookRepository against an isolated temporary SQLite database.
Owner: Hayam Itani (Sprint 2)
"""
import sqlite3

import pytest

from playbook_service.repository import PlaybookRepository


@pytest.fixture
def repo(database):
    return PlaybookRepository()


def create(repo, category="Malware", severity="High"):
    return repo.create("Malware containment", "Isolate and clean", category, severity, 1)


def test_actions_come_back_in_step_order(repo):
    playbook_id = create(repo)
    for step in (3, 1, 2):
        repo.add_action(playbook_id, f"Step {step}", step, None)
    assert [a.step_number for a in repo.get_by_id(playbook_id).actions] == [1, 2, 3]


def test_step_number_is_unique_per_playbook(repo):
    first, second = create(repo), create(repo)
    repo.add_action(first, "Isolate host", 1, None)
    repo.add_action(second, "Isolate host", 1, None)      # same number, other playbook: fine
    with pytest.raises(sqlite3.IntegrityError):
        repo.add_action(first, "Duplicate", 1, None)


def test_step_number_must_be_positive_in_the_database(repo):
    with pytest.raises(sqlite3.IntegrityError):
        repo.add_action(create(repo), "Bad step", 0, None)


def test_unfinished_steps_before(repo):
    playbook_id = create(repo)
    ids = [repo.add_action(playbook_id, f"Step {s}", s, None) for s in (1, 2, 3)]
    assert repo.unfinished_steps_before(playbook_id, 3) == [1, 2]
    repo.update_action(ids[0], "Completed", None, "2026-12-01 10:00:00")
    assert repo.unfinished_steps_before(playbook_id, 3) == [2]
    assert repo.unfinished_steps_before(playbook_id, 1) == []


def test_deleting_a_playbook_cascades_to_its_actions(repo):
    playbook_id = create(repo)
    action_id = repo.add_action(playbook_id, "Isolate host", 1, None)
    assert repo.delete(playbook_id) is True
    assert repo.get_action(action_id) is None
    assert repo.delete(playbook_id) is False


def test_list_filters_and_counts(repo):
    create(repo, "Malware", "High")
    create(repo, "Phishing", "High")
    create(repo, "Phishing", "Low")
    playbooks, total = repo.list({"incident_category": "Phishing"}, 1, 0)
    assert total == 2 and len(playbooks) == 1


def test_list_counts_the_steps_without_loading_them(repo):
    playbook_id = create(repo)
    ids = [repo.add_action(playbook_id, f"Step {s}", s, None) for s in (1, 2, 3)]
    repo.update_action(ids[0], "Completed", None, "2026-12-01 10:00:00")
    create(repo)                                          # a playbook without steps
    playbooks, _ = repo.list({}, 10, 0)
    assert [p.progress() for p in playbooks] == [{"completed": 0, "total": 0},
                                                 {"completed": 1, "total": 3}]
    assert all(p.actions == [] for p in playbooks)


def test_update_action_and_read_it_back(repo):
    playbook_id = create(repo)
    action_id = repo.add_action(playbook_id, "Isolate host", 1, 2)
    returned = repo.update_action(action_id, "In Progress", 5, None)
    stored = repo.get_action(action_id)
    assert (stored.status, stored.assigned_user_id, stored.completed_at) == ("In Progress", 5, None)
    assert returned.to_dict() == stored.to_dict()
    assert repo.update_action(999, "In Progress", None, None) is None
