"""
Tests - Security Response Recommendation (Sprint 2 enhancement, Playbook Service).
Owner: Hayam Itani

Incidents, vulnerabilities and threats belong to other services, so the tests put them straight
into the temporary test database (the seeded assets are 1 'Test web server' High, 2 'Test laptop' Low).
Playbooks and steps are created through the real API.
"""
import copy
import json
import sqlite3

import pytest

from playbook_service import recommender, routes
from playbook_service.recommender import RulesError, load_rules, recommend, remediation_priority, score_playbook
from playbook_service.repository import PlaybookRepository
from playbook_service.tests.conftest import BASE

RECOMMEND = f"{BASE}/playbooks/recommendations"
RULES = load_rules(recommender.DEFAULT_RULES_PATH)


# --------------------------------------------------------------------------- helpers
def insert(database, table, **row):
    conn = sqlite3.connect(database)
    try:
        cur = conn.execute(f"INSERT INTO {table} ({', '.join(row)}) VALUES ({', '.join('?' * len(row))})",
                           tuple(row.values()))
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()


@pytest.fixture
def new_incident(database):
    """new_incident(**fields) -> incident_id (Malware / High on asset 1, assigned to 'analyst')."""
    def _create(**fields):
        row = {"title": "Malware found on the web server", "description": "Antivirus raised an alert",
               "category": "Malware", "severity": "High", "reporter_id": 3, "asset_id": 1,
               "assigned_analyst_id": 2, "status": "Under Investigation", **fields}
        return insert(database, "incidents", **row)
    return _create


@pytest.fixture
def new_vulnerability(database):
    def _create(severity, asset_id=1, status="Open"):
        return insert(database, "vulnerabilities", title=f"{severity} test vulnerability",
                      description="Synthetic test data", severity=severity, asset_id=asset_id,
                      discovery_source="Test scan", status=status)
    return _create


@pytest.fixture
def new_threat(database):
    def _create(value, severity="High", threat_type="IP Address"):
        return insert(database, "threats", threat_type=threat_type, threat_value=value,
                      description="Synthetic indicator", severity=severity, source="Test")
    return _create


def context(severity="High", category="Malware", asset=None, vulns=None, threats=None, playbooks=None):
    return {"incident": {"incident_id": 1, "category": category, "severity": severity},
            "asset": asset, "open_vulnerabilities": vulns or {}, "matched_threats": threats or [],
            "candidate_playbooks": playbooks or []}


def playbook(playbook_id, category, severity, steps=0, name=None):
    return {"playbook_id": playbook_id, "name": name or f"Playbook {playbook_id}",
            "incident_category": category, "severity": severity, "step_total": steps}


def write_rules(tmp_path, rules):
    path = tmp_path / "rules.json"
    path.write_text(json.dumps(rules), encoding="utf-8")
    return str(path)


# --------------------------------------------------------------------------- rules file
def test_the_shipped_rules_file_is_valid():
    assert RULES["playbook_match"]["max_results"] == 3
    assert [level["level"] for level in RULES["priority"]["levels"]] == ["P1", "P2", "P3", "P4"]


def test_missing_rules_file_is_reported(tmp_path):
    with pytest.raises(RulesError, match="cannot read"):
        load_rules(str(tmp_path / "missing.json"))


def test_rules_file_that_is_not_json_is_reported(tmp_path):
    path = tmp_path / "rules.json"
    path.write_text("{not json", encoding="utf-8")
    with pytest.raises(RulesError, match="cannot read"):
        load_rules(str(path))


def test_rules_file_saved_with_a_bom_is_accepted(tmp_path):
    path = tmp_path / "rules.json"
    path.write_text(json.dumps(RULES), encoding="utf-8-sig")       # e.g. Set-Content -Encoding utf8
    assert load_rules(str(path)) == RULES


@pytest.mark.parametrize("change, message", [
    (lambda r: r["playbook_match"].pop("same_category"), "missing or wrong value"),
    (lambda r: r["playbook_match"].update(same_severity=-5), "same_severity"),
    (lambda r: r["playbook_match"].update(has_steps="five"), "has_steps"),
    (lambda r: r["playbook_match"].update(has_steps=True), "has_steps"),
    (lambda r: r["playbook_match"].update(max_results=0), "max_results"),
    (lambda r: r["playbook_match"].update(generic_category=7), "generic_category"),
    (lambda r: r["priority"]["incident_severity"].pop("Critical"), "incident_severity"),
    (lambda r: r["priority"]["asset_criticality"].update(Extreme=9), "asset_criticality"),
    (lambda r: r["priority"].update(max_threat_points=-1), "max_threat_points"),
    (lambda r: r["priority"]["levels"].reverse(), "highest minimum down to 0"),
    (lambda r: r["priority"]["levels"].pop(), "highest minimum down to 0"),
    (lambda r: r["priority"]["levels"][0].pop("label"), "missing or wrong value"),
    (lambda r: r.update(min_indicator_length=0), "min_indicator_length"),
])
def test_invalid_rules_are_rejected_with_a_clear_message(tmp_path, change, message):
    rules = copy.deepcopy(RULES)
    change(rules)
    with pytest.raises(RulesError, match=message):
        load_rules(write_rules(tmp_path, rules))


def test_changing_a_number_in_the_rules_changes_the_result(tmp_path):
    rules = copy.deepcopy(RULES)
    rules["priority"]["incident_severity"]["High"] = 9     # a High incident alone is now enough for P1
    changed = load_rules(write_rules(tmp_path, rules))
    ctx = context(severity="High")
    assert remediation_priority(ctx, RULES)["level"] == "P3"
    assert remediation_priority(ctx, changed)["level"] == "P1"


# --------------------------------------------------------------------------- remediation priority
def test_priority_adds_every_factor_and_explains_it():
    ctx = context(severity="High", asset={"asset_name": "Customer database", "criticality_level": "Critical"},
                  vulns={"High": 1}, threats=[{"threat_value": "203.0.113.66", "severity": "High"}])
    result = remediation_priority(ctx, RULES)
    assert result["score"] == 3 + 3 + 1 + 2
    assert (result["level"], result["label"]) == ("P1", "Immediate")
    assert result["reasons"] == [
        "Incident severity is High (+3)",
        "Affected asset 'Customer database' has Critical criticality (+3)",
        "1 open vulnerability on the asset (1 High) (+1)",
        "Known threat indicator named in the incident: 203.0.113.66 (High) (+2)",
    ]


def test_priority_without_an_asset():
    result = remediation_priority(context(severity="Medium"), RULES)
    assert result["score"] == 2 and result["level"] == "P4"
    assert "No affected asset is recorded (+0)" in result["reasons"]


def test_vulnerability_and_threat_points_are_capped():
    ctx = context(severity="Low", asset={"asset_name": "Laptop", "criticality_level": "Low"},
                  vulns={"Critical": 3, "High": 2},
                  threats=[{"threat_value": "a.example", "severity": "Critical"},
                           {"threat_value": "b.example", "severity": "Critical"}])
    result = remediation_priority(ctx, RULES)
    assert result["score"] == 1 + 0 + 3 + 3
    assert result["level"] == "P2"
    assert "5 open vulnerabilities on the asset (3 Critical, 2 High) (+3, capped)" in result["reasons"]
    assert result["reasons"][-1].startswith("Known threat indicators named in the incident")
    assert result["reasons"][-1].endswith("(+3, capped)")


def test_half_points_are_shown_as_decimals():
    ctx = context(severity="Low", asset={"asset_name": "Web server", "criticality_level": "High"},
                  vulns={"Medium": 1})
    result = remediation_priority(ctx, RULES)
    assert result["score"] == 3.5 and result["level"] == "P3"
    assert "1 open vulnerability on the asset (1 Medium) (+0.5)" in result["reasons"]


@pytest.mark.parametrize("severity, criticality, level", [
    ("Critical", "Critical", "P2"),   # 4 + 3 = 7
    ("High", "High", "P3"),           # 3 + 2 = 5
    ("Low", "Low", "P4"),             # 1 + 0 = 1
])
def test_priority_levels(severity, criticality, level):
    ctx = context(severity=severity, asset={"asset_name": "Asset", "criticality_level": criticality})
    assert remediation_priority(ctx, RULES)["level"] == level


# --------------------------------------------------------------------------- playbook scores
@pytest.mark.parametrize("candidate, score", [
    (playbook(1, "Malware", "High", steps=2), 50 + 25 + 5),      # same category, same severity
    (playbook(2, "Malware", "Critical", steps=3), 50 + 10 + 5),  # one level apart
    (playbook(3, "Malware", "Low", steps=1), 50 + 0 + 5),        # too far apart
    (playbook(4, "Malware", "High"), 50 + 25),                   # no steps yet
    (playbook(5, "Other", "High", steps=2), 15 + 25 + 5),        # generic playbook
    (playbook(6, "Phishing", "High", steps=2), 0),               # other category
])
def test_playbook_scores(candidate, score):
    assert score_playbook(candidate, {"category": "Malware", "severity": "High"}, RULES)[0] == score


def test_playbook_score_reasons():
    _, reasons = score_playbook(playbook(2, "Malware", "Critical", steps=3),
                                {"category": "Malware", "severity": "High"}, RULES)
    assert reasons == ["Written for Malware incidents (+50)",
                       "Severity one level apart: Critical playbook for a High incident (+10)",
                       "Has 3 response step(s) ready (+5)"]


def test_recommend_keeps_the_best_three_and_drops_weak_matches():
    ctx = context(playbooks=[
        playbook(1, "Malware", "Low", steps=1),        # 55
        playbook(2, "Other", "Low"),                   # 15 -> under the minimum of 30
        playbook(3, "Malware", "High"),                # 75
        playbook(4, "Other", "High", steps=2),         # 45 -> 4th, left out
        playbook(5, "Malware", "Critical", steps=3),   # 65
    ])
    result = recommend(ctx, RULES)
    assert [(p["playbook_id"], p["score"]) for p in result["recommended_playbooks"]] == [(3, 75), (5, 65), (1, 55)]
    assert result["remediation_priority"]["level"] == "P3"


def test_same_score_prefers_more_steps_then_the_oldest_playbook():
    ctx = context(playbooks=[playbook(7, "Malware", "High", steps=1), playbook(8, "Malware", "High", steps=4),
                             playbook(9, "Malware", "High", steps=1)])
    assert [p["playbook_id"] for p in recommend(ctx, RULES)["recommended_playbooks"]] == [8, 7, 9]


def test_no_candidates_gives_an_empty_list():
    assert recommend(context(), RULES)["recommended_playbooks"] == []


# --------------------------------------------------------------------------- repository
def test_context_reads_asset_open_vulnerabilities_and_named_threats(database, new_incident, new_vulnerability,
                                                                    new_threat, new_playbook):
    incident_id = new_incident(description="Outbound traffic to 203.0.113.66 and LOGIN-UPDATE.example")
    new_vulnerability("Critical")
    new_vulnerability("High")
    new_vulnerability("High")
    new_vulnerability("Critical", status="Resolved")      # not open
    new_vulnerability("High", status="Closed")            # not open
    new_vulnerability("Low", asset_id=2)                  # other asset
    new_threat("203.0.113.66", "High")
    new_threat("login-update.example", "Critical", threat_type="Domain")
    new_threat("203.0.113.6", "Critical")                 # only part of 203.0.113.66
    new_threat("198.51.100.23", "Medium")                 # not named
    new_threat("web", "Critical", threat_type="Other")    # in the title, but shorter than min_indicator_length

    ctx = PlaybookRepository().recommendation_context(incident_id, "Other", 4)
    assert ctx["asset"] == {"asset_id": 1, "asset_name": "Test web server", "criticality_level": "High"}
    assert ctx["open_vulnerabilities"] == {"Critical": 1, "High": 2}
    assert list(ctx["open_vulnerabilities"]) == ["Critical", "High"]
    assert [t["threat_value"] for t in ctx["matched_threats"]] == ["login-update.example", "203.0.113.66"]


def test_context_only_lists_playbooks_of_the_category_or_the_generic_one(database, new_incident, new_playbook,
                                                                         add_step):
    malware = new_playbook(name="Malware containment", incident_category="Malware")
    add_step(malware["playbook_id"], 1)
    add_step(malware["playbook_id"], 2)
    new_playbook(name="General response", incident_category="Other")
    new_playbook(name="Phishing response", incident_category="Phishing")
    ctx = PlaybookRepository().recommendation_context(new_incident(), "Other", 4)
    assert [(p["name"], p["step_total"]) for p in ctx["candidate_playbooks"]] == [
        ("Malware containment", 2), ("General response", 0)]


def test_context_without_an_asset(database, new_incident):
    ctx = PlaybookRepository().recommendation_context(new_incident(asset_id=None), "Other", 4)
    assert ctx["asset"] is None and ctx["open_vulnerabilities"] == {}


def test_context_of_an_unknown_incident_is_none(database):
    assert PlaybookRepository().recommendation_context(999, "Other", 4) is None


# --------------------------------------------------------------------------- API
@pytest.fixture
def scenario(new_incident, new_vulnerability, new_threat, new_playbook, add_step):
    """Malware / High incident on the High web server, one Critical open vulnerability,
    one High indicator named in the description, and four playbooks."""
    containment = new_playbook(name="Malware containment", incident_category="Malware", severity="Critical")
    for step in (1, 2, 3):
        add_step(containment["playbook_id"], step)
    new_playbook(name="Malware clean-up for workstations", incident_category="Malware", severity="Low")
    general = new_playbook(name="General incident response", incident_category="Other", severity="High")
    add_step(general["playbook_id"], 1)
    new_playbook(name="Phishing response", incident_category="Phishing", severity="High")
    new_vulnerability("Critical")
    new_threat("203.0.113.66", "High")
    return new_incident(description="The server keeps connecting to 203.0.113.66")


def test_admin_gets_recommendations(client, auth, scenario, services):
    logged_before = len(services.actions())
    response = client.get(f"{RECOMMEND}?incident_id={scenario}", headers=auth("admin"))
    body = response.get_json()
    assert response.status_code == 200
    assert body["message"] == f"3 playbook(s) recommended for incident #{scenario}"
    data = body["data"]
    assert data["incident"]["category"] == "Malware" and data["incident"]["assigned_analyst_id"] == 2
    assert [(p["name"], p["score"]) for p in data["recommended_playbooks"]] == [
        ("Malware containment", 65), ("Malware clean-up for workstations", 50), ("General incident response", 45)]
    assert data["remediation_priority"]["level"] == "P1"          # 3 + 2 + 2 + 2 = 9
    assert data["remediation_priority"]["score"] == 9
    assert data["context"]["open_vulnerabilities"] == {"Critical": 1}
    assert data["context"]["matched_threats"][0]["threat_value"] == "203.0.113.66"
    assert len(services.actions()) == logged_before               # read only: nothing logged or changed


def test_assigned_analyst_gets_recommendations(client, auth, scenario):
    assert client.get(f"{RECOMMEND}?incident_id={scenario}", headers=auth("analyst")).status_code == 200


def test_analyst_cannot_see_an_incident_assigned_to_someone_else(client, auth, scenario, services):
    response = client.get(f"{RECOMMEND}?incident_id={scenario}", headers=auth("analyst2"))
    assert response.status_code == 403
    assert "UNAUTHORIZED_ACCESS" in services.actions()


def test_analyst_cannot_see_an_unassigned_incident(client, auth, new_incident):
    incident_id = new_incident(assigned_analyst_id=None, status="Open")
    assert client.get(f"{RECOMMEND}?incident_id={incident_id}", headers=auth("analyst")).status_code == 403
    assert client.get(f"{RECOMMEND}?incident_id={incident_id}", headers=auth("admin")).status_code == 200


@pytest.mark.parametrize("role", ["employee", "auditor"])
def test_other_roles_are_not_allowed(client, auth, scenario, role):
    assert client.get(f"{RECOMMEND}?incident_id={scenario}", headers=auth(role)).status_code == 403


def test_token_is_required(client, scenario):
    assert client.get(f"{RECOMMEND}?incident_id={scenario}").status_code == 401


@pytest.mark.parametrize("query, message", [
    ("", "incident_id is required"),
    ("?incident_id=", "incident_id is required"),
    ("?incident_id=abc", "incident_id"),
    ("?incident_id=0", "incident_id"),
    ("?incident_id=1&limit=5", "Unknown query parameter(s): limit"),
])
def test_bad_queries_are_rejected(client, auth, query, message):
    response = client.get(f"{RECOMMEND}{query}", headers=auth("admin"))
    assert response.status_code == 400
    assert message in response.get_json()["message"]


def test_unknown_incident_is_404(client, auth):
    response = client.get(f"{RECOMMEND}?incident_id=999", headers=auth("admin"))
    assert response.status_code == 404
    assert response.get_json()["message"] == "Incident with id 999 not found"


def test_no_matching_playbook_still_gives_the_priority(client, auth, new_incident, new_playbook):
    new_playbook(incident_category="Phishing")
    incident_id = new_incident(category="Data Leakage", severity="Low", asset_id=2)
    body = client.get(f"{RECOMMEND}?incident_id={incident_id}", headers=auth("admin")).get_json()
    assert body["message"] == f"No playbook matches incident #{incident_id} (Data Leakage, Low); " \
                              f"remediation priority only"
    assert body["data"]["recommended_playbooks"] == []
    assert body["data"]["remediation_priority"]["level"] == "P4"


def test_recommendations_use_the_rules_the_service_loaded(client, auth, scenario, monkeypatch):
    rules = copy.deepcopy(RULES)
    rules["playbook_match"]["max_results"] = 1
    monkeypatch.setattr(routes, "RULES", rules)
    data = client.get(f"{RECOMMEND}?incident_id={scenario}", headers=auth("admin")).get_json()["data"]
    assert [p["name"] for p in data["recommended_playbooks"]] == ["Malware containment"]


def test_recommendations_route_does_not_clash_with_playbook_ids(client, auth, new_playbook):
    playbook_id = new_playbook()["playbook_id"]
    assert client.get(f"{BASE}/playbooks/{playbook_id}", headers=auth("admin")).status_code == 200
    assert client.get(f"{BASE}/playbooks/recommendations?incident_id=5", headers=auth("admin")).status_code == 404
