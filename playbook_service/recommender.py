"""
Security Response Recommendation - Playbook Service (Sprint 2 enhancement)
Implemented by: Hayam Itani

Suggests which playbooks to use for an incident and how urgently to respond (remediation priority),
and explains every point it gives. All the numbers come from recommendation_rules.json, so the
rules can be changed without changing code (another file: RECOMMENDATION_RULES_PATH in .env).

The rules are read once, when the service starts (routes.py); a broken file stops the start with
a message that names the wrong value, instead of giving odd recommendations later.

Data used (read only, see PlaybookRepository.recommendation_context):
  incident         category, severity, title and description      incidents (Incident service)
  asset            criticality of the affected asset              assets (Asset service)
  vulnerabilities  open ones on that asset (not Resolved/Closed)  vulnerabilities (Vulnerability service)
  threats          stored indicators named in the incident text   threats (Threat Intelligence service)
  playbooks        same category or the generic one, with steps   playbooks, response_actions

Remediation priority = incident severity + asset criticality + open vulnerabilities (capped)
                       + matched threat indicators (capped)  ->  the first level whose minimum is reached
Playbook score       = category (same, or the generic one) + severity (same, or one level apart)
                       + has steps;  playbooks under minimum_score are left out, the best max_results kept
"""
import json
import os

import shared.config  # noqa: F401  (loads .env before RECOMMENDATION_RULES_PATH is read)
from shared.security import SEVERITIES

DEFAULT_RULES_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "recommendation_rules.json")
RULES_PATH = os.getenv("RECOMMENDATION_RULES_PATH") or DEFAULT_RULES_PATH


class RulesError(Exception):
    """The rules file cannot be read or has a missing / wrong value."""


def load_rules(path):
    """Read and check a rules file.

    :param path: path of a JSON rules file
    :type path: str
    :return: the checked rules
    :rtype: dict
    :raises RulesError: the file cannot be read or is not valid
    """
    try:
        with open(path, encoding="utf-8-sig") as f:     # -sig: also accepts a file saved with a BOM
            rules = json.load(f)
    except (OSError, ValueError) as exc:
        raise RulesError(f"cannot read {os.path.basename(path)}: {exc}")
    _check_rules(rules)
    return rules


def remediation_priority(context, rules):
    """How urgently to respond to the incident, with the reason for every point.

    :param context: incident, asset, open_vulnerabilities, matched_threats
    :type context: dict
    :param rules: checked rules
    :type rules: dict
    :return: level, label, score, reasons
    :rtype: dict
    """
    p = rules["priority"]
    incident, asset = context["incident"], context["asset"]
    points = p["incident_severity"][incident["severity"]]
    score, reasons = points, [f"Incident severity is {incident['severity']} (+{_num(points)})"]

    if asset:
        points = p["asset_criticality"][asset["criticality_level"]]
        score += points
        reasons.append(f"Affected asset '{asset['asset_name']}' has {asset['criticality_level']} criticality "
                       f"(+{_num(points)})")
    else:
        reasons.append("No affected asset is recorded (+0)")

    vulns = context["open_vulnerabilities"]
    count = sum(vulns.values())
    if count:
        raw = sum(p["open_vulnerability"][severity] * n for severity, n in vulns.items())
        points = min(raw, p["max_vulnerability_points"])
        score += points
        detail = ", ".join(f"{n} {severity}" for severity, n in vulns.items() if n)
        reasons.append(f"{count} open vulnerabilit{'y' if count == 1 else 'ies'} on the asset ({detail}) "
                       f"(+{_num(points)}{', capped' if raw > points else ''})")

    threats = context["matched_threats"]
    if threats:
        raw = sum(p["matched_threat"][t["severity"]] for t in threats)
        points = min(raw, p["max_threat_points"])
        score += points
        named = ", ".join(f"{t['threat_value']} ({t['severity']})" for t in threats[:5])
        reasons.append(f"Known threat indicator{'s' if len(threats) > 1 else ''} named in the incident: "
                       f"{named} (+{_num(points)}{', capped' if raw > points else ''})")

    level = next(level for level in p["levels"] if score >= level["minimum"])
    return {"level": level["level"], "label": level["label"], "score": _num(score), "reasons": reasons}


def score_playbook(playbook, incident, rules):
    """Score one playbook for one incident.

    :param playbook: playbook_id, name, incident_category, severity, step_total
    :type playbook: dict
    :param incident: at least category and severity
    :type incident: dict
    :param rules: checked rules
    :type rules: dict
    :return: (score, reasons)
    :rtype: tuple[float, list[str]]
    """
    m = rules["playbook_match"]
    if playbook["incident_category"] == incident["category"]:
        score, reasons = m["same_category"], [f"Written for {incident['category']} incidents "
                                              f"(+{_num(m['same_category'])})"]
    elif playbook["incident_category"] == m["generic_category"]:
        score, reasons = m["generic_category_points"], [f"General playbook for any incident "
                                                        f"(+{_num(m['generic_category_points'])})"]
    else:
        return 0, [f"Written for {playbook['incident_category']} incidents, not {incident['category']}"]

    gap = abs(SEVERITIES.index(playbook["severity"]) - SEVERITIES.index(incident["severity"]))
    if gap == 0:
        score += m["same_severity"]
        reasons.append(f"Same severity: {incident['severity']} (+{_num(m['same_severity'])})")
    elif gap == 1:
        score += m["severity_one_level_apart"]
        reasons.append(f"Severity one level apart: {playbook['severity']} playbook for a {incident['severity']} "
                       f"incident (+{_num(m['severity_one_level_apart'])})")
    else:
        reasons.append(f"Severity too far apart: {playbook['severity']} playbook for a {incident['severity']} "
                       f"incident (+0)")

    if playbook["step_total"]:
        score += m["has_steps"]
        reasons.append(f"Has {playbook['step_total']} response step(s) ready (+{_num(m['has_steps'])})")
    else:
        reasons.append("Has no response steps yet (+0)")
    return score, reasons


def recommend(context, rules):
    """Remediation priority plus the best matching playbooks, best first.

    :param context: from PlaybookRepository.recommendation_context
    :type context: dict
    :param rules: checked rules
    :type rules: dict
    :return: remediation_priority and recommended_playbooks
    :rtype: dict
    """
    m = rules["playbook_match"]
    scored = []
    for playbook in context["candidate_playbooks"]:
        score, reasons = score_playbook(playbook, context["incident"], rules)
        if score >= m["minimum_score"]:
            scored.append({"playbook_id": playbook["playbook_id"], "name": playbook["name"],
                           "incident_category": playbook["incident_category"], "severity": playbook["severity"],
                           "steps": playbook["step_total"], "score": _num(score), "reasons": reasons})
    # best score first; same score: the one with more steps ready, then the oldest playbook
    scored.sort(key=lambda p: (-p["score"], -p["steps"], p["playbook_id"]))
    return {"remediation_priority": remediation_priority(context, rules),
            "recommended_playbooks": scored[:m["max_results"]]}


def _num(value):
    """2.0 -> 2, 2.5 -> 2.5 (for readable reasons)."""
    return int(value) if float(value).is_integer() else round(value, 1)


def _check_number(value, name):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0:
        raise RulesError(f"'{name}' must be a number of 0 or more")


def _check_rules(rules):
    """Fail early with a clear message instead of giving odd recommendations."""
    try:
        match, priority = rules["playbook_match"], rules["priority"]
        for key in ("same_category", "generic_category_points", "same_severity", "severity_one_level_apart",
                    "has_steps", "minimum_score"):
            _check_number(match[key], f"playbook_match.{key}")
        if isinstance(match["max_results"], bool) or not isinstance(match["max_results"], int) \
                or match["max_results"] < 1:
            raise RulesError("'playbook_match.max_results' must be a whole number of 1 or more")
        if not isinstance(match["generic_category"], str):
            raise RulesError("'playbook_match.generic_category' must be a category name")

        for key in ("incident_severity", "asset_criticality", "open_vulnerability", "matched_threat"):
            if set(priority[key]) != set(SEVERITIES):
                raise RulesError(f"'priority.{key}' needs exactly {', '.join(SEVERITIES)}")
            for severity, value in priority[key].items():
                _check_number(value, f"priority.{key}.{severity}")
        _check_number(priority["max_vulnerability_points"], "priority.max_vulnerability_points")
        _check_number(priority["max_threat_points"], "priority.max_threat_points")

        levels = priority["levels"]
        for level in levels:
            _check_number(level["minimum"], "priority.levels.minimum")
            if not isinstance(level["level"], str) or not isinstance(level["label"], str):
                raise RulesError("every priority level needs a 'level' and a 'label'")
        minimums = [level["minimum"] for level in levels]
        if not levels or minimums != sorted(minimums, reverse=True) or minimums[-1] != 0:
            raise RulesError("'priority.levels' must go from the highest minimum down to 0")

        length = rules["min_indicator_length"]
        if isinstance(length, bool) or not isinstance(length, int) or length < 1:
            raise RulesError("'min_indicator_length' must be a whole number of 1 or more")
    except (KeyError, TypeError, AttributeError) as exc:
        raise RulesError(f"missing or wrong value in the rules: {exc}")
