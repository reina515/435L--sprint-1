# tests for the security reports service, same idea as the asset tests: temp database, nothing else running
import pytest

from report_service.repository import ReportRepository

BASE = "/Hamed_Bou_Saleh/reports"
ENDPOINTS = ["summary", "incidents", "assets", "threats", "vulnerabilities", "activity"]


@pytest.fixture
def populated(seed):
    a1 = seed.asset(name="db", ip="10.0.0.1", criticality="Critical", asset_type="Database")
    a2 = seed.asset(name="web", ip="10.0.0.2", criticality="Low", asset_type="Server")
    seed.vulnerability(a1, cve="CVE-2021-0001", severity="Critical", cvss=9.1)
    seed.vulnerability(a1, cve="CVE-2021-0002", severity="Critical", cvss=9.9, status="Resolved")
    seed.vulnerability(a2, cve="CVE-2021-0003", severity="Low", cvss=2.0)
    seed.incident(a1, severity="High", status="Open")
    seed.incident(a2, severity="Low", status="Closed")
    for i in range(7):
        seed.threat(f"evil{i}.example", severity="Critical" if i == 0 else "Low", date=f"2026-01-0{i + 1} 00:00:00")
    for action in ["LOGIN_SUCCESS", "LOGIN_FAILED", "LOGIN_FAILED", "ASSET_CREATED"]:
        seed.log(action)
    return seed


# repository (unit)
# put known rows in the database and check the numbers in the summary
def test_summary_counts(populated, auth):
    auth("admin")  # creates one user row
    s = ReportRepository().summary()
    assert s == {"users": 1, "assets": 2, "open_incidents": 1, "critical_threats": 1, "open_vulnerabilities": 2}


# nothing in the tables should give 0s, not an error
def test_empty_database_gives_zeros_not_errors():
    repo = ReportRepository()
    assert repo.summary() == {"users": 0, "assets": 0, "open_incidents": 0, "critical_threats": 0,
                              "open_vulnerabilities": 0}
    assert repo.incidents()["incidents_by_severity"] == {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
    assert repo.vulnerabilities()["critical_vulnerabilities"] == {"count": 0, "items": []}
    assert repo.threats()["recent_threats"] == []


def test_grouped_counts_keep_order_and_fill_missing_with_zero(populated):
    result = ReportRepository().incidents()
    assert list(result["incidents_by_severity"]) == ["Low", "Medium", "High", "Critical"]
    assert result["incidents_by_severity"] == {"Low": 1, "Medium": 0, "High": 1, "Critical": 0}
    assert result["incidents_by_status"]["Closed"] == 1 and result["incidents_by_status"]["Mitigated"] == 0


def test_asset_report(populated):
    r = ReportRepository().assets()
    assert r["total_assets"] == 2 and r["critical_assets"] == 1
    assert r["assets_by_type"] == {"Database": 1, "Server": 1}


# only the latest five threats, newest on top
def test_recent_threats_are_newest_five_first(populated):
    recent = ReportRepository().threats()["recent_threats"]
    assert len(recent) == 5
    assert [t["threat_value"] for t in recent][:2] == ["evil6.example", "evil5.example"]


def test_critical_vulnerabilities_sorted_by_cvss_desc(populated):
    crit = ReportRepository().vulnerabilities()["critical_vulnerabilities"]
    assert crit["count"] == 2 and [v["cvss_score"] for v in crit["items"]] == [9.9, 9.1]


def test_critical_list_can_be_switched_to_another_severity(populated):
    low = ReportRepository().vulnerabilities("Low")["critical_vulnerabilities"]
    assert low["count"] == 1 and low["items"][0]["cve_id"] == "CVE-2021-0003"


def test_activity_report_counts_logins(populated):
    r = ReportRepository().activity()
    assert r["total_user_activities"] == 4 and r["login_attempts"] == 3 and r["failed_login_attempts"] == 2
    assert r["most_performed_actions"][0] == {"action": "LOGIN_FAILED", "count": 2}


# API + RBAC
@pytest.mark.parametrize("endpoint", ENDPOINTS)
@pytest.mark.parametrize("role", ["admin", "auditor"])
def test_admin_and_auditor_can_generate_every_report(client, auth, populated, endpoint, role):
    r = client.get(f"{BASE}/{endpoint}", headers=auth(role))
    body = r.get_json()
    assert r.status_code == 200 and body["status"] == "success" and body["generated_at"] and body["data"]


# only admin and auditor can read reports
@pytest.mark.parametrize("endpoint", ENDPOINTS)
@pytest.mark.parametrize("role", ["analyst", "employee"])
def test_other_roles_are_forbidden(client, auth, endpoint, role, audit_events):
    r = client.get(f"{BASE}/{endpoint}", headers=auth(role))
    assert r.status_code == 403 and r.get_json()["status"] == "error"
    assert any(e["action"] == "UNAUTHORIZED_ACCESS" for e in audit_events)


@pytest.mark.parametrize("endpoint", ENDPOINTS)
def test_reports_require_authentication(client, endpoint):
    assert client.get(f"{BASE}/{endpoint}").status_code == 401


def test_reports_reject_expired_or_forged_tokens(client):
    import jwt
    forged = jwt.encode({"sub": "1", "jti": "x", "exp": 9999999999}, "wrong-secret", algorithm="HS256")
    assert client.get(f"{BASE}/summary", headers={"Authorization": f"Bearer {forged}"}).status_code == 401


# a valid token of a suspended account is still blocked
def test_suspended_user_is_blocked_with_403(client, auth, seed):
    headers = auth("admin")
    seed.run("UPDATE users SET account_status = 'Suspended'")
    r = client.get(f"{BASE}/summary", headers=headers)
    assert r.status_code == 403 and "suspended" in r.get_json()["message"].lower()


def test_deleted_user_token_is_401(client, auth, seed):
    headers = auth("admin")
    seed.run("DELETE FROM users")
    assert client.get(f"{BASE}/summary", headers=headers).status_code == 401


# POST / PUT / DELETE on the reports should not be allowed
def test_reports_are_read_only(client, auth):
    for method in (client.post, client.put, client.delete):
        assert method(f"{BASE}/summary", headers=auth("admin")).status_code == 405


def test_unknown_report_is_json_404(client, auth):
    r = client.get(f"{BASE}/unknown", headers=auth("admin"))
    assert r.status_code == 404 and r.get_json()["message"] == "Endpoint not found"


# vulnerability report filter (400)
def test_severity_filter_changes_the_listed_items(client, auth, populated):
    r = client.get(f"{BASE}/vulnerabilities?severity=low", headers=auth("auditor"))
    assert r.status_code == 200 and r.get_json()["data"]["critical_vulnerabilities"]["count"] == 1


@pytest.mark.parametrize("query", ["severity=bogus", "severity=", "colour=red"])
def test_vulnerability_report_bad_query_is_400_or_ignored_when_blank(client, auth, query):
    r = client.get(f"{BASE}/vulnerabilities?{query}", headers=auth("admin"))
    assert r.status_code == (200 if query == "severity=" else 400)


# errors and enhancements
def test_unexpected_error_is_generic_500(client, auth):
    r = client.get(f"{BASE}/summary", headers={**auth("admin"), "X-Service-Key": "test-service-key",
                                               "X-Inject-Fault": "unexpected"})
    assert r.status_code == 500 and "secret" not in r.get_data(as_text=True)


def test_locked_database_is_503_with_retry_message(client, auth):
    r = client.get(f"{BASE}/summary", headers={**auth("admin"), "X-Service-Key": "test-service-key",
                                               "X-Inject-Fault": "db_unavailable"})
    assert r.status_code == 503 and "temporarily unavailable" in r.get_json()["message"]


# set the limit to 2, third request must be 429
def test_reports_are_rate_limited_and_limit_is_configurable(client, auth, monkeypatch):
    monkeypatch.setenv("RATE_LIMIT_ENABLED", "true")
    monkeypatch.setenv("RATE_LIMIT_REPORTS", "2/60")
    admin = auth("admin")
    codes = [client.get(f"{BASE}/summary", headers=admin).status_code for _ in range(4)]
    assert codes == [200, 200, 429, 429]
    r = client.get(f"{BASE}/assets", headers=admin)  # same scope, so also limited
    assert r.status_code == 429 and r.headers["Retry-After"]


def test_rate_limit_can_be_switched_off(client, auth, monkeypatch):
    monkeypatch.setenv("RATE_LIMIT_REPORTS", "1/60")  # ignored because RATE_LIMIT_ENABLED=false
    admin = auth("admin")
    assert [client.get(f"{BASE}/summary", headers=admin).status_code for _ in range(3)] == [200] * 3


def test_ready_and_health(client, monkeypatch):
    monkeypatch.setattr("shared.hardening.ServiceClient.get", lambda self, path, **kw: (None, {}))
    r = client.get("/ready")  # audit service is optional for reports
    assert r.status_code == 200 and "degraded" in r.get_json()["message"]
    assert client.get("/health").status_code == 200
