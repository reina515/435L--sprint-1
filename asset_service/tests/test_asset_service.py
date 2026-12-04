# tests for the asset service. they run on a temporary database (conftest + sprint2_testkit) and the
# call to the users service is faked, so no other service needs to be running
import pytest

from shared.errors import ValidationError
from shared.user_client import UserServiceUnavailable
from asset_service.repository import AssetRepository
from asset_service.validators import validate_ip

BASE = "/Hamed_Bou_Saleh/assets"
VALID = {"asset_name": "Finance laptop", "asset_type": "Workstation", "ip_address": "192.0.2.10",
         "owner_id": 1, "department": "Finance", "criticality_level": "Medium"}


@pytest.fixture
def owner_exists(monkeypatch):
    # pretend the users service says every owner exists
    monkeypatch.setattr("asset_service.routes.get_user", lambda uid: {"user_id": uid})


@pytest.fixture
def admin(auth):
    return auth("admin")


# validators (unit)
# ip validation first, the easy pure function tests
@pytest.mark.parametrize("value,expected", [("192.168.1.1", "192.168.1.1"), (" 10.0.0.5 ", "10.0.0.5"),
                                            ("::1", "::1"), ("2001:db8::1", "2001:db8::1")])
def test_validate_ip_accepts_ipv4_and_ipv6(value, expected):
    assert validate_ip(value) == expected


@pytest.mark.parametrize("value", ["999.1.1.1", "1.2.3", "abc", "", "1.2.3.4.5", "10.0.0.256"])
def test_validate_ip_rejects_bad_format(value):
    with pytest.raises(ValidationError, match="Invalid IP address"):
        validate_ip(value)


@pytest.mark.parametrize("value", [None, 12345, ["1.1.1.1"]])
def test_validate_ip_rejects_non_strings(value):
    with pytest.raises(ValidationError, match="must be a string"):
        validate_ip(value)


# repository (unit)
def test_repository_create_get_update_delete(seed):
    repo = AssetRepository()
    asset_id = repo.create("DB1", "Database", "10.1.1.1", "Linux", None, "IT", "DC", "Critical", "Active")
    asset = repo.get_by_id(asset_id)
    assert asset.asset_name == "DB1" and asset.criticality_level == "Critical"
    repo.update(asset_id, {"status": "Inactive", "ip_address": "6.6.6.6"})  # ip is not updatable
    asset = repo.get_by_id(asset_id)
    assert asset.status == "Inactive" and asset.ip_address == "10.1.1.1"
    assert repo.delete(asset_id) is True
    assert repo.get_by_id(asset_id) is None
    assert repo.delete(asset_id) is False


def test_repository_search_combines_filters_and_counts_total(seed):
    for i in range(5):
        seed.asset(name=f"web-{i}", ip=f"10.0.0.{i}", criticality="High", department="IT")
    seed.asset(name="hr-box", ip="10.0.1.1", criticality="Low", department="HR")
    repo = AssetRepository()
    rows, total = repo.search({"criticality_level": "High"}, limit=2, offset=0)
    assert len(rows) == 2 and total == 5
    rows, total = repo.search({"criticality_level": "High", "department": "HR"}, 10, 0)
    assert rows == [] and total == 0


def test_repository_search_treats_percent_and_underscore_literally(seed):
    seed.asset(name="disk 100% full", ip="10.0.0.1")
    seed.asset(name="plain", ip="10.0.0.2")
    rows, total = AssetRepository().search({"asset_name": "%"}, 10, 0)
    assert total == 1 and rows[0].asset_name == "disk 100% full"


# a sql injection string should just be saved as text, it must not run
def test_repository_sql_injection_string_is_just_text(seed):
    seed.asset()
    rows, total = AssetRepository().search({"asset_name": "x'; DROP TABLE assets;--"}, 10, 0)
    assert total == 0
    assert AssetRepository().search({}, 10, 0)[1] == 1  # table still there


# used by delete, an asset that is still referenced cannot be removed
def test_repository_count_references(seed):
    asset_id = seed.asset()
    seed.vulnerability(asset_id)
    seed.vulnerability(asset_id, cve="CVE-2020-0001")
    seed.incident(asset_id)
    assert AssetRepository().count_references(asset_id) == (1, 2)


# POST /assets
def test_create_asset_success_and_audit_event(client, admin, owner_exists, audit_events):
    r = client.post(BASE, json=VALID, headers=admin)
    assert r.status_code == 201
    body = r.get_json()
    assert body["status"] == "success" and body["data"]["asset_id"] >= 1
    assert body["data"]["status"] == "Active"  # default
    assert audit_events[-1]["action"] == "ASSET_CREATED"
    assert r.headers["X-Student-Name"] == "Hamed Bou Saleh"


# every required field is removed one by one, each one must give 400
@pytest.mark.parametrize("missing", ["asset_name", "asset_type", "ip_address", "owner_id",
                                     "department", "criticality_level"])
def test_create_asset_missing_required_field_is_400(client, admin, owner_exists, missing):
    body = {k: v for k, v in VALID.items() if k != missing}
    r = client.post(BASE, json=body, headers=admin)
    assert r.status_code == 400 and r.get_json()["status"] == "error"


@pytest.mark.parametrize("field,value", [("ip_address", "300.1.1.1"), ("criticality_level", "Extreme"),
                                         ("asset_type", "Toaster"), ("status", "Broken"),
                                         ("asset_name", "x"), ("owner_id", "abc"), ("owner_id", -4)])
def test_create_asset_invalid_values_are_400(client, admin, owner_exists, field, value):
    r = client.post(BASE, json={**VALID, field: value}, headers=admin)
    assert r.status_code == 400


def test_create_asset_unknown_field_is_400(client, admin, owner_exists):
    r = client.post(BASE, json={**VALID, "is_admin": True}, headers=admin)
    assert r.status_code == 400


def test_create_asset_malformed_json_is_400(client, admin):
    r = client.post(BASE, data="{not json", headers={**admin, "Content-Type": "application/json"})
    assert r.status_code == 400


def test_create_asset_wrong_content_type_is_415(client, admin):
    r = client.post(BASE, data="asset_name=x", headers={**admin, "Content-Type": "text/plain"})
    assert r.status_code == 415


def test_create_asset_unknown_owner_is_404(client, admin, monkeypatch):
    monkeypatch.setattr("asset_service.routes.get_user", lambda uid: None)
    r = client.post(BASE, json=VALID, headers=admin)
    assert r.status_code == 404 and "Owner user" in r.get_json()["message"]


# the users service is faked as down, so we cant check the owner
def test_create_asset_users_service_down_is_503(client, admin, monkeypatch):
    def down(uid):
        raise UserServiceUnavailable("down")
    monkeypatch.setattr("asset_service.routes.get_user", down)
    r = client.post(BASE, json=VALID, headers=admin)
    assert r.status_code == 503


def test_create_asset_without_token_is_401(client):
    assert client.post(BASE, json=VALID).status_code == 401


def test_create_asset_with_garbage_token_is_401(client):
    r = client.post(BASE, json=VALID, headers={"Authorization": "Bearer not.a.jwt"})
    assert r.status_code == 401


def test_create_asset_malformed_auth_header_is_401(client):
    assert client.post(BASE, json=VALID, headers={"Authorization": "Token abc"}).status_code == 401


# only the admin can create, other roles get 403 and it shows in the audit log
@pytest.mark.parametrize("role", ["analyst", "employee", "auditor"])
def test_create_asset_non_admin_is_403_and_logged(client, auth, owner_exists, audit_events, role):
    r = client.post(BASE, json=VALID, headers=auth(role))
    assert r.status_code == 403
    assert any(e["action"] == "UNAUTHORIZED_ACCESS" for e in audit_events)


# GET
def test_get_asset_success_and_404(client, admin, seed):
    asset_id = seed.asset(name="Mail server")
    ok = client.get(f"{BASE}/{asset_id}", headers=admin)
    assert ok.status_code == 200 and ok.get_json()["data"]["asset_name"] == "Mail server"
    assert client.get(f"{BASE}/9999", headers=admin).status_code == 404


@pytest.mark.parametrize("bad_id", ["abc", "0", "-1", "1.5"])
def test_get_asset_bad_id_is_400(client, admin, bad_id):
    assert client.get(f"{BASE}/{bad_id}", headers=admin).status_code == 400


# analyst can see one asset by id but not the whole list
def test_analyst_can_view_one_asset_but_not_list(client, auth, seed):
    asset_id = seed.asset()
    analyst = auth("analyst")
    assert client.get(f"{BASE}/{asset_id}", headers=analyst).status_code == 200
    assert client.get(BASE, headers=analyst).status_code == 403


def test_employee_cannot_view_assets(client, auth, seed):
    asset_id = seed.asset()
    assert client.get(f"{BASE}/{asset_id}", headers=auth("employee")).status_code == 403


# limit and offset, and the total should stay the same on every page
def test_list_assets_pagination(client, auth, seed):
    for i in range(7):
        seed.asset(name=f"a{i}", ip=f"10.0.0.{i}")
    r = client.get(f"{BASE}?limit=3&offset=2", headers=auth("auditor"))
    body = r.get_json()
    assert r.status_code == 200 and body["count"] == 3 and body["total"] == 7


@pytest.mark.parametrize("query", ["limit=0", "limit=501", "offset=-1", "limit=abc"])
def test_list_assets_bad_pagination_is_400(client, admin, query):
    assert client.get(f"{BASE}?{query}", headers=admin).status_code == 400


# search
def test_search_by_filters(client, auth, seed):
    seed.asset(name="web-1", ip="10.0.0.1", criticality="High", department="IT")
    seed.asset(name="web-2", ip="10.0.0.2", criticality="Low", department="IT")
    r = client.get(f"{BASE}/search?department=IT&criticality=High", headers=auth("analyst"))
    assert r.status_code == 200 and r.get_json()["total"] == 1


def test_search_no_match_is_200_with_message(client, admin):
    r = client.get(f"{BASE}/search?name=nothing", headers=admin)
    assert r.status_code == 200 and r.get_json()["data"] == []
    assert "No assets match" in r.get_json()["message"]


def test_search_unknown_parameter_is_400(client, admin):
    r = client.get(f"{BASE}/search?nmae=x", headers=admin)
    assert r.status_code == 400 and "allowed_parameters" in r.get_json()["details"]


def test_search_invalid_ip_is_400(client, admin):
    assert client.get(f"{BASE}/search?ip=999.0.0.1", headers=admin).status_code == 400


# PUT
def test_update_asset_success_and_audit(client, admin, owner_exists, seed, audit_events):
    asset_id = seed.asset(criticality="Low")
    r = client.put(f"{BASE}/{asset_id}", json={"criticality_level": "Critical", "status": "Inactive"},
                   headers=admin)
    assert r.status_code == 200 and r.get_json()["data"]["criticality_level"] == "Critical"
    assert "criticality_level: Low to Critical" in audit_events[-1]["description"]


# ip is not in the allowed update fields so sending it is a 400
def test_update_asset_cannot_change_ip(client, admin, seed):
    asset_id = seed.asset()
    assert client.put(f"{BASE}/{asset_id}", json={"ip_address": "1.1.1.1"}, headers=admin).status_code == 400


def test_update_missing_asset_is_404(client, admin):
    assert client.put(f"{BASE}/4242", json={"status": "Inactive"}, headers=admin).status_code == 404


def test_update_owner_must_exist(client, admin, seed, monkeypatch):
    asset_id = seed.asset()
    monkeypatch.setattr("asset_service.routes.get_user", lambda uid: None)
    assert client.put(f"{BASE}/{asset_id}", json={"owner_id": 77}, headers=admin).status_code == 404


def test_update_asset_as_analyst_is_403(client, auth, seed):
    asset_id = seed.asset()
    assert client.put(f"{BASE}/{asset_id}", json={"status": "Inactive"}, headers=auth("analyst")).status_code == 403


# DELETE
def test_delete_asset_success(client, admin, seed, audit_events):
    asset_id = seed.asset()
    assert client.delete(f"{BASE}/{asset_id}", headers=admin).status_code == 200
    assert client.get(f"{BASE}/{asset_id}", headers=admin).status_code == 404
    assert audit_events[-1]["action"] == "ASSET_DELETED" and audit_events[-1]["severity"] == "Warning"


# the asset still has a vulnerability pointing to it so delete is refused
def test_delete_asset_in_use_is_409(client, admin, seed):
    asset_id = seed.asset()
    seed.vulnerability(asset_id)
    r = client.delete(f"{BASE}/{asset_id}", headers=admin)
    assert r.status_code == 409 and "1 vulnerability" in r.get_json()["message"]
    assert client.get(f"{BASE}/{asset_id}", headers=admin).status_code == 200


def test_delete_missing_asset_is_404(client, admin):
    assert client.delete(f"{BASE}/31337", headers=admin).status_code == 404


def test_delete_asset_as_auditor_is_403(client, auth, seed):
    asset_id = seed.asset()
    assert client.delete(f"{BASE}/{asset_id}", headers=auth("auditor")).status_code == 403


# error handling
def test_unknown_endpoint_is_json_404(client):
    r = client.get("/Hamed_Bou_Saleh/nope")
    assert r.status_code == 404 and r.get_json()["status"] == "error"


def test_wrong_method_is_405(client, admin):
    assert client.patch(BASE, headers=admin).status_code == 405


# the real error has a password in it, the client must only see the generic message
def test_unexpected_error_returns_generic_500_without_leaking(client, admin):
    r = client.get(f"{BASE}/1", headers={**admin, "X-Service-Key": "test-service-key",
                                         "X-Inject-Fault": "unexpected"})
    assert r.status_code == 500
    assert r.get_json() == {"status": "error", "message": "Internal server error"}
    assert "secret" not in r.get_data(as_text=True) and "Traceback" not in r.get_data(as_text=True)


def test_database_error_returns_generic_500(client, admin):
    r = client.get(f"{BASE}/1", headers={**admin, "X-Service-Key": "test-service-key",
                                         "X-Inject-Fault": "db_error"})
    assert r.status_code == 500 and "/var/db" not in r.get_data(as_text=True)


# sqlite says "database is locked" so we answer 503 and not 500
def test_locked_database_returns_503(client, admin):
    r = client.get(f"{BASE}/1", headers={**admin, "X-Service-Key": "test-service-key",
                                         "X-Inject-Fault": "db_unavailable"})
    assert r.status_code == 503


# the fault header does nothing unless the service key is sent too
def test_fault_injection_is_ignored_without_service_key(client, admin):
    r = client.get(f"{BASE}/1", headers={**admin, "X-Inject-Fault": "unexpected"})
    assert r.status_code == 404  # asset 1 simply does not exist, no fault was injected


def test_fault_injection_can_be_disabled(client, admin, monkeypatch):
    monkeypatch.setenv("ENABLE_FAULT_INJECTION", "false")
    r = client.get(f"{BASE}/1", headers={**admin, "X-Service-Key": "test-service-key",
                                         "X-Inject-Fault": "unexpected"})
    assert r.status_code == 404
