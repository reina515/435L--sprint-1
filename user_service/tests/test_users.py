import pytest

from shared.config import ROUTE_PREFIX
from shared.errors import ValidationError
from shared.security import (PasswordHasher, validate_email, validate_password,
                             validate_username, parse_positive_int)
from user_service.app import app

P = ROUTE_PREFIX


# flask test client for the users service
@pytest.fixture
def client():
    app.config["TESTING"] = True
    return app.test_client()


# a valid register body, any field can be changed
def _register_payload(**over):
    body = {
        "full_name": "Maya Haddad",
        "username": "mhaddad",
        "email": "mhaddad@aub.edu.lb",
        "password": "Str0ng!Pass1",
        "department": "Finance",
        "role": "Regular Employee",
    }
    body.update(over)
    return body


# a wrong email format raises an error
def test_validate_email_rejects_bad_format():
    with pytest.raises(ValidationError):
        validate_email("not-an-email")


# weak passwords raise an error
def test_validate_password_rejects_weak():
    with pytest.raises(ValidationError):
        validate_password("weak", "mhaddad")


# usernames with symbols raise an error
def test_validate_username_rejects_symbols():
    with pytest.raises(ValidationError):
        validate_username("bad user!")


# an id that is not a number raises an error
def test_parse_positive_int_rejects_non_numeric():
    with pytest.raises(ValidationError):
        parse_positive_int("abc", "id")


# the hashed password can be checked again
def test_password_hash_roundtrip():
    h = PasswordHasher.hash("Str0ng!Pass1")
    assert h != "Str0ng!Pass1"
    assert PasswordHasher.verify("Str0ng!Pass1", h) is True
    assert PasswordHasher.verify("wrong", h) is False


# registering works and gives 201
def test_register_success_returns_201(client):
    r = client.post(f"{P}/users/register", json=_register_payload())
    assert r.status_code == 201
    data = r.get_json()["data"]
    assert data["username"] == "mhaddad"
    assert "password" not in data and "password_hash" not in data


# the same username twice gives 409
def test_register_duplicate_username_returns_409(client):
    client.post(f"{P}/users/register", json=_register_payload())
    r = client.post(f"{P}/users/register", json=_register_payload(email="other@aub.edu.lb"))
    assert r.status_code == 409


# a bad email gives 400
def test_register_invalid_email_returns_400(client):
    r = client.post(f"{P}/users/register", json=_register_payload(email="nope"))
    assert r.status_code == 400


# a weak password gives 400
def test_register_weak_password_returns_400(client):
    r = client.post(f"{P}/users/register", json=_register_payload(password="weak"))
    assert r.status_code == 400


# a missing field gives 400
def test_register_missing_field_returns_400(client):
    body = _register_payload()
    del body["email"]
    r = client.post(f"{P}/users/register", json=body)
    assert r.status_code == 400


# a normal user cannot register himself as an admin (403)
def test_employee_cannot_self_assign_privileged_role(client):
    r = client.post(f"{P}/users/register",
                    json=_register_payload(role="Security Administrator"))
    assert r.status_code == 403


# login with the right password gives a token
def test_login_success_returns_token(client):
    client.post(f"{P}/users/register", json=_register_payload())
    r = client.post(f"{P}/users/login", json={"username": "mhaddad", "password": "Str0ng!Pass1"})
    assert r.status_code == 200
    assert r.get_json()["data"]["token"]


# a wrong password gives 401
def test_login_wrong_password_returns_401(client):
    client.post(f"{P}/users/register", json=_register_payload())
    r = client.post(f"{P}/users/login", json={"username": "mhaddad", "password": "WrongPass9!"})
    assert r.status_code == 401


# a user that does not exist gives 401
def test_login_unknown_user_returns_401(client):
    r = client.post(f"{P}/users/login", json={"username": "ghost", "password": "Whatever1!"})
    assert r.status_code == 401


# listing users without a token gives 401
def test_list_users_without_token_returns_401(client):
    assert client.get(f"{P}/users").status_code == 401


# the admin can list the users
def test_list_users_as_admin_returns_200(client, make_user, auth_header):
    admin = make_user(username="admin1", role="Security Administrator")
    r = client.get(f"{P}/users", headers=auth_header(admin))
    assert r.status_code == 200
    assert isinstance(r.get_json()["data"], list)


# an employee cannot edit another user (403)
def test_employee_cannot_update_another_user_returns_403(client, make_user, auth_header):
    emp = make_user(username="emp1", role="Regular Employee")
    other = make_user(username="emp2", role="Regular Employee")
    r = client.put(f"{P}/users/{other['user_id']}", headers=auth_header(emp),
                   json={"full_name": "Hacker"})
    assert r.status_code == 403


# a user that does not exist gives 404
def test_get_nonexistent_user_returns_404(client, make_user, auth_header):
    admin = make_user(username="admin2", role="Security Administrator")
    r = client.get(f"{P}/users/doesnotexist", headers=auth_header(admin))
    assert r.status_code == 404


# the admin can delete a user
def test_admin_deletes_user_returns_200(client, make_user, auth_header):
    admin = make_user(username="admin3", role="Security Administrator")
    victim = make_user(username="victim", role="Regular Employee")
    r = client.delete(f"{P}/users/{victim['user_id']}", headers=auth_header(admin))
    assert r.status_code == 200


# the admin cannot delete himself (400)
def test_admin_cannot_delete_self_returns_400(client, make_user, auth_header):
    admin = make_user(username="admin4", role="Security Administrator")
    r = client.delete(f"{P}/users/{admin['user_id']}", headers=auth_header(admin))
    assert r.status_code == 400


# an analyst cannot delete users (403)
def test_analyst_cannot_delete_user_returns_403(client, make_user, auth_header):
    analyst = make_user(username="analyst1", role="Security Analyst")
    victim = make_user(username="victim2", role="Regular Employee")
    r = client.delete(f"{P}/users/{victim['user_id']}", headers=auth_header(analyst))
    assert r.status_code == 403


# deleting a user that does not exist gives 404
def test_delete_nonexistent_user_returns_404(client, make_user, auth_header):
    admin = make_user(username="admin5", role="Security Administrator")
    r = client.delete(f"{P}/users/999999", headers=auth_header(admin))
    assert r.status_code == 404


# the internal route needs the service key, 403 without it
def test_internal_endpoint_without_service_key_returns_403(client):
    assert client.get(f"{P}/internal/users/1").status_code == 403
