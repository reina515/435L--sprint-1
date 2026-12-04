import pyotp
import pytest

from shared.config import ROUTE_PREFIX
from user_service.app import app

P = ROUTE_PREFIX


# flask test client for the users service
@pytest.fixture
def client():
    app.config["TESTING"] = True
    return app.test_client()


# sets up and turns on mfa for a user and returns the secret
def _enroll(client, user, auth_header):
    r = client.post(f"{P}/users/mfa/setup", headers=auth_header(user))
    assert r.status_code == 201
    secret = r.get_json()["data"]["secret"]
    code = pyotp.TOTP(secret).now()
    r = client.post(f"{P}/users/mfa/verify", headers=auth_header(user), json={"code": code})
    assert r.status_code == 200
    assert r.get_json()["data"]["enabled"] is True
    return secret


# mfa setup needs a token
def test_setup_requires_authentication(client):
    assert client.post(f"{P}/users/mfa/setup").status_code == 401


# setup then verify turns mfa on
def test_enroll_enables_mfa(client, make_user, auth_header):
    user = make_user(username="mfauser")
    _enroll(client, user, auth_header)
    r = client.get(f"{P}/users/mfa/status", headers=auth_header(user))
    assert r.get_json()["data"]["enabled"] is True


# a wrong code when verifying gives 400
def test_verify_with_wrong_code_returns_400(client, make_user, auth_header):
    user = make_user(username="mfauser2")
    client.post(f"{P}/users/mfa/setup", headers=auth_header(user))
    r = client.post(f"{P}/users/mfa/verify", headers=auth_header(user), json={"code": "000000"})
    assert r.status_code == 400


# with mfa on, login gives an mfa session and not a token
def test_login_with_mfa_returns_challenge_not_token(client, make_user, auth_header):
    user = make_user(username="mfauser3")
    _enroll(client, user, auth_header)
    r = client.post(f"{P}/users/login", json={"username": "mfauser3", "password": user["password"]})
    assert r.status_code == 200
    body = r.get_json()["data"]
    assert body.get("mfa_required") is True
    assert body.get("mfa_session")
    assert "token" not in body


# the password and then the right code gives a token
def test_full_mfa_login_flow_issues_token(client, make_user, auth_header):
    user = make_user(username="mfauser4")
    secret = _enroll(client, user, auth_header)
    challenge = client.post(f"{P}/users/login",
                            json={"username": "mfauser4", "password": user["password"]}).get_json()["data"]
    code = pyotp.TOTP(secret).now()
    r = client.post(f"{P}/users/mfa/login",
                    json={"mfa_session": challenge["mfa_session"], "code": code})
    assert r.status_code == 200
    assert r.get_json()["data"]["token"]


# a wrong code at mfa login gives 401
def test_mfa_login_wrong_code_returns_401(client, make_user, auth_header):
    user = make_user(username="mfauser5")
    _enroll(client, user, auth_header)
    challenge = client.post(f"{P}/users/login",
                            json={"username": "mfauser5", "password": user["password"]}).get_json()["data"]
    r = client.post(f"{P}/users/mfa/login",
                    json={"mfa_session": challenge["mfa_session"], "code": "000000"})
    assert r.status_code == 401


# a fake mfa session gives 401
def test_mfa_login_bad_session_returns_401(client):
    r = client.post(f"{P}/users/mfa/login", json={"mfa_session": "not-a-real-token", "code": "123456"})
    assert r.status_code == 401


# a user without mfa still logs in like before
def test_user_without_mfa_logs_in_normally(client, make_user):
    user = make_user(username="plainuser")
    r = client.post(f"{P}/users/login", json={"username": "plainuser", "password": user["password"]})
    assert r.status_code == 200
    assert r.get_json()["data"]["token"]


# turning mfa off needs a valid code
def test_disable_mfa_requires_valid_code(client, make_user, auth_header):
    user = make_user(username="mfauser6")
    _enroll(client, user, auth_header)
    assert client.delete(f"{P}/users/mfa", headers=auth_header(user),
                         json={"code": "000000"}).status_code == 400
    # now with the right code it works
    secret_setup = client.post(f"{P}/users/mfa/setup", headers=auth_header(user)).get_json()["data"]["secret"]
    code2 = pyotp.TOTP(secret_setup).now()
    client.post(f"{P}/users/mfa/verify", headers=auth_header(user), json={"code": code2})
    good = pyotp.TOTP(secret_setup).now()
    r = client.delete(f"{P}/users/mfa", headers=auth_header(user), json={"code": good})
    assert r.status_code == 200
    assert r.get_json()["data"]["enabled"] is False
