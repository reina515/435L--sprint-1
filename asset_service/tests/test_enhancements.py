# tests for my three enhancements on the asset service: readiness checks, rate limiting, circuit breaker
import pytest

from shared.circuit_breaker import CLOSED, HALF_OPEN, OPEN, CircuitBreaker, CircuitOpenError
from shared.ratelimit import SlidingWindowLimiter
from shared.user_client import UserServiceUnavailable

BASE = "/Hamed_Bou_Saleh/assets"
VALID = {"asset_name": "Finance laptop", "asset_type": "Workstation", "ip_address": "192.0.2.10",
         "owner_id": 1, "department": "Finance", "criticality_level": "Medium"}


class FakeClock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


# circuit breaker (unit)
def make_breaker(clock, threshold=3, recovery=10):
    return CircuitBreaker(f"test-{id(clock)}", failure_threshold=threshold, recovery_timeout=recovery,
                          failure_exceptions=(ConnectionError,), clock=clock)


def boom():
    raise ConnectionError("down")


def test_breaker_starts_closed_and_passes_results_through():
    cb = make_breaker(FakeClock())
    assert cb.state == CLOSED and cb.call(lambda: 42) == 42


# 3 failures in a row open the circuit, then the call is not even made
def test_breaker_opens_after_threshold_and_fails_fast():
    cb = make_breaker(FakeClock())
    for _ in range(3):
        with pytest.raises(ConnectionError):
            cb.call(boom)
    assert cb.state == OPEN
    calls = []
    with pytest.raises(CircuitOpenError):
        cb.call(lambda: calls.append(1))
    assert calls == [] and cb.snapshot()["total_rejected"] == 1


def test_success_resets_the_failure_count():
    cb = make_breaker(FakeClock())
    for _ in range(2):
        with pytest.raises(ConnectionError):
            cb.call(boom)
    cb.call(lambda: "ok")
    for _ in range(2):
        with pytest.raises(ConnectionError):
            cb.call(boom)
    assert cb.state == CLOSED  # 2 + reset + 2, never 3 in a row


# FakeClock moves the time forward so we dont need to sleep in the test
def test_breaker_goes_half_open_then_closes_on_success():
    clock = FakeClock()
    cb = make_breaker(clock)
    for _ in range(3):
        with pytest.raises(ConnectionError):
            cb.call(boom)
    clock.advance(9.9)
    assert cb.state == OPEN
    clock.advance(0.2)
    assert cb.state == HALF_OPEN
    assert cb.call(lambda: "recovered") == "recovered"
    assert cb.state == CLOSED


# the test call fails in half open, so it goes back to open
def test_failed_trial_reopens_the_circuit():
    clock = FakeClock()
    cb = make_breaker(clock)
    for _ in range(3):
        with pytest.raises(ConnectionError):
            cb.call(boom)
    clock.advance(11)
    with pytest.raises(ConnectionError):
        cb.call(boom)  # the single trial call fails
    assert cb.state == OPEN
    with pytest.raises(CircuitOpenError):
        cb.call(lambda: 1)


# second request during the test call is rejected
def test_half_open_lets_only_one_trial_through():
    clock = FakeClock()
    cb = make_breaker(clock)
    for _ in range(3):
        with pytest.raises(ConnectionError):
            cb.call(boom)
    clock.advance(11)

    def trial():
        with pytest.raises(CircuitOpenError):  # a second caller during the trial is rejected
            cb.call(lambda: 1)
        return "trial ok"
    assert cb.call(trial) == "trial ok"


def test_other_exceptions_do_not_count_as_failures():
    cb = make_breaker(FakeClock())
    for _ in range(5):
        with pytest.raises(ValueError):
            cb.call(lambda: (_ for _ in ()).throw(ValueError("bad input")))
    assert cb.state == CLOSED


# circuit breaker (API)
def test_api_returns_503_fast_while_users_circuit_is_open(client, auth, monkeypatch):
    attempts = []

    def down(uid):
        attempts.append(uid)
        raise UserServiceUnavailable("down")
    monkeypatch.setattr("shared.user_client.get_user", down)
    monkeypatch.setattr("asset_service.user_gateway._get_user", down)
    admin = auth("admin")
    statuses = [client.post(BASE, json=VALID, headers=admin).status_code for _ in range(5)]
    assert statuses == [503] * 5
    assert len(attempts) == 3  # calls 4 and 5 never reached the Users service
    r = client.post(BASE, json=VALID, headers=admin)
    assert "circuit open" in r.get_json()["message"] and "Retry-After" in r.headers
    circuits = client.get("/circuit").get_json()["data"]
    users = [c for c in circuits if c["name"] == "users_service"][0]
    assert users["state"] == OPEN


# a 404 is a normal answer from the users service, not a failure
def test_unknown_owner_404_does_not_trip_the_breaker(client, auth, monkeypatch):
    monkeypatch.setattr("asset_service.user_gateway._get_user", lambda uid: None)
    admin = auth("admin")
    for _ in range(6):
        assert client.post(BASE, json=VALID, headers=admin).status_code == 404
    assert client.get("/circuit").get_json()["data"][0]["state"] == CLOSED


# rate limiting
def test_sliding_window_allows_limit_then_rejects_then_recovers():
    clock = FakeClock()
    limiter = SlidingWindowLimiter(clock=clock)
    assert [limiter.hit("k", 3, 60)[0] for _ in range(3)] == [True, True, True]
    allowed, remaining, retry = limiter.hit("k", 3, 60)
    assert not allowed and remaining == 0 and retry == 60
    clock.advance(61)
    assert limiter.hit("k", 3, 60)[0] is True


def test_limiter_keys_are_independent():
    limiter = SlidingWindowLimiter(clock=FakeClock())
    limiter.hit("alice", 1, 60)
    assert limiter.hit("alice", 1, 60)[0] is False
    assert limiter.hit("bob", 1, 60)[0] is True


def test_search_endpoint_is_rate_limited_with_configurable_limit(client, auth, monkeypatch):
    monkeypatch.setenv("RATE_LIMIT_ENABLED", "true")
    monkeypatch.setenv("RATE_LIMIT_SEARCH", "3/60")
    admin = auth("admin")
    codes = [client.get(f"{BASE}/search?name=x", headers=admin).status_code for _ in range(5)]
    assert codes == [200, 200, 200, 429, 429]
    r = client.get(f"{BASE}/search?name=x", headers=admin)
    assert r.get_json()["status"] == "error" and r.headers["Retry-After"]
    assert r.headers["X-RateLimit-Limit"] == "3"


# one user using up the limit should not block another user
def test_rate_limit_is_per_user(client, auth, monkeypatch):
    monkeypatch.setenv("RATE_LIMIT_ENABLED", "true")
    monkeypatch.setenv("RATE_LIMIT_SEARCH", "1/60")
    a, b = auth("admin"), auth("analyst")
    assert client.get(f"{BASE}/search?name=x", headers=a).status_code == 200
    assert client.get(f"{BASE}/search?name=x", headers=a).status_code == 429
    assert client.get(f"{BASE}/search?name=x", headers=b).status_code == 200


# no token means 401 first, it should not count against the rate limit
def test_unauthenticated_requests_get_401_not_429(client, monkeypatch):
    monkeypatch.setenv("RATE_LIMIT_ENABLED", "true")
    monkeypatch.setenv("RATE_LIMIT_SEARCH", "1/60")
    assert [client.get(f"{BASE}/search").status_code for _ in range(3)] == [401, 401, 401]


# health / readiness
def test_health_is_liveness_only(client):
    r = client.get("/health")
    assert r.status_code == 200 and r.get_json()["status"] == "success"


def test_ready_when_everything_is_up(client, monkeypatch):
    monkeypatch.setattr("shared.hardening.ServiceClient.get", lambda self, path, **kw: (200, {}))
    r = client.get("/ready")
    body = r.get_json()
    assert r.status_code == 200
    assert body["data"]["checks"]["database"]["status"] == "up"
    assert body["data"]["checks"]["users_service"]["status"] == "up"


def test_not_ready_when_required_dependency_is_down(client, monkeypatch):
    def fake_get(self, path, **kw):
        return (None, {}) if "5001" in self.base_url else (200, {})
    monkeypatch.setattr("shared.hardening.ServiceClient.get", fake_get)
    r = client.get("/ready")
    assert r.status_code == 503
    assert r.get_json()["details"]["checks"]["users_service"]["status"] == "down"


# audit is optional so it down means degraded but still 200
def test_optional_dependency_down_is_degraded_but_ready(client, monkeypatch):
    def fake_get(self, path, **kw):
        return (None, {}) if "5005" in self.base_url else (200, {})
    monkeypatch.setattr("shared.hardening.ServiceClient.get", fake_get)
    r = client.get("/ready")
    assert r.status_code == 200 and "degraded" in r.get_json()["message"]


def test_not_ready_when_database_is_broken(client, monkeypatch):
    def broken():
        raise RuntimeError("no db")
    monkeypatch.setattr("shared.hardening.get_db", broken)
    monkeypatch.setattr("shared.hardening.ServiceClient.get", lambda self, path, **kw: (200, {}))
    r = client.get("/ready")
    assert r.status_code == 503 and r.get_json()["details"]["checks"]["database"]["status"] == "down"
