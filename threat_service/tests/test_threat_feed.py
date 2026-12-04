"""
Tests - External Threat-Intelligence Feed (Sprint 2 enhancement, Threat Intelligence Service).
Owner: Hayam Itani

The feed is never called for real: requests.get is replaced by FakeFeed, which answers like the
mock feed in mock_threat_feed/ (or fails on purpose).
"""
import json
import os
import sqlite3

import pytest
import requests

from threat_service import feed_client
from threat_service.feed_client import FeedDataInvalid, FeedUnavailable, lookup, normalise
from threat_service.tests.conftest import BASE

THREATS = f"{BASE}/threats"
MOCK_DATA = os.path.join(os.path.dirname(__file__), "..", "..", "mock_threat_feed", "feed_data.json")

GOOD_RESULT = {
    "indicator": "203.0.113.66", "kind": "ipv4", "risk": 92, "tags": ["botnet", "ssh-bruteforce"],
    "first_seen": 1761955200, "last_seen": "2026-11-28T09:15:00Z", "reports": 41,
}


class FakeFeedResponse:
    """The parts of requests.Response that feed_client uses."""

    def __init__(self, status=200, body=None, content_type="application/json", raw=None):
        self.status_code = status
        self.headers = {"Content-Type": content_type}
        self._bytes = raw if raw is not None else json.dumps(body).encode()

    def iter_content(self, size):
        for start in range(0, len(self._bytes), size):
            yield self._bytes[start:start + size]

    def close(self):
        pass


class FakeFeed:
    """Stands in for requests.get: answers from self.answers, 404 otherwise, or raises self.error."""

    def __init__(self):
        self.answers, self.calls, self.error = {}, [], None

    def knows(self, value, **result):
        self.answers[value] = FakeFeedResponse(200, {"provider": "MockIntel",
                                                     "result": {"indicator": value, **result}})

    def __call__(self, url, **kwargs):
        self.calls.append({"url": url, **kwargs})
        if self.error:
            raise self.error
        value = kwargs["params"]["value"]
        return self.answers.get(value, FakeFeedResponse(404, {"error": "indicator not found"}))


@pytest.fixture
def feed(monkeypatch):
    fake = FakeFeed()
    monkeypatch.setattr(feed_client.requests, "get", fake)
    return fake


def answer(**result):
    return {"provider": "MockIntel", "result": {**GOOD_RESULT, **result}}


# --------------------------------------------------------------------------- normalisation
def test_feed_answer_is_converted_to_our_format():
    result = normalise("203.0.113.66", answer())
    assert result["source"] == feed_client.FEED_NAME
    assert result["risk_score"] == 92
    assert (result["verdict"], result["suggested_severity"]) == ("Malicious", "Critical")
    assert result["categories"] == ["botnet", "ssh-bruteforce"]
    assert result["first_seen"] == "2025-11-01 00:00:00"          # epoch seconds -> our format
    assert result["last_seen"] == "2026-11-28 09:15:00"           # ISO 8601 -> our format
    assert result["report_count"] == 41
    assert result["cleaned_fields"] == [] and result["ignored_fields"] == []


@pytest.mark.parametrize("risk, verdict, severity", [
    (100, "Malicious", "Critical"), (90, "Malicious", "Critical"), (89, "Malicious", "High"),
    (75, "Malicious", "High"), (74, "Suspicious", "Medium"), (40, "Suspicious", "Medium"),
    (39, "Low risk", "Low"), (0, "Low risk", "Low"), (74.6, "Malicious", "High"),
])
def test_risk_score_boundaries(risk, verdict, severity):
    result = normalise("203.0.113.66", answer(risk=risk))
    assert (result["verdict"], result["suggested_severity"]) == (verdict, severity)


@pytest.mark.parametrize("risk", ["very high", None, True, -1, 101, [90]])
def test_answer_without_a_usable_risk_score_is_rejected(risk):
    with pytest.raises(FeedDataInvalid, match="risk score"):
        normalise("203.0.113.66", answer(risk=risk))


@pytest.mark.parametrize("data", [None, [], {"provider": "MockIntel"}, {"result": "203.0.113.66"}])
def test_answer_without_a_result_object_is_rejected(data):
    with pytest.raises(FeedDataInvalid, match="no 'result' object"):
        normalise("203.0.113.66", data)


def test_answer_about_a_different_indicator_is_rejected():
    with pytest.raises(FeedDataInvalid, match="different indicator"):
        normalise("203.0.113.66", answer(indicator="203.0.113.67"))


def test_indicator_match_ignores_letter_case_and_a_final_dot():
    result = normalise("login-update.example", answer(indicator="LOGIN-UPDATE.Example."))
    assert result["risk_score"] == 92


def test_unsafe_or_odd_tags_are_dropped():
    tags = ["phishing", "<script>alert('feed')</script>", "x" * 40, 42, "Malware", "phishing"]
    result = normalise("203.0.113.66", answer(tags=tags))
    assert result["categories"] == ["phishing", "malware"]
    assert "tags" in result["cleaned_fields"]


def test_tags_that_are_not_a_list_are_dropped():
    result = normalise("203.0.113.66", answer(tags="phishing"))
    assert result["categories"] == [] and result["cleaned_fields"] == ["tags"]


def test_at_most_ten_categories_are_kept():
    result = normalise("203.0.113.66", answer(tags=[f"tag{i}" for i in range(15)]))
    assert len(result["categories"]) == 10 and "tags" in result["cleaned_fields"]


def test_impossible_dates_and_report_counts_are_dropped():
    result = normalise("203.0.113.66", answer(first_seen="not a date", last_seen="2999-01-01T00:00:00Z",
                                              reports=-5))
    assert (result["first_seen"], result["last_seen"], result["report_count"]) == (None, None, None)
    assert result["cleaned_fields"] == ["first_seen", "last_seen", "reports"]


def test_free_text_and_unknown_fields_are_never_kept():
    result = normalise("203.0.113.66", answer(comment="<img src=x onerror=alert(1)>",
                                              internal_notes="not ours", **{"<b>": 1}))
    assert result["ignored_fields"] == ["comment", "internal_notes"]     # odd field names not echoed
    assert "<img" not in json.dumps(result) and "not ours" not in json.dumps(result)


def test_mock_feed_data_matches_what_the_client_expects():
    """Keeps mock_threat_feed/feed_data.json and this client in step."""
    with open(MOCK_DATA, encoding="utf-8") as f:
        entries = json.load(f)
    for entry in entries:
        value = entry["indicator"]
        if value == "broken-feed.example":
            with pytest.raises(FeedDataInvalid):
                normalise(value, {"result": entry})
        else:
            result = normalise(value, {"result": entry})
            assert ("partly-bad" in value) == bool(result["cleaned_fields"])


# --------------------------------------------------------------------------- calling the feed
def test_lookup_asks_the_feed_safely(feed):
    feed.knows("203.0.113.66", **GOOD_RESULT)
    assert lookup("203.0.113.66")["risk_score"] == 92
    call = feed.calls[0]
    assert call["url"].endswith("/api/v1/indicators")
    assert call["params"] == {"value": "203.0.113.66"}
    assert call["timeout"] == feed_client.FEED_TIMEOUT_SECONDS
    assert call["allow_redirects"] is False
    assert "X-Service-Key" not in call["headers"]                 # our internal key never leaves


def test_lookup_returns_none_when_the_feed_has_no_record(feed):
    assert lookup("198.51.100.1") is None


@pytest.mark.parametrize("error, message", [
    (requests.Timeout(), "no answer within"),
    (requests.ConnectionError(), "cannot be reached"),
])
def test_lookup_reports_an_unavailable_feed(feed, error, message):
    feed.error = error
    with pytest.raises(FeedUnavailable, match=message):
        lookup("203.0.113.66")


def test_lookup_reports_an_http_error_from_the_feed(feed):
    feed.answers["203.0.113.66"] = FakeFeedResponse(500, {"error": "internal"})
    with pytest.raises(FeedUnavailable, match="HTTP 500"):
        lookup("203.0.113.66")


@pytest.mark.parametrize("response", [
    FakeFeedResponse(200, raw=b"<html>hello</html>", content_type="text/html"),
    FakeFeedResponse(200, raw=b"{not json"),
    FakeFeedResponse(200, raw=b"[" + b"1," * 40000 + b"1]"),           # larger than 64 KB
])
def test_lookup_rejects_answers_that_are_not_usable_json(feed, response):
    feed.answers["203.0.113.66"] = response
    with pytest.raises(FeedDataInvalid):
        lookup("203.0.113.66")


# --------------------------------------------------------------------------- API
def stored_enrichments(database):
    conn = sqlite3.connect(database)
    try:
        return conn.execute("SELECT threat_id, source, risk_score FROM threat_enrichments").fetchall()
    finally:
        conn.close()


@pytest.fixture
def ip_threat(new_threat):
    return new_threat(threat_type="IP Address", threat_value="203.0.113.66", severity="Medium")


def test_admin_enriches_an_indicator(client, auth, services, feed, ip_threat, database):
    feed.knows("203.0.113.66", **GOOD_RESULT)
    response = client.post(f"{THREATS}/{ip_threat['threat_id']}/enrich", headers=auth("admin"))
    assert response.status_code == 200
    body = response.get_json()
    assert body["message"] == f"Threat indicator enriched from {feed_client.FEED_NAME}"
    assert body["data"]["enrichment"]["found"] is True
    assert body["data"]["enrichment"]["suggested_severity"] == "Critical"
    assert body["data_quality"] == {"cleaned_fields": [], "ignored_fields": []}
    assert stored_enrichments(database) == [(ip_threat["threat_id"], feed_client.FEED_NAME, 92)]
    assert "THREAT_ENRICHED" in services.actions()


def test_enrichment_does_not_change_the_stored_indicator(client, auth, services, feed, ip_threat):
    feed.knows("203.0.113.66", **GOOD_RESULT)
    client.post(f"{THREATS}/{ip_threat['threat_id']}/enrich", headers=auth("admin"))
    stored = client.get(f"{THREATS}/{ip_threat['threat_id']}", headers=auth("admin")).get_json()["data"]
    assert stored["severity"] == "Medium"                          # only suggested, never applied


def test_enriching_again_replaces_the_previous_result(client, auth, services, feed, ip_threat, database):
    url = f"{THREATS}/{ip_threat['threat_id']}/enrich"
    feed.knows("203.0.113.66", **GOOD_RESULT)
    client.post(url, headers=auth("admin"))
    feed.knows("203.0.113.66", **{**GOOD_RESULT, "risk": 50})
    client.post(url, headers=auth("analyst"))
    assert stored_enrichments(database) == [(ip_threat["threat_id"], feed_client.FEED_NAME, 50)]


def test_indicator_unknown_to_the_feed_is_recorded_as_not_found(client, auth, services, feed, ip_threat):
    response = client.post(f"{THREATS}/{ip_threat['threat_id']}/enrich", headers=auth("admin"))
    assert response.status_code == 200
    assert response.get_json()["message"] == f"{feed_client.FEED_NAME} has no information about this indicator"
    assert response.get_json()["data"]["enrichment"]["found"] is False


def test_types_the_feed_does_not_cover_are_refused(client, auth, services, feed, new_threat):
    threat = new_threat(threat_type="Malware Signature", threat_value="Trojan.Generic.Test")
    response = client.post(f"{THREATS}/{threat['threat_id']}/enrich", headers=auth("admin"))
    assert response.status_code == 400
    assert feed.calls == []


def test_unavailable_feed_returns_503_and_stores_nothing(client, auth, services, feed, ip_threat, database):
    feed.error = requests.Timeout()
    response = client.post(f"{THREATS}/{ip_threat['threat_id']}/enrich", headers=auth("admin"))
    assert response.status_code == 503
    assert f"no answer within {feed_client.FEED_TIMEOUT_SECONDS:g} seconds" in response.get_json()["message"]
    assert stored_enrichments(database) == []
    assert "THREAT_FEED_FAILED" in services.actions()


def test_unusable_feed_data_returns_502_and_stores_nothing(client, auth, services, feed, ip_threat, database):
    feed.knows("203.0.113.66", **{**GOOD_RESULT, "risk": "very high"})
    response = client.post(f"{THREATS}/{ip_threat['threat_id']}/enrich", headers=auth("admin"))
    assert response.status_code == 502
    assert stored_enrichments(database) == []


@pytest.mark.parametrize("username, status", [("analyst", 200), ("auditor", 403), ("employee", 403)])
def test_who_may_enrich(client, auth, services, feed, ip_threat, username, status):
    feed.knows("203.0.113.66", **GOOD_RESULT)
    response = client.post(f"{THREATS}/{ip_threat['threat_id']}/enrich", headers=auth(username))
    assert response.status_code == status


def test_enrichment_can_be_read_back(client, auth, services, feed, ip_threat):
    url = f"{THREATS}/{ip_threat['threat_id']}/enrichment"
    before = client.get(url, headers=auth("auditor")).get_json()
    assert before["message"] == "This indicator has not been enriched yet" and before["data"]["enrichments"] == []
    feed.knows("203.0.113.66", **GOOD_RESULT)
    client.post(f"{THREATS}/{ip_threat['threat_id']}/enrich", headers=auth("admin"))
    after = client.get(url, headers=auth("auditor"))
    assert after.status_code == 200
    assert after.get_json()["data"]["enrichments"][0]["risk_score"] == 92


@pytest.mark.parametrize("path, status", [("99999/enrich", 404), ("abc/enrich", 400),
                                          ("99999/enrichment", 404), ("abc/enrichment", 400)])
def test_missing_or_invalid_threat_id(client, auth, services, feed, path, status):
    method = client.post if path.endswith("enrich") else client.get
    assert method(f"{THREATS}/{path}", headers=auth("admin")).status_code == status


def test_deleting_the_indicator_deletes_its_enrichment(client, auth, services, feed, ip_threat, database):
    feed.knows("203.0.113.66", **GOOD_RESULT)
    client.post(f"{THREATS}/{ip_threat['threat_id']}/enrich", headers=auth("admin"))
    client.delete(f"{THREATS}/{ip_threat['threat_id']}", headers=auth("admin"))
    assert stored_enrichments(database) == []
