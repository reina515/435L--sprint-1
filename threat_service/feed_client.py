"""
External Threat-Intelligence Feed client - Threat Intelligence Service (Sprint 2 enhancement)
Implemented by: Hayam Itani

Asks an outside threat-intelligence feed about one indicator and turns the answer into our own
format. The feed is outside our control, so its answer is treated like any other untrusted input:
  - only the fields in KNOWN_FIELDS are read; free text and unknown fields are dropped
  - every value is type-checked: a bad optional value (tags, dates, report count) is dropped and
    named in cleaned_fields; a missing or invalid risk score, or an answer about a different
    indicator, rejects the whole answer (FeedDataInvalid -> 502)
  - the answer must be JSON and at most MAX_RESPONSE_BYTES; redirects are not followed
  - it does not use shared/service_client.py, so our internal X-Service-Key is never sent outside
  - the feed only SUGGESTS a severity; it never changes the stored indicator

Settings (.env, all optional):
  THREAT_FEED_URL              default http://127.0.0.1:5010 (the mock feed in mock_threat_feed/)
  THREAT_FEED_NAME             default MockIntel (shown as the source of every result)
  THREAT_FEED_TIMEOUT_SECONDS  default 3
"""
import json
import logging
import os
import re
from datetime import datetime, timezone

import requests

import shared.config  # noqa: F401  (loads .env before the settings below are read)
from shared.security import utc_now

log = logging.getLogger("threat_feed")

FEED_URL = os.getenv("THREAT_FEED_URL", "http://127.0.0.1:5010").rstrip("/")
FEED_NAME = os.getenv("THREAT_FEED_NAME", "MockIntel")
FEED_TIMEOUT_SECONDS = float(os.getenv("THREAT_FEED_TIMEOUT_SECONDS", "3"))
MAX_RESPONSE_BYTES = 64 * 1024

SUPPORTED_TYPES = ("IP Address", "Domain", "File Hash")    # what the feed has information about
KNOWN_FIELDS = ("indicator", "kind", "risk", "tags", "first_seen", "last_seen", "reports")
MAX_CATEGORIES = 10
CATEGORY_RE = re.compile(r"^[a-z0-9][a-z0-9 ._-]{0,29}$")   # short plain words only, no markup
FIELD_NAME_RE = re.compile(r"^[A-Za-z0-9_]{1,30}$")

# our verdict and suggested severity for the feed's risk score (0-100): first row whose minimum is reached
RISK_LEVELS = (
    (90, "Malicious", "Critical"),
    (75, "Malicious", "High"),
    (40, "Suspicious", "Medium"),
    (0, "Low risk", "Low"),
)


class FeedUnavailable(Exception):
    """The feed cannot be reached, did not answer in time or answered with an error (-> 503)."""


class FeedDataInvalid(Exception):
    """The feed answered, but with data that cannot be used (-> 502)."""


def lookup(threat_value):
    """Ask the feed about one indicator.

    :param threat_value: the stored (already normalised) indicator value
    :type threat_value: str
    :return: the normalised result (see :func:`normalise`), or None if the feed has no record of it
    :rtype: dict or None
    :raises FeedUnavailable: connection refused, time limit reached, or an HTTP error from the feed
    :raises FeedDataInvalid: the answer is not JSON, too large, or not usable
    """
    try:
        response = requests.get(f"{FEED_URL}/api/v1/indicators", params={"value": threat_value},
                                headers={"Accept": "application/json"}, timeout=FEED_TIMEOUT_SECONDS,
                                allow_redirects=False, stream=True)
    except requests.Timeout:
        raise FeedUnavailable(f"no answer within {FEED_TIMEOUT_SECONDS:g} seconds")
    except requests.RequestException as exc:
        log.warning("Threat feed call failed: %s", exc)
        raise FeedUnavailable("the feed cannot be reached")

    try:
        if response.status_code == 404:
            return None
        if response.status_code != 200:
            raise FeedUnavailable(f"the feed answered with HTTP {response.status_code}")
        if "application/json" not in response.headers.get("Content-Type", ""):
            raise FeedDataInvalid("the answer is not JSON")
        body = _read_limited(response)
    finally:
        response.close()

    try:
        data = json.loads(body)
    except ValueError:
        raise FeedDataInvalid("the answer is not valid JSON")
    return normalise(threat_value, data)


def normalise(threat_value, data):
    """Turn the feed's answer into our format, keeping only checked values.

    :param threat_value: the indicator we asked about
    :type threat_value: str
    :param data: the decoded JSON answer of the feed
    :type data: object
    :return: source, risk_score, verdict, suggested_severity, categories, first_seen, last_seen,
        report_count, retrieved_at, plus cleaned_fields / ignored_fields (what was dropped)
    :rtype: dict
    :raises FeedDataInvalid: no result object, a different indicator, or no valid risk score
    """
    if not isinstance(data, dict) or not isinstance(data.get("result"), dict):
        raise FeedDataInvalid("the answer has no 'result' object")
    result = data["result"]

    indicator = result.get("indicator")
    if not isinstance(indicator, str) or indicator.strip().lower().rstrip(".") != threat_value.lower():
        raise FeedDataInvalid("the answer is about a different indicator")

    risk = result.get("risk")
    if isinstance(risk, bool) or not isinstance(risk, (int, float)) or not 0 <= risk <= 100:
        raise FeedDataInvalid("the risk score is missing or is not a number from 0 to 100")
    risk = round(risk)
    verdict, severity = next((v, s) for minimum, v, s in RISK_LEVELS if risk >= minimum)

    cleaned = []
    categories = _categories(result.get("tags"), cleaned)
    first_seen = _date(result.get("first_seen"), "first_seen", cleaned)
    last_seen = _date(result.get("last_seen"), "last_seen", cleaned)
    reports = result.get("reports")
    if reports is not None and (isinstance(reports, bool) or not isinstance(reports, int) or reports < 0):
        cleaned.append("reports")
        reports = None

    unknown = [name for name in result if name not in KNOWN_FIELDS]
    ignored = sorted(name for name in unknown if FIELD_NAME_RE.match(str(name)))[:10]
    return {
        "source": FEED_NAME,
        "risk_score": risk,
        "verdict": verdict,
        "suggested_severity": severity,
        "categories": categories,
        "first_seen": first_seen,
        "last_seen": last_seen,
        "report_count": reports,
        "retrieved_at": utc_now(),
        "cleaned_fields": cleaned,
        "ignored_fields": ignored,
    }


def _read_limited(response):
    """Read the body, but never more than MAX_RESPONSE_BYTES."""
    chunks, size = [], 0
    try:
        for chunk in response.iter_content(8192):
            size += len(chunk)
            if size > MAX_RESPONSE_BYTES:
                raise FeedDataInvalid(f"the answer is larger than {MAX_RESPONSE_BYTES // 1024} KB")
            chunks.append(chunk)
    except requests.RequestException:
        raise FeedUnavailable("the answer was cut off")
    return b"".join(chunks)


def _categories(tags, cleaned):
    """Keep short plain-word tags (lower case, no duplicates, at most MAX_CATEGORIES)."""
    if tags is None:
        return []
    if not isinstance(tags, list):
        cleaned.append("tags")
        return []
    categories, dropped = [], False
    for tag in tags:
        name = tag.strip().lower() if isinstance(tag, str) else ""
        if CATEGORY_RE.match(name):
            if name not in categories:
                categories.append(name)
        else:
            dropped = True
    if dropped or len(categories) > MAX_CATEGORIES:
        cleaned.append("tags")
    return categories[:MAX_CATEGORIES]


def _date(value, field, cleaned):
    """Epoch seconds or an ISO 8601 string -> 'YYYY-MM-DD HH:MM:SS' (UTC); anything else -> None."""
    if value is None:
        return None
    try:
        if isinstance(value, bool):
            raise ValueError("not a date")
        if isinstance(value, (int, float)):
            moment = datetime.fromtimestamp(value, timezone.utc)
        elif isinstance(value, str) and len(value) <= 40:
            moment = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
            if moment.tzinfo is None:
                moment = moment.replace(tzinfo=timezone.utc)
        else:
            raise ValueError("not a date")
    except (ValueError, OverflowError, OSError):
        cleaned.append(field)
        return None
    if moment > datetime.now(timezone.utc):      # a sighting cannot be in the future
        cleaned.append(field)
        return None
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
