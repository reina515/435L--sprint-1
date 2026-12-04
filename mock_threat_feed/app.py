"""
Mock external threat-intelligence feed  ->  http://127.0.0.1:5010
Run from the project root:   python mock_threat_feed/app.py
Implemented by: Hayam Itani (Sprint 2 - External Threat-Intelligence Feed enhancement)

Stands in for an outside provider so the Threat Intelligence Service can be demonstrated without
internet access or API keys. Everything in feed_data.json is made up (documentation IP ranges,
.example domains, the public EICAR test-file hash).

On purpose it answers in ITS OWN format (risk, tags, epoch dates, ...), not ours, so the threat
service has to convert it. A few indicators show what can go wrong with an outside feed:
    198.51.100.250        "slow":   waits longer than the threat service's time limit
    broken-feed.example   "broken": sends a risk score that is not a number
    partly-bad.example    unsafe tags, impossible dates, extra fields (the client must clean them)

    GET /api/v1/indicators?value=<indicator>   200 the indicator | 404 not in the feed | 400 no value
    GET /health                                200
"""
import json
import os
import time

from flask import Flask, jsonify, request

DATA_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "feed_data.json")
PROVIDER = "MockIntel"
SLOW_SECONDS = float(os.getenv("MOCK_FEED_SLOW_SECONDS", "10"))   # longer than the client's time limit

with open(DATA_FILE, encoding="utf-8") as f:
    INDICATORS = {entry["indicator"].lower(): entry for entry in json.load(f)}

app = Flask("Mock Threat Intelligence Feed")
app.json.sort_keys = False


@app.route("/api/v1/indicators", methods=["GET"])
def lookup():
    """Look up one indicator, in the feed's own format."""
    value = request.args.get("value", "").strip().lower()
    if not value:
        return jsonify({"error": "missing 'value' parameter"}), 400
    entry = INDICATORS.get(value)
    if entry is None:
        return jsonify({"error": "indicator not found"}), 404

    behaviour = entry.get("behaviour")
    if behaviour == "slow":
        time.sleep(SLOW_SECONDS)
    result = {key: item for key, item in entry.items() if key != "behaviour"}
    return jsonify({"provider": PROVIDER, "result": result}), 200


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "provider": PROVIDER}), 200


if __name__ == "__main__":
    app.run(host=os.getenv("HOST", "127.0.0.1"), port=int(os.getenv("MOCK_FEED_PORT", "5010")),
            threaded=True)
