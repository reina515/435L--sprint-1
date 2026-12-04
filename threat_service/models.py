"""
Threat indicator model (Threat Intelligence Service).
Implemented by: Hayam Itani
Sprint 2: ThreatEnrichment (External Threat-Intelligence Feed enhancement).
"""
import json


class Threat:
    """One row of the ``threats`` table.

    :param row: a row from ``SELECT * FROM threats``
    :type row: sqlite3.Row
    """

    # Must match the CHECK constraint in database/schema.sql exactly (D5: "Other", not "Other indicators")
    TYPES = ("IP Address", "Domain", "File Hash", "Malware Signature", "Other")

    def __init__(self, row):
        """Constructor method"""
        self.threat_id = row["threat_id"]
        self.threat_type = row["threat_type"]
        self.threat_value = row["threat_value"]
        self.description = row["description"]
        self.severity = row["severity"]
        self.source = row["source"]
        self.date_added = row["date_added"]


    def to_dict(self):
        """Return the threat as a JSON-ready dict.

        :return: the 7 attributes above
        :rtype: dict
        """
        return {
            "threat_id": self.threat_id,
            "threat_type": self.threat_type,
            "threat_value": self.threat_value,
            "description": self.description,
            "severity": self.severity,
            "source": self.source,
            "date_added": self.date_added,
        }


class ThreatEnrichment:
    """One row of the ``threat_enrichments`` table: the latest answer of one outside feed about one
    indicator (Sprint 2 enhancement: External Threat-Intelligence Feed).

    :param row: a row from ``SELECT * FROM threat_enrichments``
    :type row: sqlite3.Row
    """

    def __init__(self, row):
        """Constructor method"""
        self.enrichment_id = row["enrichment_id"]
        self.threat_id = row["threat_id"]
        self.source = row["source"]
        self.found = bool(row["found"])
        self.risk_score = row["risk_score"]
        self.verdict = row["verdict"]
        self.suggested_severity = row["suggested_severity"]
        self.categories = json.loads(row["categories"]) if row["categories"] else []
        self.first_seen = row["first_seen"]
        self.last_seen = row["last_seen"]
        self.report_count = row["report_count"]
        self.retrieved_at = row["retrieved_at"]


    def to_dict(self):
        """Return the enrichment as a JSON-ready dict.

        :return: source and the normalised feed values (all None when the feed had no record)
        :rtype: dict
        """
        return {
            "source": self.source,
            "found": self.found,
            "risk_score": self.risk_score,
            "verdict": self.verdict,
            "suggested_severity": self.suggested_severity,
            "categories": self.categories,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "report_count": self.report_count,
            "retrieved_at": self.retrieved_at,
        }
