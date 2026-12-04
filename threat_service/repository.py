"""
Database access for the threats table.
Implemented by: Hayam Itani

Rules: parameterised queries only (?); column names in dynamic SQL come from fixed
allow-lists in this file, never from the request.
The table has UNIQUE (threat_type, threat_value), so the database itself blocks duplicates.
Sprint 2: create, update and delete use RETURNING to give back the row they changed, so the
routes do not need another SELECT (fewer database connections per request).
Sprint 2 enhancement (External Threat-Intelligence Feed): save_enrichment / get_enrichments keep the
latest answer of each outside feed per indicator in threat_enrichments.
"""
import json

from shared.db import get_db
from shared.security import utc_now
from threat_service.models import Threat, ThreatEnrichment


class ThreatRepository:
    """All SQL of the Threat Intelligence Service."""

    UPDATABLE = ("description", "severity", "source")   # brief: possible updates

    def create(self, threat_type, threat_value, description, severity, source):
        """Insert a threat indicator.

        :param threat_type: one of Threat.TYPES
        :type threat_type: str
        :param threat_value: the normalised indicator (IP, domain, hash or text)
        :type threat_value: str
        :param description: what is known about the threat
        :type description: str
        :param severity: Low, Medium, High or Critical
        :type severity: str
        :param source: where the indicator came from
        :type source: str
        :return: the stored threat (RETURNING gives back the new row, so no extra SELECT is needed)
        :rtype: Threat
        :raises sqlite3.IntegrityError: same type + value already stored
        """
        conn = get_db()
        try:
            rows = conn.execute(
                "INSERT INTO threats (threat_type, threat_value, description, severity, source, date_added) "
                "VALUES (?, ?, ?, ?, ?, ?) RETURNING *",
                (threat_type, threat_value, description, severity, source, utc_now()),
            ).fetchall()
            conn.commit()
            return Threat(rows[0])
        finally:
            conn.close()


    def get_by_id(self, threat_id):
        """Load one threat indicator.

        :param threat_id: id of the threat
        :type threat_id: int
        :return: the Threat, or None if it does not exist
        :rtype: Threat or None
        """
        conn = get_db()
        try:
            row = conn.execute("SELECT * FROM threats WHERE threat_id = ?", (threat_id,)).fetchone()
        finally:
            conn.close()
        return Threat(row) if row else None


    def find_by_type_and_value(self, threat_type, threat_value):
        """Used when an insert hits the UNIQUE rule, to return a clean 409 with the existing id.

        :param threat_type: one of Threat.TYPES
        :type threat_type: str
        :param threat_value: the normalised indicator
        :type threat_value: str
        :return: the existing Threat or None
        :rtype: Threat or None
        """
        conn = get_db()
        try:
            row = conn.execute("SELECT * FROM threats WHERE threat_type = ? AND threat_value = ?",
                               (threat_type, threat_value)).fetchone()
        finally:
            conn.close()
        return Threat(row) if row else None


    def search(self, filters, limit, offset):
        """List or search threats, newest first. With no filters it lists everything (GET /threats).

        :param filters: may contain threat_type, severity (exact match),
            threat_value, source (partial match)
        :type filters: dict
        :param limit: page size
        :type limit: int
        :param offset: rows to skip
        :type offset: int
        :return: (threats, total matches)
        :rtype: tuple[list[Threat], int]
        """
        where, params = [], []
        for column in ("threat_type", "severity"):          # exact match
            if column in filters:
                where.append(f"{column} = ?")
                params.append(filters[column])
        for column in ("threat_value", "source"):           # partial match
            if column in filters:
                text = filters[column].replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
                where.append(f"{column} LIKE ? ESCAPE '\\'")
                params.append(f"%{text}%")
        clause = " AND ".join(where) if where else "1=1"
        conn = get_db()
        try:
            rows = conn.execute(f"SELECT * FROM threats WHERE {clause} "
                                f"ORDER BY threat_id DESC LIMIT ? OFFSET ?",
                                params + [limit, offset]).fetchall()
            total = conn.execute(f"SELECT COUNT(*) FROM threats WHERE {clause}", params).fetchone()[0]
        finally:
            conn.close()
        return [Threat(r) for r in rows], total


    def update(self, threat_id, changes):
        """Update only the columns in UPDATABLE.

        :param threat_id: id of the threat
        :type threat_id: int
        :param changes: {column: new value}, keys already checked against UPDATABLE
        :type changes: dict
        :return: the threat after the update (RETURNING gives back the row, so no extra SELECT),
            or None if it does not exist
        :rtype: Threat or None
        """
        columns = [c for c in self.UPDATABLE if c in changes]
        if not columns:
            return self.get_by_id(threat_id)
        assignments = ", ".join(f"{c} = ?" for c in columns)
        conn = get_db()
        try:
            rows = conn.execute(f"UPDATE threats SET {assignments} WHERE threat_id = ? RETURNING *",
                                [changes[c] for c in columns] + [threat_id]).fetchall()
            conn.commit()
        finally:
            conn.close()
        return Threat(rows[0]) if rows else None


    def delete(self, threat_id):
        """Delete one threat indicator.

        :param threat_id: id of the threat
        :type threat_id: int
        :return: the deleted threat (RETURNING gives back the row, so no SELECT before the
            DELETE is needed), or None if nothing was deleted
        :rtype: Threat or None
        """
        conn = get_db()
        try:
            rows = conn.execute("DELETE FROM threats WHERE threat_id = ? RETURNING *", (threat_id,)).fetchall()
            conn.commit()
        finally:
            conn.close()
        return Threat(rows[0]) if rows else None


    def save_enrichment(self, threat_id, source, result):
        """Store the latest answer of one feed about one indicator (replaces the previous one).

        :param threat_id: id of the threat
        :type threat_id: int
        :param source: name of the feed
        :type source: str
        :param result: the normalised feed result (feed_client.normalise), or None if the feed had
            no record of the indicator
        :type result: dict or None
        :return: the stored enrichment
        :rtype: ThreatEnrichment
        """
        result = result or {}
        values = (threat_id, source, 1 if result else 0, result.get("risk_score"), result.get("verdict"),
                  result.get("suggested_severity"), json.dumps(result.get("categories", [])),
                  result.get("first_seen"), result.get("last_seen"), result.get("report_count"),
                  result.get("retrieved_at") or utc_now())
        conn = get_db()
        try:
            rows = conn.execute(
                "INSERT INTO threat_enrichments (threat_id, source, found, risk_score, verdict, "
                "suggested_severity, categories, first_seen, last_seen, report_count, retrieved_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT (threat_id, source) DO UPDATE SET found = excluded.found, "
                "risk_score = excluded.risk_score, verdict = excluded.verdict, "
                "suggested_severity = excluded.suggested_severity, categories = excluded.categories, "
                "first_seen = excluded.first_seen, last_seen = excluded.last_seen, "
                "report_count = excluded.report_count, retrieved_at = excluded.retrieved_at "
                "RETURNING *", values).fetchall()
            conn.commit()
        finally:
            conn.close()
        return ThreatEnrichment(rows[0])


    def get_enrichments(self, threat_id):
        """All stored feed answers about one indicator, newest first.

        :param threat_id: id of the threat
        :type threat_id: int
        :return: the enrichments (empty if it was never enriched)
        :rtype: list[ThreatEnrichment]
        """
        conn = get_db()
        try:
            rows = conn.execute("SELECT * FROM threat_enrichments WHERE threat_id = ? "
                                "ORDER BY retrieved_at DESC, enrichment_id DESC", (threat_id,)).fetchall()
        finally:
            conn.close()
        return [ThreatEnrichment(r) for r in rows]
