"""
Database access for the incidents and investigation_notes tables.
Implemented by: Hayam Itani

Rules (same as Reina's repositories):
  * Parameterised queries only (?). Never put request values into SQL with f-strings -> no SQL injection.
  * conn = get_db(); try: ... finally: conn.close()
  * When a WHERE clause is built from filters, the COLUMN NAMES come from a fixed allow-list in this
    file, never from the request. See NotificationRepository.search() for the pattern.
"""
from shared.db import get_db
from shared.security import utc_now
from incident_service.models import Incident, InvestigationNote


class IncidentRepository:
    """All SQL of the Incident Management Service."""

    def create(self, title, description, category, severity, reporter_id, asset_id):
        """Insert a new incident with status 'Open'.

        :param title: short title of the incident
        :type title: str
        :param description: what happened
        :type description: str
        :param category: one of INCIDENT_CATEGORIES
        :type category: str
        :param severity: Low, Medium, High or Critical
        :type severity: str
        :param reporter_id: user id of the person reporting it (the logged-in user)
        :type reporter_id: int
        :param asset_id: id of the affected asset
        :type asset_id: int
        :return: the new incident_id (cursor.lastrowid)
        :rtype: int
        """
        now = utc_now()
        conn = get_db()
        try:
            cur = conn.execute(
                "INSERT INTO incidents (title, description, category, severity, reporter_id, asset_id, status, created_at, "
                "last_activity_at) VALUES (?, ?, ?, ?, ?, ?, 'Open', ?, ?)",
                (title, description, category, severity, reporter_id, asset_id, now, now),
            )
            conn.commit()
            return cur.lastrowid
        finally:
            conn.close()

    def get_by_id(self, incident_id):
        """Load one incident with its notes.

        Sprint 2 optimisation: the incident and its notes are read with the same connection
        (before, get_notes opened a second one).

        :param incident_id: incident id
        :type incident_id: int
        :return: Incident (notes oldest first) or None if it does not exist
        :rtype: Incident or None
        """
        conn = get_db()
        try:
            row = conn.execute("SELECT * FROM incidents WHERE incident_id = ?", (incident_id,)).fetchone()
            if row is None:
                return None
            notes = self.get_notes(incident_id, conn)
        finally:
            conn.close()
        return Incident(row, notes=notes)

    def list(self, filters, limit, offset):
        """List incidents, newest first, without their notes.

        Sprint 2 optimisation: the list endpoint does not return notes, so they are not loaded
        here any more (before, every incident on the page ran its own notes query).
        Use get_by_id for one incident with its notes.

        :param filters: may contain reporter_id, assigned_analyst_id, status, severity
        :type filters: dict
        :param limit: page size
        :type limit: int
        :param offset: rows to skip
        :type offset: int
        :return: (incidents, total number of matches before limit/offset)
        :rtype: tuple[list[Incident], int]
        """
        allowed = ("reporter_id", "assigned_analyst_id", "status", "severity")
        where, params = [], []
        for column in allowed:
            if column in filters:
                where.append(f"{column} = ?")
                params.append(filters[column])
        clause = " AND ".join(where) if where else "1=1" # always true
        conn = get_db()
        try:
            rows = conn.execute(f"SELECT * FROM incidents WHERE {clause} ORDER BY incident_id DESC LIMIT ? OFFSET ?", params + [limit, offset]).fetchall()
            total = conn.execute(f"SELECT COUNT(*) FROM incidents WHERE {clause}", params).fetchone()[0]
        finally:
            conn.close()
        incidents = [Incident(row) for row in rows]
        return incidents, total


    def asset_exists(self, asset_id):
        """Check that an asset exists (temporary, until the Asset service exposes
        GET /internal/assets/{id}).

        :param asset_id: id of the asset
        :type asset_id: int
        :return: True if the asset is in the database
        :rtype: bool
        """
        conn = get_db()
        try:
            row = conn.execute("SELECT 1 FROM assets WHERE asset_id = ?", (asset_id,)).fetchone() is not None
        finally:
            conn.close()
        return row

    def assign(self, incident_id, analyst_id):
        """Set assigned_analyst_id on one incident (Sprint 2: and its last activity time).

        :param incident_id: id of the incident
        :type incident_id: int
        :param analyst_id: user id of the Security Analyst
        :type analyst_id: int
        """
        conn = get_db()
        try:
            conn.execute("UPDATE incidents SET assigned_analyst_id = ?, last_activity_at = ? WHERE incident_id = ?",
                         (analyst_id, utc_now(), incident_id))
            conn.commit()
        finally:
            conn.close()

    def update_status(self, incident_id, old_status, new_status):
        """Move an incident one lifecycle step; set resolved_at when new_status is 'Resolved'.

        Put ``AND status = ?`` (old_status) in the WHERE: if two requests arrive together,
        only the first one changes the row.

        :param incident_id: id of the incident
        :type incident_id: int
        :param old_status: the status the incident had when it was read
        :type old_status: str
        :param new_status: the next status in the lifecycle
        :type new_status: str
        :return: True if the row changed, False if someone changed it first
        :rtype: bool
        """
        now = utc_now()
        resolved_at = now if new_status == "Resolved" else None
        conn = get_db()
        try:
            cur = conn.execute(
                "UPDATE incidents SET status = ?, resolved_at = COALESCE(resolved_at, ?), last_activity_at = ? "
                "WHERE incident_id = ? AND status = ?",
                (new_status, resolved_at, now, incident_id, old_status),
            )
            conn.commit()
            return cur.rowcount > 0
        finally:
            conn.close()

    def add_note(self, incident_id, analyst_id, content):
        """Insert an investigation note linked to one incident (FK incident_id).
        Sprint 2: the incident's last activity time is set in the same transaction.

        :param incident_id: id of the incident the note belongs to
        :type incident_id: int
        :param analyst_id: user id of the person writing the note
        :type analyst_id: int
        :param content: the note text
        :type content: str
        :return: the new note_id
        :rtype: int
        """
        now = utc_now()
        conn = get_db()
        try:
            cur = conn.execute(
                "INSERT INTO investigation_notes (incident_id, analyst_id, content, created_at) "
                "VALUES (?, ?, ?, ?)",
                (incident_id, analyst_id, content, now),
            )
            conn.execute("UPDATE incidents SET last_activity_at = ? WHERE incident_id = ?", (now, incident_id))
            conn.commit()
            return cur.lastrowid
        finally:
            conn.close()

    def get_notes(self, incident_id, conn=None):
        """All notes of one incident, oldest first.

        :param incident_id: id of the incident
        :type incident_id: int
        :param conn: an open connection to reuse (get_by_id passes its own), defaults to None,
            which opens and closes a new one
        :type conn: sqlite3.Connection, optional
        :return: the incident's notes (empty list if there are none)
        :rtype: list[InvestigationNote]
        """
        own_connection = conn is None
        if own_connection:
            conn = get_db()
        try:
            rows = conn.execute("SELECT * FROM investigation_notes WHERE incident_id = ? ORDER BY note_id", (incident_id,)).fetchall()
            return [InvestigationNote(row) for row in rows]
        finally:
            if own_connection:
                conn.close()

    # ---------------------------------------------------------------- Sprint 2: workflow alerts
    def late_incidents(self, unassigned_before, stalled_before):
        """Unfinished incidents (not Resolved / Closed) that have waited too long.

        Without an analyst: reported at or before unassigned_before. With an analyst: no assignment,
        status change or note since stalled_before (stalled investigation).

        :param unassigned_before: cutoff for incidents without an analyst
        :type unassigned_before: str
        :param stalled_before: cutoff for the last activity of assigned incidents
        :type stalled_before: str
        :return: incident_id, title, severity, status, assigned_analyst_id, created_at, last_activity
        :rtype: list[dict]
        """
        conn = get_db()
        try:
            rows = conn.execute(
                "SELECT incident_id, title, severity, status, assigned_analyst_id, created_at, "
                "COALESCE(last_activity_at, created_at) AS last_activity FROM incidents "
                "WHERE status NOT IN ('Resolved', 'Closed') AND ("
                "(assigned_analyst_id IS NULL AND created_at <= ?) OR "
                "(assigned_analyst_id IS NOT NULL AND COALESCE(last_activity_at, created_at) <= ?)) "
                "ORDER BY incident_id", (unassigned_before, stalled_before)).fetchall()
        finally:
            conn.close()
        return [dict(r) for r in rows]
