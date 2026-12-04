"""
Database access for the playbooks and response_actions tables.
Implemented by: Hayam Itani

Schema facts you rely on:
  * response_actions.playbook_id -> playbooks ON DELETE CASCADE (deleting a playbook deletes its steps)
  * UNIQUE (playbook_id, step_number)  -> duplicate step = sqlite3.IntegrityError
  * CHECK (step_number > 0)
Parameterised queries only (?).
"""
import re

from shared.db import get_db
from shared.security import SEVERITIES, utc_now
from playbook_service.models import Playbook, ResponseAction

# Critical first when indicators are listed (Sprint 2: Security Response Recommendation)
SEVERITY_RANK = "CASE severity WHEN 'Critical' THEN 4 WHEN 'High' THEN 3 WHEN 'Medium' THEN 2 ELSE 1 END"


def _named_in(text, value):
    """True when the indicator appears in the text as a whole value, not inside a longer one
    (10.0.0.1 is not named in 'host 10.0.0.15').

    :param text: incident title and description
    :type text: str
    :param value: stored threat indicator
    :type value: str
    :rtype: bool
    """
    return re.search(rf"(?<![A-Za-z0-9]){re.escape(value)}(?![A-Za-z0-9])", text, re.IGNORECASE) is not None


class PlaybookRepository:
    """All SQL of the Playbook and Response Automation Service."""

    # ---------------------------------------------------------------- playbooks
    def create(self, name, description, incident_category, severity, created_by):
        """Insert a new playbook.

        :param name: playbook name
        :type name: str
        :param description: what the playbook is for
        :type description: str
        :param incident_category: one of INCIDENT_CATEGORIES
        :type incident_category: str
        :param severity: Low, Medium, High or Critical
        :type severity: str
        :param created_by: user id of the administrator creating it
        :type created_by: int
        :return: the new playbook_id
        :rtype: int
        """
        conn = get_db()
        try:
            cur = conn.execute(
                "INSERT INTO playbooks (name, description, incident_category, severity, created_by, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (name, description, incident_category, severity, created_by, utc_now()),
            )
            conn.commit()
            return cur.lastrowid
        finally:
            conn.close()


    def get_by_id(self, playbook_id):
        """Playbook with its actions ordered by step_number.

        Sprint 2 optimisation: the playbook and its actions are read with the same connection
        (before, get_actions opened a second one).

        :param playbook_id: id of the playbook
        :type playbook_id: int
        :return: Playbook or None
        :rtype: Playbook or None
        """
        conn = get_db()
        try:
            row = conn.execute("SELECT * FROM playbooks WHERE playbook_id = ?", (playbook_id,)).fetchone()
            if row is None:
                return None
            actions = self.get_actions(playbook_id, conn)
        finally:
            conn.close()
        return Playbook(row, actions)


    def list(self, filters, limit, offset):
        """List playbooks, newest first, with how many of their steps are completed.

        Sprint 2 optimisation: the steps are counted by the database in the same query
        (only for the playbooks on the page), instead of loading every step of every playbook
        with one extra query each. The list endpoint only returns the counts, not the steps.

        :param filters: may contain incident_category, severity
        :type filters: dict
        :param limit: page size
        :type limit: int
        :param offset: rows to skip
        :type offset: int
        :return: (playbooks, total)
        :rtype: tuple[list[Playbook], int]
        """
        allowed = ("incident_category", "severity")
        where, params = [], []
        for column in allowed:
            if column in filters:
                where.append(f"p.{column} = ?")
                params.append(filters[column])
        clause = " AND ".join(where) if where else "1=1"
        conn = get_db()
        try:
            rows = conn.execute(
                f"SELECT p.*, "
                f"(SELECT COUNT(*) FROM response_actions a WHERE a.playbook_id = p.playbook_id) AS step_total, "
                f"(SELECT COUNT(*) FROM response_actions a WHERE a.playbook_id = p.playbook_id "
                f"AND a.status = 'Completed') AS step_completed "
                f"FROM playbooks p WHERE {clause} "
                f"ORDER BY p.playbook_id DESC LIMIT ? OFFSET ?",
                params + [limit, offset]).fetchall()
            total = conn.execute(f"SELECT COUNT(*) FROM playbooks p WHERE {clause}", params).fetchone()[0]
        finally:
            conn.close()
        return [Playbook(r, step_counts=(r["step_completed"], r["step_total"])) for r in rows], total


    def delete(self, playbook_id):
        """Delete a playbook; its actions go with it (CASCADE).

        :param playbook_id: id of the playbook
        :type playbook_id: int
        :return: True if a row was deleted
        :rtype: bool
        """
        conn = get_db()
        try:
            cur = conn.execute("DELETE FROM playbooks WHERE playbook_id = ?", (playbook_id,))
            conn.commit()
            return cur.rowcount > 0
        finally:
            conn.close()


    # ---------------------------------------------------------------- actions
    def get_actions(self, playbook_id, conn=None):
        """All actions of one playbook, in step order.

        :param playbook_id: id of the playbook
        :type playbook_id: int
        :param conn: an open connection to reuse (get_by_id passes its own), defaults to None,
            which opens and closes a new one
        :type conn: sqlite3.Connection, optional
        :return: actions ORDER BY step_number
        :rtype: list[ResponseAction]
        """
        own_connection = conn is None
        if own_connection:
            conn = get_db()
        try:
            rows = conn.execute("SELECT * FROM response_actions WHERE playbook_id = ? ORDER BY step_number",
                                (playbook_id,)).fetchall()
        finally:
            if own_connection:
                conn.close()
        return [ResponseAction(r) for r in rows]


    def get_action(self, action_id):
        """Load one response action.

        :param action_id: id of the action
        :type action_id: int
        :return: the action, or None if it does not exist
        :rtype: ResponseAction or None
        """
        conn = get_db()
        try:
            row = conn.execute("SELECT * FROM response_actions WHERE action_id = ?", (action_id,)).fetchone()
        finally:
            conn.close()
        return ResponseAction(row) if row else None



    def add_action(self, playbook_id, description, step_number, assigned_user_id):
        """New step with status 'Pending' (Sprint 2: created_at is saved for the workflow alerts).

        :param playbook_id: id of the playbook the step belongs to
        :type playbook_id: int
        :param description: what has to be done in this step
        :type description: str
        :param step_number: position of the step (1, 2, 3, ...), unique per playbook
        :type step_number: int
        :param assigned_user_id: user responsible for the step, or None
        :type assigned_user_id: int or None
        :return: the new action_id
        :rtype: int
        :raises sqlite3.IntegrityError: step_number already used in this playbook
        """
        conn = get_db()
        try:
            cur = conn.execute(
                "INSERT INTO response_actions (playbook_id, description, step_number, status, assigned_user_id, "
                "created_at) VALUES (?, ?, ?, 'Pending', ?, ?)",
                (playbook_id, description, step_number, assigned_user_id, utc_now()),
            )
            conn.commit()
            return cur.lastrowid
        finally:
            conn.close()


    def unfinished_steps_before(self, playbook_id, step_number):
        """D4 ordering rule: steps with a LOWER step_number that are not Completed yet.

        :param playbook_id: id of the playbook
        :type playbook_id: int
        :param step_number: the step that wants to start
        :type step_number: int
        :return: their step numbers (empty list = this step may start)
        :rtype: list[int]
        """
        conn = get_db()
        try:
            rows = conn.execute("SELECT step_number FROM response_actions WHERE playbook_id = ? "
                                "AND step_number < ? AND status != 'Completed' ORDER BY step_number",
                                (playbook_id, step_number)).fetchall()
        finally:
            conn.close()
        return [r["step_number"] for r in rows]


    def update_action(self, action_id, status, assigned_user_id, completed_at):
        """Write the new values of one action (the route has already validated them).

        :param action_id: id of the action
        :type action_id: int
        :param status: Pending, In Progress or Completed
        :type status: str
        :param assigned_user_id: user responsible for the step, or None
        :type assigned_user_id: int or None
        :param completed_at: completion timestamp, or None while not completed
        :type completed_at: str or None
        :return: the action after the update (RETURNING gives back the row, so the route does
            not read it again), or None if it does not exist
        :rtype: ResponseAction or None
        """
        conn = get_db()
        try:
            rows = conn.execute("UPDATE response_actions SET status = ?, assigned_user_id = ?, completed_at = ? "
                                "WHERE action_id = ? RETURNING *",
                                (status, assigned_user_id, completed_at, action_id)).fetchall()
            conn.commit()
        finally:
            conn.close()
        return ResponseAction(rows[0]) if rows else None


    # ---------------------------------------------------------------- Sprint 2: recommendations
    def recommendation_context(self, incident_id, generic_category, min_indicator_length):
        """Everything the Security Response Recommendation needs about one incident, with one connection.

        The incidents, assets, vulnerabilities and threats tables belong to the other services; they
        are in the same shared database and are only READ here, never changed.

        :param incident_id: id of the incident
        :type incident_id: int
        :param generic_category: category of the playbooks that fit any incident (rules file)
        :type generic_category: str
        :param min_indicator_length: shorter stored indicators are not looked for in the incident text
        :type min_indicator_length: int
        :return: incident, asset (or None), open_vulnerabilities ({severity: count}, Critical first),
            matched_threats (Critical first), candidate_playbooks (with step_total);
            None if the incident does not exist
        :rtype: dict or None
        """
        conn = get_db()
        try:
            incident = conn.execute(
                "SELECT incident_id, title, description, category, severity, status, asset_id, "
                "assigned_analyst_id FROM incidents WHERE incident_id = ?", (incident_id,)).fetchone()
            if incident is None:
                return None

            asset, open_vulnerabilities = None, {}
            if incident["asset_id"] is not None:
                asset = conn.execute("SELECT asset_id, asset_name, criticality_level FROM assets "
                                     "WHERE asset_id = ?", (incident["asset_id"],)).fetchone()
                rows = conn.execute("SELECT severity, COUNT(*) AS total FROM vulnerabilities WHERE asset_id = ? "
                                    "AND status NOT IN ('Resolved', 'Closed') GROUP BY severity",
                                    (incident["asset_id"],)).fetchall()
                counts = {r["severity"]: r["total"] for r in rows}
                open_vulnerabilities = {s: counts[s] for s in reversed(SEVERITIES) if s in counts}

            # the database finds the indicators whose value appears in the text; _named_in then drops
            # the ones that are only part of a longer value
            text = f"{incident['title']}\n{incident['description']}"
            rows = conn.execute(
                f"SELECT threat_id, threat_type, threat_value, severity FROM threats "
                f"WHERE length(threat_value) >= ? AND instr(lower(?), lower(threat_value)) > 0 "
                f"ORDER BY {SEVERITY_RANK} DESC, threat_id LIMIT 50",
                (min_indicator_length, text)).fetchall()
            matched_threats = [dict(r) for r in rows if _named_in(text, r["threat_value"])]

            playbooks = conn.execute(
                "SELECT p.playbook_id, p.name, p.incident_category, p.severity, "
                "(SELECT COUNT(*) FROM response_actions a WHERE a.playbook_id = p.playbook_id) AS step_total "
                "FROM playbooks p WHERE p.incident_category IN (?, ?) ORDER BY p.playbook_id",
                (incident["category"], generic_category)).fetchall()
        finally:
            conn.close()
        return {"incident": dict(incident), "asset": dict(asset) if asset else None,
                "open_vulnerabilities": open_vulnerabilities, "matched_threats": matched_threats,
                "candidate_playbooks": [dict(p) for p in playbooks]}


    # ---------------------------------------------------------------- Sprint 2: workflow alerts
    def pending_steps(self, ready_before):
        """Pending steps that could start (every lower step of their playbook is Completed) and have been
        ready since ready_before or earlier.

        A step is "ready" from the later of: when it was added, and when the step before it was completed.
        (Steps added before Sprint 2 count from the playbook's creation, see shared/db.py ADDED_COLUMNS.)

        :param ready_before: cutoff time
        :type ready_before: str
        :return: action_id, playbook_id, step_number, description, assigned_user_id, playbook_name,
            severity, ready_since
        :rtype: list[dict]
        """
        conn = get_db()
        try:
            rows = conn.execute(
                "SELECT * FROM ("
                " SELECT a.action_id, a.playbook_id, a.step_number, a.description, a.assigned_user_id, "
                " p.name AS playbook_name, p.severity, "
                " MAX(COALESCE(a.created_at, p.created_at), "
                "     COALESCE((SELECT MAX(b.completed_at) FROM response_actions b WHERE b.playbook_id = a.playbook_id "
                "               AND b.step_number < a.step_number), COALESCE(a.created_at, p.created_at))) AS ready_since "
                " FROM response_actions a JOIN playbooks p ON p.playbook_id = a.playbook_id "
                " WHERE a.status = 'Pending' AND NOT EXISTS (SELECT 1 FROM response_actions b "
                "   WHERE b.playbook_id = a.playbook_id AND b.step_number < a.step_number AND b.status != 'Completed')"
                ") WHERE ready_since <= ? ORDER BY playbook_id, step_number", (ready_before,)).fetchall()
        finally:
            conn.close()
        return [dict(r) for r in rows]
