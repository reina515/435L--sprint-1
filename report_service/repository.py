from shared.db import get_db

# this service doesn't have its own table, it only reads and counts rows from the
# tables of the other services. table and column names are only ever written here,
# never taken from the request

# these lists are used to always show every value in the report, even if its count is 0
SEVERITIES = ["Low", "Medium", "High", "Critical"]
INCIDENT_STATUSES = ["Open", "Under Investigation",
                     "Mitigated", "Resolved", "Closed"]
VULN_STATUSES = ["Open", "Under Investigation",
                 "In Progress", "Resolved", "Closed"]
LOGIN_ATTEMPT_ACTIONS = ("LOGIN_SUCCESS", "LOGIN_FAILED", "LOGIN_BLOCKED")


# optimizations (found with cProfile / line_profiler, see profiling/results):
#   1. every report now uses one connection instead of opening a new one per query
#      (the summary report used to open 5, the vulnerability report 4)
#   2. totals are the sum of the group-by counts we already fetch, instead of a second full COUNT(*) scan
#   3. the group-by / count queries are answered from the idx_s2_* indexes in database/schema.sql
class ReportRepository:
    # runs a query that returns one number (like a COUNT), and gives 0 instead of None
    def _scalar(self, conn, sql, params=()):
        return conn.execute(sql, params).fetchone()[0] or 0

    # counts rows per value of a column, e.g. {"Low": 2, "High": 1}.
    # if expected is given, the keys come out in that order and missing ones are set to 0
    def _grouped(self, conn, table, column, expected=None):
        rows = conn.execute(
            f"SELECT {column}, COUNT(*) FROM {table} GROUP BY {column}").fetchall()
        counts = {r[0]: r[1] for r in rows}
        if expected:
            ordered = {key: counts.pop(key, 0) for key in expected}
            # anything left that wasn't in expected still gets added at the end
            ordered.update(counts)
            return ordered
        return counts

    def summary(self):
        conn = get_db()
        try:
            # one statement, one round trip, every count answered from an index where there is one
            row = conn.execute(
                "SELECT (SELECT COUNT(*) FROM users), (SELECT COUNT(*) FROM assets), "
                "(SELECT COUNT(*) FROM incidents WHERE status = 'Open'), "
                "(SELECT COUNT(*) FROM threats WHERE severity = 'Critical'), "
                "(SELECT COUNT(*) FROM vulnerabilities WHERE status = 'Open')").fetchone()
        finally:
            conn.close()
        return {"users": row[0], "assets": row[1], "open_incidents": row[2],
                "critical_threats": row[3], "open_vulnerabilities": row[4]}

    def incidents(self):
        conn = get_db()
        try:
            by_severity = self._grouped(conn, "incidents", "severity", SEVERITIES)
            by_status = self._grouped(conn, "incidents", "status", INCIDENT_STATUSES)
        finally:
            conn.close()
        return {
            "total_incidents": sum(by_severity.values()),
            "incidents_by_severity": by_severity,
            "incidents_by_status": by_status,
        }

    def assets(self):
        conn = get_db()
        try:
            by_type = self._grouped(conn, "assets", "asset_type")
            critical = self._scalar(
                conn, "SELECT COUNT(*) FROM assets WHERE criticality_level = 'Critical'")
        finally:
            conn.close()
        return {
            "total_assets": sum(by_type.values()),
            "critical_assets": critical,
            "assets_by_type": by_type,
        }

    def threats(self):
        conn = get_db()
        try:
            # newest 5 threats, threat_id is the tie breaker when two have the same date
            recent = conn.execute(
                "SELECT threat_id, threat_type, threat_value, severity, date_added FROM threats "
                "ORDER BY date_added DESC, threat_id DESC LIMIT 5").fetchall()
            by_severity = self._grouped(conn, "threats", "severity", SEVERITIES)
            by_type = self._grouped(conn, "threats", "threat_type")
        finally:
            conn.close()
        return {
            "total_threats": sum(by_severity.values()),
            "threats_by_severity": by_severity,
            "threats_by_type": by_type,
            "recent_threats": [dict(r) for r in recent],
        }

    def vulnerabilities(self, severity=None):
        # the items of one severity (Critical by default) are listed in full, highest cvss score first
        conn = get_db()
        try:
            critical = conn.execute(
                "SELECT vulnerability_id, title, cve_id, cvss_score, asset_id, status "
                "FROM vulnerabilities WHERE severity = ? "
                "ORDER BY cvss_score DESC, vulnerability_id", (severity or "Critical",)).fetchall()
            by_severity = self._grouped(conn, "vulnerabilities", "severity", SEVERITIES)
            by_status = self._grouped(conn, "vulnerabilities", "status", VULN_STATUSES)
        finally:
            conn.close()
        return {
            "total_vulnerabilities": sum(by_severity.values()),
            "vulnerabilities_by_severity": by_severity,
            "vulnerabilities_by_status": by_status,
            "critical_vulnerabilities": {"count": len(critical), "items": [dict(r) for r in critical]},
        }

    def activity(self):
        # (the login actions are summed in python from the single grouped result below)
        conn = get_db()
        try:
            # one grouped pass over the logs gives the top actions AND every total we need
            per_action = conn.execute(
                "SELECT action, COUNT(*) AS n FROM logs GROUP BY action ORDER BY n DESC, action").fetchall()
        finally:
            conn.close()
        counts = {r["action"]: r["n"] for r in per_action}
        return {
            "total_user_activities": sum(counts.values()),
            "login_attempts": sum(counts.get(a, 0) for a in LOGIN_ATTEMPT_ACTIONS),
            "failed_login_attempts": counts.get("LOGIN_FAILED", 0),
            "most_performed_actions": [{"action": r["action"], "count": r["n"]} for r in per_action[:5]],
        }
