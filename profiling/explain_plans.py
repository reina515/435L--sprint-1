# runs EXPLAIN QUERY PLAN on the queries the new indexes are for, once without the idx_s2_* indexes and
# once with them, and also measures how long each query takes
#   python profiling/explain_plans.py
import os
import sys
import time

sys.path.insert(0, os.path.dirname(__file__))
import harness  # noqa: E402,F401  (bootstraps the temp database)

QUERIES = [
    ("asset search: criticality + department", "SELECT * FROM assets WHERE criticality_level = 'High' AND department = 'IT' "
     "ORDER BY asset_id LIMIT 50", ()),
    ("asset search: exact ip", "SELECT * FROM assets WHERE ip_address = '10.0.30.100' ORDER BY asset_id LIMIT 50", ()),
    ("asset delete: vulnerabilities referencing it", "SELECT COUNT(*) FROM vulnerabilities WHERE asset_id = 12345", ()),
    ("asset delete: incidents referencing it", "SELECT COUNT(*) FROM incidents WHERE asset_id = 12345", ()),
    ("vulnerability search: status", "SELECT * FROM vulnerabilities WHERE status = 'Resolved' "
     "ORDER BY vulnerability_id LIMIT 50 OFFSET 2000", ()),
    ("report: assets by type", "SELECT asset_type, COUNT(*) FROM assets GROUP BY asset_type", ()),
    ("vulnerability search: cve id", "SELECT * FROM vulnerabilities WHERE cve_id = 'CVE-2020-5000' ORDER BY vulnerability_id", ()),
    ("report: incidents by severity", "SELECT severity, COUNT(*) FROM incidents GROUP BY severity", ()),
    ("report: top actions in logs", "SELECT action, COUNT(*) AS n FROM logs GROUP BY action ORDER BY n DESC", ()),
    ("report: critical vulnerabilities by cvss", "SELECT vulnerability_id, cvss_score FROM vulnerabilities "
     "WHERE severity = 'Critical' ORDER BY cvss_score DESC, vulnerability_id", ()),
]


def timed(conn, sql, repeats=20):
    start = time.perf_counter()
    for _ in range(repeats):
        conn.execute(sql).fetchall()
    return (time.perf_counter() - start) / repeats * 1000


def main():
    from shared.db import get_db
    import shared.db as db
    import tempfile
    db.DATABASE_PATH = os.path.join(tempfile.mkdtemp(prefix="plans_"), "plans.db")
    harness.build_database()
    conn = get_db()
    names = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='index' AND name LIKE 'idx_s2_%'")]
    ddl = {r[0]: r[1] for r in conn.execute("SELECT name, sql FROM sqlite_master WHERE type='index' AND name LIKE 'idx_s2_%'")}
    print(f"Database: {harness.SCALE}\nIndexes added in Sprint II: {len(names)}\n")
    for name in names:
        conn.execute(f"DROP INDEX {name}")
    conn.commit()
    before = {}
    for title, sql, _ in QUERIES:
        plan = " | ".join(r[3] for r in conn.execute("EXPLAIN QUERY PLAN " + sql))
        before[title] = (plan, timed(conn, sql))
    for sql in ddl.values():
        conn.execute(sql)
    conn.execute("ANALYZE")
    conn.commit()
    for title, sql, _ in QUERIES:
        plan = " | ".join(r[3] for r in conn.execute("EXPLAIN QUERY PLAN " + sql))
        t = timed(conn, sql)
        b_plan, b_time = before[title]
        print(f"## {title}\n   SQL   : {sql}\n   BEFORE: {b_plan}   [{b_time:.3f} ms]\n"
              f"   AFTER : {plan}   [{t:.3f} ms]   ({b_time / t:.1f}x faster)\n")


if __name__ == "__main__":
    main()
