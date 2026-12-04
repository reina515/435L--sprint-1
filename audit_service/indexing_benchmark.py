import os
import random
import sqlite3
import tempfile
import time

# runs on a temp database with fake logs, the real database is not touched
ROWS = 50_000
REPEAT = 200

SEVERITIES = ["Information", "Warning", "Error", "Critical"]
SERVICES = ["Users", "Assets", "Incidents", "Audit Logging", "Notifications", "Reports"]
ACTIONS = ["LOGIN_SUCCESS", "LOGIN_FAILED", "USER_CREATED", "ROLE_CHANGED",
           "UNAUTHORIZED_ACCESS", "NOTIFICATION_CREATED", "LOG_DELETED"]

# the indexes added in sprint 2
NEW_INDEXES = [
    "CREATE INDEX idx_logs_severity        ON logs(severity)",
    "CREATE INDEX idx_logs_related_service ON logs(related_service)",
    "CREATE INDEX idx_logs_actor_username  ON logs(actor_username COLLATE NOCASE)",
    "CREATE INDEX idx_logs_action          ON logs(action)",
    "CREATE INDEX idx_logs_sev_time        ON logs(severity, timestamp)",
]

# the searches used by /logs/search
QUERIES = {
    "search by severity":        ("SELECT * FROM logs WHERE severity = ?", ("Critical",)),
    "search by related_service": ("SELECT * FROM logs WHERE related_service = ?", ("Notifications",)),
    "search by actor_username":  ("SELECT * FROM logs WHERE actor_username = ? COLLATE NOCASE", ("user_123",)),
    "severity over time":        ("SELECT * FROM logs WHERE severity = ? ORDER BY timestamp DESC LIMIT 50",
                                  ("Warning",)),
}


# makes a temp logs table and fills it with test rows
def build_db(path):
    conn = sqlite3.connect(path)
    conn.execute("""CREATE TABLE logs (
        log_id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, original_user_id INTEGER,
        actor_username TEXT, action TEXT NOT NULL, description TEXT NOT NULL, timestamp TEXT NOT NULL,
        severity TEXT NOT NULL, related_service TEXT NOT NULL, integrity_hash TEXT NOT NULL)""")
    conn.execute("CREATE INDEX idx_logs_original_user ON logs(original_user_id)")
    conn.execute("CREATE INDEX idx_logs_timestamp ON logs(timestamp)")
    rows = []
    for i in range(ROWS):
        rows.append((i % 500, i % 500, f"user_{i % 500}", random.choice(ACTIONS),
                     "synthetic log row for benchmarking",
                     f"2026-11-{random.randint(1,28):02d} {random.randint(0,23):02d}:00:00",
                     random.choice(SEVERITIES), random.choice(SERVICES), "deadbeef"))
    conn.executemany("INSERT INTO logs (user_id, original_user_id, actor_username, action, description, "
                     "timestamp, severity, related_service, integrity_hash) VALUES (?,?,?,?,?,?,?,?,?)", rows)
    conn.commit()
    return conn


# shows if sqlite scans the whole table or uses an index
def plan(conn, sql, params):
    rows = conn.execute("EXPLAIN QUERY PLAN " + sql, params).fetchall()
    return " | ".join(r[-1] for r in rows)


# runs a query many times and returns the average time
def timed(conn, sql, params):
    start = time.perf_counter()
    for _ in range(REPEAT):
        conn.execute(sql, params).fetchall()
    return (time.perf_counter() - start) / REPEAT * 1000


# runs all the queries and prints the plan and the time
def run(label, conn):
    print(f"\n==================== {label} ====================")
    results = {}
    for name, (sql, params) in QUERIES.items():
        p = plan(conn, sql, params)
        ms = timed(conn, sql, params)
        results[name] = ms
        uses_index = "USING INDEX" in p or "USING COVERING INDEX" in p
        print(f"  {name:26} {ms:8.3f} ms/query   [{'INDEX' if uses_index else 'FULL SCAN'}]  {p}")
    return results


# runs everything before and after adding the indexes
def main():
    random.seed(42)
    tmp = tempfile.mkdtemp(prefix="idx_bench_")
    db_path = os.path.join(tmp, "bench.db")
    conn = build_db(db_path)
    print(f"Benchmark database: {ROWS:,} log rows, {REPEAT} repeats per query")

    before = run("BEFORE – Sprint II indexes NOT present", conn)
    for stmt in NEW_INDEXES:
        conn.execute(stmt)
    conn.commit()
    conn.execute("ANALYZE")
    after = run("AFTER – Sprint II indexes present", conn)

    print("\n==================== SUMMARY ====================")
    print(f"  {'query':26} {'before(ms)':>12} {'after(ms)':>12} {'speed-up':>10}")
    for name in QUERIES:
        b, a = before[name], after[name]
        factor = f"{b / a:5.1f}x" if a > 0 else "n/a"
        print(f"  {name:26} {b:12.3f} {a:12.3f} {factor:>10}")
    conn.close()


if __name__ == "__main__":
    main()
