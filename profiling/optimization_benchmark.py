import os
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import shared.config as config
import shared.db as db

tmp = tempfile.mkdtemp(prefix="optbench_")
db.DATABASE_PATH = os.path.join(tmp, "bench.db")
config.DATABASE_PATH = db.DATABASE_PATH
db.init_db()

from shared.db import get_db
from shared.security import crypto, utc_now
import audit_service.models as audit_models

N_ROWS = 2000
REPEATS = 20


# adds n test logs to the temp database
def seed_logs(n):
    conn = get_db()
    try:
        conn.executemany(
            "INSERT INTO logs (user_id, original_user_id, actor_username, action, description, "
            "timestamp, severity, related_service, integrity_hash) VALUES (?,?,?,?,?,?,?,?,?)",
            [(None, 1, "user_1", "LOGIN_SUCCESS", crypto.encrypt(f"event description number {i}"),
              utc_now(), "Information", "Users", "sig") for i in range(n)])
        conn.commit()
    finally:
        conn.close()


# compares decrypting every time with the cached version
def bench_decryption():
    rows = []
    conn = get_db()
    try:
        rows = conn.execute("SELECT description FROM logs").fetchall()
    finally:
        conn.close()
    tokens = [r["description"] for r in rows]

    t0 = time.perf_counter()
    for _ in range(REPEATS):
        for tok in tokens:
            crypto.decrypt(tok)
    before = time.perf_counter() - t0

    audit_models._decrypt_cached.cache_clear()
    t0 = time.perf_counter()
    for _ in range(REPEATS):
        for tok in tokens:
            audit_models._decrypt_cached(tok)
    after = time.perf_counter() - t0

    info = audit_models._decrypt_cached.cache_info()
    print("\n--- Optimization 1: memoized decryption ---")
    print(f"  rows={len(tokens)}  repeats={REPEATS}  ({len(tokens) * REPEATS:,} decrypt calls)")
    print(f"  BEFORE (decrypt every call): {before * 1000:8.1f} ms")
    print(f"  AFTER  (memoized token->plain): {after * 1000:8.1f} ms")
    print(f"  speed-up: {before / after:4.1f}x   cache hits/misses = {info.hits}/{info.misses}")


# compares two connections per page with one connection
def bench_connection_pattern():
    reps = 400
    t0 = time.perf_counter()
    for _ in range(reps):
        c1 = get_db()
        c1.execute("SELECT * FROM logs ORDER BY log_id DESC LIMIT 50 OFFSET 0").fetchall()
        c1.close()
        c2 = get_db()
        c2.execute("SELECT COUNT(*) FROM logs").fetchone()
        c2.close()
    before = time.perf_counter() - t0

    t0 = time.perf_counter()
    for _ in range(reps):
        c = get_db()
        c.execute("SELECT * FROM logs ORDER BY log_id DESC LIMIT 50 OFFSET 0").fetchall()
        c.execute("SELECT COUNT(*) FROM logs").fetchone()
        c.close()
    after = time.perf_counter() - t0

    print("\n--- Optimization 2: single-connection paginated reads ---")
    print(f"  list operations={reps}")
    print(f"  BEFORE (2 connections/op): {before * 1000:8.1f} ms")
    print(f"  AFTER  (1 connection/op):  {after * 1000:8.1f} ms")
    print(f"  speed-up: {before / after:4.1f}x")


if __name__ == "__main__":
    seed_logs(N_ROWS)
    print(f"Optimization benchmark on {N_ROWS:,} rows")
    bench_decryption()
    bench_connection_pattern()
