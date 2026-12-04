# workload used to profile the asset, report and vulnerability services.
# it calls the real service code (routes, auth, validation, repositories, sqlite) with the flask test client
# on a big database that is generated the same way every time. only things that leave the process are
# faked: audit writes do nothing and the users / asset lookups answer right away. so the profile shows the
# cost of the service code and not of the network (i mention this in the limitations of the report).
# same data (random seed 42) and same requests every run, so before and after can be compared
import importlib
import os
import random
import sys
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)

from sprint2_testkit import bootstrap  # noqa: E402

bootstrap()  # temp database + test secrets (never database/security.db)

SCALE = {"assets": 30000, "vulnerabilities": 30000, "incidents": 10000, "threats": 5000, "logs": 20000}
DEPARTMENTS = ["Finance", "IT", "HR", "Sales", "Legal", "Operations", "Engineering", "Support"]
TYPES = ["Server", "Workstation", "Database", "Application", "Network Device", "Cloud Resource"]
LEVELS = ["Low", "Medium", "High", "Critical"]
V_STATUS = ["Open", "Under Investigation", "In Progress", "Resolved", "Closed"]
I_STATUS = ["Open", "Under Investigation", "Mitigated", "Resolved", "Closed"]
ACTIONS = ["LOGIN_SUCCESS", "LOGIN_FAILED", "ASSET_CREATED", "ASSET_UPDATED", "VULNERABILITY_UPDATED",
           "UNAUTHORIZED_ACCESS", "INCIDENT_CREATED", "LOGIN_BLOCKED"]


def build_database():
    from shared.db import get_db, init_db
    init_db()
    rnd = random.Random(42)
    conn = get_db()
    users = [("Admin", "admin", "Security Administrator"), ("Analyst", "analyst", "Security Analyst"),
             ("Auditor", "auditor", "Auditor"), ("Employee", "employee", "Regular Employee")]
    conn.executemany("INSERT INTO users (full_name, username, email_encrypted, email_hash, password_hash, "
                     "department, role) VALUES (?,?,?,?,?,?,?)",
                     [(n, u, "enc", f"h{u}", "x", "IT", r) for n, u, r in users])
    conn.executemany(
        "INSERT INTO assets (asset_name, asset_type, ip_address, operating_system, owner_id, department, "
        "location, criticality_level, status) VALUES (?,?,?,?,?,?,?,?,?)",
        [(f"asset-{i:05d}", rnd.choice(TYPES), f"10.{i // 65536}.{(i // 256) % 256}.{i % 256}", "Linux", 1,
          rnd.choice(DEPARTMENTS), "DC", rnd.choice(LEVELS), rnd.choice(["Active", "Inactive", "Under Maintenance"]))
         for i in range(SCALE["assets"])])
    conn.executemany(
        "INSERT INTO vulnerabilities (title, description, cve_id, cvss_score, severity, asset_id, discovery_source, "
        "status) VALUES (?,?,?,?,?,?,?,?)",
        [(f"vuln {i}", "description text " * 5, f"CVE-{2015 + i % 11}-{1000 + i}", round(rnd.uniform(0, 10), 1),
          rnd.choice(LEVELS), rnd.randint(1, SCALE["assets"]), "scanner", rnd.choice(V_STATUS))
         for i in range(SCALE["vulnerabilities"])])
    conn.executemany(
        "INSERT INTO incidents (title, description, category, severity, asset_id, status) VALUES (?,?,?,?,?,?)",
        [(f"incident {i}", "d", "Malware", rnd.choice(LEVELS), rnd.randint(1, SCALE["assets"]),
          rnd.choice(I_STATUS)) for i in range(SCALE["incidents"])])
    conn.executemany(
        "INSERT INTO threats (threat_type, threat_value, severity, source, date_added) VALUES (?,?,?,?,?)",
        [("Domain", f"bad{i}.example", rnd.choice(LEVELS), "feed", f"2026-{1 + i % 12:02d}-{1 + i % 28:02d} 00:00:00")
         for i in range(SCALE["threats"])])
    conn.executemany(
        "INSERT INTO logs (action, description, timestamp, severity, related_service, integrity_hash) "
        "VALUES (?,?,?,?,?,?)",
        [(rnd.choice(ACTIONS), "d", f"2026-01-{1 + i % 28:02d} 00:00:00", "Information", "Test", "h")
         for i in range(SCALE["logs"])])
    conn.commit()
    conn.close()


def make_client(service):
    # gives back the flask test client and the auth headers for each role
    from shared import audit_client
    from shared.auth import create_token
    from shared.db import get_db
    module = importlib.import_module(f"{service}.app")
    audit_client.configure("profiling", lambda **payload: None)  # no HTTP audit calls
    if service == "asset_service":
        import asset_service.routes as routes
        routes.get_user = lambda uid: {"user_id": uid}
    if service == "vulnerability_service":
        import vulnerability_service.routes as routes
        routes.get_asset = lambda aid, hdr=None: {"asset_id": aid}
    conn = get_db()
    rows = conn.execute("SELECT user_id, username, role FROM users").fetchall()
    conn.close()
    headers = {r["username"]: {"Authorization": "Bearer " + create_token(dict(r))[0]} for r in rows}
    return module.app.test_client(), headers


# workloads
def asset_workload(client, h, n):
    rnd = random.Random(7)
    base = "/Hamed_Bou_Saleh/assets"
    for i in range(n):
        client.get(f"{base}/search?criticality={rnd.choice(LEVELS)}&department={rnd.choice(DEPARTMENTS)}&limit=50",
                   headers=h["admin"])
        k = rnd.randrange(SCALE["assets"])
        client.get(f"{base}/search?ip=10.{k // 65536}.{(k // 256) % 256}.{k % 256}", headers=h["auditor"])
        client.get(f"{base}/search?type={rnd.choice(TYPES)}&criticality=Critical&limit=100", headers=h["analyst"])
        client.get(f"{base}?limit=100&offset={rnd.randrange(0, SCALE['assets'] - 100)}", headers=h["admin"])
        client.get(f"{base}/{rnd.randint(1, SCALE['assets'])}", headers=h["analyst"])
        r = client.post(base, json={"asset_name": f"new-{i}", "asset_type": "Server", "ip_address": "192.0.2.1",
                                    "owner_id": 1, "department": "IT", "criticality_level": "Low"},
                        headers=h["admin"])
        client.put(f"{base}/{r.get_json()['data']['asset_id']}", json={"status": "Inactive"}, headers=h["admin"])
        client.delete(f"{base}/{r.get_json()['data']['asset_id']}", headers=h["admin"])


def vulnerability_workload(client, h, n):
    rnd = random.Random(7)
    base = "/Hamed_Bou_Saleh/vulnerabilities"
    for i in range(n):
        client.get(f"{base}/search?severity={rnd.choice(LEVELS)}&status=Open&limit=50", headers=h["analyst"])
        k = rnd.randrange(SCALE["vulnerabilities"])
        client.get(f"{base}/search?cve=CVE-{2015 + k % 11}-{1000 + k}", headers=h["auditor"])
        client.get(f"{base}/search?asset={rnd.randint(1, SCALE['assets'])}", headers=h["admin"])
        client.get(f"{base}?limit=100&offset={rnd.randrange(0, SCALE['vulnerabilities'] - 100)}", headers=h["admin"])
        client.get(f"{base}/{rnd.randint(1, SCALE['vulnerabilities'])}", headers=h["analyst"])
        r = client.post(base, json={"title": f"new vuln {i}", "description": "new description", "cve_id": "CVE-2026-9999",
                                    "cvss_score": 5.5, "severity": "Medium", "asset_id": 1,
                                    "discovery_source": "scanner"}, headers=h["admin"])
        vid = r.get_json()["data"]["vulnerability_id"]
        client.put(f"{base}/{vid}", json={"status": "Under Investigation"}, headers=h["analyst"])
        client.delete(f"{base}/{vid}", headers=h["admin"])


def report_workload(client, h, n):
    base = "/Hamed_Bou_Saleh/reports"
    for _ in range(n):
        for endpoint in ("summary", "incidents", "assets", "threats", "vulnerabilities", "activity"):
            client.get(f"{base}/{endpoint}", headers=h["auditor"])


WORKLOADS = {"asset_service": asset_workload, "vulnerability_service": vulnerability_workload,
             "report_service": report_workload}
ITERATIONS = {"asset_service": 60, "vulnerability_service": 60, "report_service": 8}

# functions inspected by the line profiler and the memory profiler, per service
HOT_FUNCTIONS = {
    "asset_service": ["asset_service.repository.AssetRepository.search",
                      "asset_service.routes.search_assets", "asset_service.routes.list_assets"],
    "vulnerability_service": ["vulnerability_service.repository.VulnerabilityRepository.search",
                              "vulnerability_service.routes.search_vulnerabilities",
                              "vulnerability_service.routes.update_vulnerability"],
    "report_service": ["report_service.repository.ReportRepository.summary",
                       "report_service.repository.ReportRepository.incidents",
                       "report_service.repository.ReportRepository.activity",
                       "report_service.repository.ReportRepository._grouped"],
}


def resolve(dotted):
    parts = dotted.split(".")
    for i in range(len(parts) - 1, 0, -1):
        try:
            obj = importlib.import_module(".".join(parts[:i]))
            for attr in parts[i:]:
                obj = getattr(obj, attr)
            return obj
        except (ImportError, AttributeError):
            continue
    raise ImportError(dotted)


def hot_function(service, dotted, variant):
    # the function line_profiler looks at. in baseline mode the repository methods come from the Sprint I copy
    if variant == "baseline" and ".repository." in dotted:
        routes = importlib.import_module(f"{service}.routes")
        func = getattr(type(routes.repo), dotted.split(".")[-1])
    else:
        func = resolve(dotted)
    return getattr(func, "__func__", func)


def prepare(service, variant="current"):
    # builds the database, imports the service and swaps in the old repository if we want the baseline
    os.environ["RATE_LIMIT_ENABLED"] = "false"
    import shared.db as db
    import tempfile
    db.DATABASE_PATH = os.path.join(tempfile.mkdtemp(prefix="profiling_db_"), "profiling.db")  # fresh DB per run
    build_database()
    client, headers = make_client(service)
    if variant == "baseline":
        apply_baseline(service)
    return client, headers


def apply_baseline(service):
    # puts the Sprint I repository (profiling/baseline) in place so the before numbers can be measured again any time
    import types
    path = os.path.join(ROOT, "profiling", "baseline", f"{service}_repository.py")
    module = types.ModuleType(f"{service}.repository_baseline")
    module.__dict__["__name__"] = f"{service}.repository_baseline"
    with open(path, encoding="utf-8") as f:
        exec(compile(f.read(), path, "exec"), module.__dict__)
    routes = importlib.import_module(f"{service}.routes")
    cls_name = {"asset_service": "AssetRepository", "vulnerability_service": "VulnerabilityRepository",
                "report_service": "ReportRepository"}[service]
    cls = getattr(module, cls_name)
    if not hasattr(cls, "update_and_get"):
        # Sprint I flow: update on one connection, then read the row back on another
        def update_and_get(self, record_id, fields):
            self.update(record_id, fields)
            return self.get_by_id(record_id)
        cls.update_and_get = update_and_get
    routes.repo = cls()
    # the baseline schema has no extra indexes
    from shared.db import get_db
    conn = get_db()
    for (name,) in conn.execute("SELECT name FROM sqlite_master WHERE type='index' AND name LIKE 'idx_s2_%'").fetchall():
        conn.execute(f"DROP INDEX {name}")
    conn.commit()
    conn.close()


def timed_run(service, variant="current", iterations=None):
    client, headers = prepare(service, variant)
    n = iterations or ITERATIONS[service]
    workload = WORKLOADS[service]
    workload(client, headers, 1)  # warm-up
    start = time.perf_counter()
    workload(client, headers, n)
    return time.perf_counter() - start
