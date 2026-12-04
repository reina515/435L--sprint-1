# before / after time of each endpoint (median of a lot of calls) with the same data every time
#   python profiling/per_request.py <service>
# baseline and current run one after the other in fresh interpreters so the machine drifting does not matter
import json
import os
import statistics
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


def measure_variant(service, variant, calls=250):
    sys.path.insert(0, os.path.dirname(__file__))
    import harness
    import random
    import time
    client, h = harness.prepare(service, variant)
    rnd = random.Random(11)
    A, V = "/Hamed_Bou_Saleh/assets", "/Hamed_Bou_Saleh/vulnerabilities"
    n_a, n_v = harness.SCALE["assets"], harness.SCALE["vulnerabilities"]
    L, D, T = harness.LEVELS, harness.DEPARTMENTS, harness.TYPES
    ip = lambda k: f"10.{k // 65536}.{(k // 256) % 256}.{k % 256}"  # noqa: E731
    new_asset = {"asset_name": "perf", "asset_type": "Server", "ip_address": "192.0.2.1", "owner_id": 1,
                 "department": "IT", "criticality_level": "Low"}
    new_vuln = {"title": "perf vuln", "description": "perf description", "cve_id": "CVE-2026-9999",
                "cvss_score": 5.5, "severity": "Medium", "asset_id": 1, "discovery_source": "scanner"}
    cases = {
        "asset_service": [
            ("GET assets/search criticality+department", lambda: client.get(f"{A}/search?criticality={rnd.choice(L)}&department={rnd.choice(D)}&limit=50", headers=h["admin"])),
            ("GET assets/search ip (exact)", lambda: client.get(f"{A}/search?ip={ip(rnd.randrange(n_a))}", headers=h["admin"])),
            ("GET assets/search type+criticality", lambda: client.get(f"{A}/search?type={rnd.choice(T)}&criticality=Critical&limit=100", headers=h["admin"])),
            ("GET assets (deep page)", lambda: client.get(f"{A}?limit=100&offset={rnd.randrange(n_a - 100)}", headers=h["admin"])),
            ("GET assets/<id>", lambda: client.get(f"{A}/{rnd.randint(1, n_a)}", headers=h["admin"])),
            ("POST+DELETE asset (write path)", lambda: client.delete(f"{A}/{client.post(A, json=new_asset, headers=h['admin']).get_json()['data']['asset_id']}", headers=h["admin"])),
        ],
        "vulnerability_service": [
            ("GET vulns/search severity+status", lambda: client.get(f"{V}/search?severity={rnd.choice(L)}&status=Open&limit=50", headers=h["admin"])),
            ("GET vulns/search cve (exact)", lambda: (lambda k: client.get(f"{V}/search?cve=CVE-{2015 + k % 11}-{1000 + k}", headers=h["admin"]))(rnd.randrange(n_v))),
            ("GET vulns/search asset", lambda: client.get(f"{V}/search?asset={rnd.randint(1, n_a)}", headers=h["admin"])),
            ("GET vulns (deep page)", lambda: client.get(f"{V}?limit=100&offset={rnd.randrange(n_v - 100)}", headers=h["admin"])),
            ("GET vulns/<id>", lambda: client.get(f"{V}/{rnd.randint(1, n_v)}", headers=h["admin"])),
            ("POST+PUT+DELETE vuln (write path)", lambda: (lambda vid: (client.put(f"{V}/{vid}", json={"status": "Under Investigation"}, headers=h["admin"]), client.delete(f"{V}/{vid}", headers=h["admin"])))(client.post(V, json=new_vuln, headers=h["admin"]).get_json()["data"]["vulnerability_id"])),
        ],
        "report_service": [(f"GET reports/{e}", (lambda e=e: client.get(f"/Hamed_Bou_Saleh/reports/{e}", headers=h["admin"])))
                           for e in ("summary", "incidents", "assets", "threats", "vulnerabilities", "activity")],
    }[service]
    out = {}
    for label, fn in cases:
        for _ in range(5):
            fn()  # warm up
        times = []
        for _ in range(calls if "report" not in service else 40):
            t = time.perf_counter()
            fn()
            times.append((time.perf_counter() - t) * 1000)
        out[label] = statistics.median(times)
    return out


def main(service, rounds=5):
    results = {"baseline": [], "current": []}
    for _ in range(rounds):
        for variant in ("baseline", "current"):
            proc = subprocess.run([sys.executable, "-I", __file__, "--one", service, variant],
                                  capture_output=True, text=True, cwd=ROOT, check=True)
            results[variant].append(json.loads(proc.stdout.strip().splitlines()[-1]))
    print(f"Per-endpoint median latency in ms for {service} ({rounds} alternating rounds, median of rounds)")
    print(f"{'request':<44}{'before':>10}{'after':>10}{'change':>10}")
    for label in results["baseline"][0]:
        b = statistics.median(r[label] for r in results["baseline"])
        a = statistics.median(r[label] for r in results["current"])
        print(f"{label:<44}{b:>10.2f}{a:>10.2f}{(a - b) / b * 100:>+9.0f}%")


if __name__ == "__main__":
    if sys.argv[1] == "--one":
        print(json.dumps(measure_variant(sys.argv[2], sys.argv[3])))
    else:
        main(sys.argv[1])
