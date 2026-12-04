# prints the before / after table for one service using the files in profiling/results/
#   python profiling/compare.py <service>
import os
import re
import sys

RESULTS = os.path.join(os.path.dirname(__file__), "results")


def read(service, tool, variant):
    with open(os.path.join(RESULTS, f"{service}_{tool}_{variant}.txt"), encoding="utf-8") as f:
        return f.read()


def first(pattern, text, cast=float):
    m = re.search(pattern, text)
    return cast(m.group(1)) if m else float("nan")


def main(service):
    rows = []
    for variant in ("baseline", "current"):
        t, c, m = read(service, "time", variant), read(service, "cprofile", variant), read(service, "memory", variant)
        rows.append({
            "wall_median_ms": first(r"median:\s+([\d.]+) ms", t),
            "wall_min_ms": first(r"min:\s+([\d.]+) ms", t),
            "cprofile_s": first(r"in ([\d.]+) seconds", c),
            "sqlite_execute_s": first(r"\d+\s+([\d.]+)\s+[\d.]+\s+[\d.]+\s+[\d.]+\s+\{method 'execute' of 'sqlite3.Connection' objects\}", c),
            "sqlite_execute_calls": first(r"(\d+)\s+[\d.]+\s+[\d.]+\s+[\d.]+\s+[\d.]+\s+\{method 'execute'", c, int),
            "peak_memory_mib": first(r"peak during workload\s+:\s+([\d.]+)", m),
        })
    before, after = rows
    print(f"Before / after for {service} (same workload, same data, same machine)")
    print(f"{'metric':<24}{'before (Sprint I)':>20}{'after (Sprint II)':>20}{'change':>12}")
    for key in before:
        b, a = before[key], after[key]
        change = f"{(a - b) / b * 100:+.1f}%" if b else "n/a"
        print(f"{key:<24}{b:>20.2f}{a:>20.2f}{change:>12}")


if __name__ == "__main__":
    main(sys.argv[1])
