# runs cProfile, line_profiler and memory_profiler for one service
#   python profiling/run_profile.py <service> <cpu|line|memory|time|all> [--variant baseline|current]
# the results are saved in profiling/results/<service>_<tool>_<variant>.txt and printed too
import argparse
import cProfile
import io
import os
import pstats
import sys

sys.path.insert(0, os.path.dirname(__file__))
import harness  # noqa: E402  (must be imported first: it bootstraps the temp database)

RESULTS = os.path.join(harness.ROOT, "profiling", "results")


def emit(service, tool, variant, text):
    os.makedirs(RESULTS, exist_ok=True)
    path = os.path.join(RESULTS, f"{service}_{tool}_{variant}.txt")
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    print(text)
    print(f"[saved to {os.path.relpath(path, harness.ROOT)}]")


def header(service, variant, tool):
    import platform
    return (f"Service: {service} | variant: {variant} | tool: {tool}\n"
            f"Python {platform.python_version()} on {platform.platform()}\n"
            f"Workload: {harness.ITERATIONS[service]} iterations of {harness.WORKLOADS[service].__name__} "
            f"against a seeded SQLite DB {harness.SCALE}\n" + "-" * 78 + "\n")


def run_cpu(service, variant):
    client, headers = harness.prepare(service, variant)
    workload = harness.WORKLOADS[service]
    workload(client, headers, 1)  # warm-up (imports, first connections)
    profiler = cProfile.Profile()
    profiler.enable()
    workload(client, headers, harness.ITERATIONS[service])
    profiler.disable()
    out = io.StringIO()
    stats = pstats.Stats(profiler, stream=out).strip_dirs().sort_stats("cumulative")
    out.write("== top 15 by cumulative time ==\n")
    stats.print_stats(15)
    stats.sort_stats("tottime")
    out.write("== top 12 by own (internal) time ==\n")
    stats.print_stats(12)
    emit(service, "cprofile", variant, header(service, variant, "cProfile") + out.getvalue())


def run_line(service, variant):
    from line_profiler import LineProfiler
    client, headers = harness.prepare(service, variant)
    workload = harness.WORKLOADS[service]
    workload(client, headers, 1)
    lp = LineProfiler()
    names = harness.HOT_FUNCTIONS[service]
    for dotted in names:
        lp.add_function(harness.hot_function(service, dotted, variant))
    lp.enable_by_count()
    workload(client, headers, harness.ITERATIONS[service])
    lp.disable_by_count()
    out = io.StringIO()
    lp.print_stats(stream=out, output_unit=1e-3, stripzeros=True)
    emit(service, "lineprofile", variant, header(service, variant, "line_profiler (time in ms)") + out.getvalue())


def run_memory(service, variant):
    from memory_profiler import memory_usage
    client, headers = harness.prepare(service, variant)
    workload = harness.WORKLOADS[service]
    workload(client, headers, 1)
    n = harness.ITERATIONS[service]
    baseline_mb = memory_usage(-1, interval=0.05, timeout=0.3)[0]
    samples, retval = memory_usage((workload, (client, headers, n), {}), interval=0.02, retval=True,
                                   max_usage=False)
    peak = max(samples)
    text = (header(service, variant, "memory_profiler") +
            f"memory before workload : {baseline_mb:8.1f} MiB\n"
            f"peak during workload   : {peak:8.1f} MiB\n"
            f"increase at peak       : {peak - baseline_mb:8.1f} MiB\n"
            f"samples taken          : {len(samples)} (every 20 ms)\n")
    # line-by-line view of one memory heavy request: a deep, large page of results
    from memory_profiler import LineProfiler as MemLineProfiler
    mlp = MemLineProfiler(backend="psutil")
    for dotted in harness.HOT_FUNCTIONS[service][:1]:
        mlp.add_function(harness.hot_function(service, dotted, variant))
    mlp.enable_by_count()
    workload(client, headers, 3)
    mlp.disable_by_count()
    buf = io.StringIO()
    from memory_profiler import show_results
    show_results(mlp, stream=buf, precision=1)
    emit(service, "memory", variant, text + "\n== line-by-line memory of the main query function ==\n" + buf.getvalue())


def run_time(service, variant):
    import statistics
    runs = [harness.timed_run(service, variant) for _ in range(7)]
    text = (header(service, variant, "wall clock") +
            "\n".join(f"run {i + 1}: {r * 1000:9.1f} ms" for i, r in enumerate(runs)) +
            f"\nmedian: {statistics.median(runs) * 1000:9.1f} ms   min: {min(runs) * 1000:9.1f} ms\n")
    emit(service, "time", variant, text)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("service", choices=sorted(harness.WORKLOADS))
    ap.add_argument("tool", choices=["cpu", "line", "memory", "time", "all"])
    ap.add_argument("--variant", choices=["baseline", "current"], default="current")
    a = ap.parse_args()
    for tool, fn in (("cpu", run_cpu), ("line", run_line), ("memory", run_memory), ("time", run_time)):
        if a.tool in (tool, "all"):
            fn(a.service, a.variant)
