import cProfile
import os
import pstats
import sys

from workload import WORKLOADS, setup

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "output")


# runs the workload of one service with cProfile and prints the slowest functions
def main():
    service = sys.argv[1] if len(sys.argv) > 1 else "users"
    iterations = int(sys.argv[2]) if len(sys.argv) > 2 else 200
    if service not in WORKLOADS:
        print(f"unknown service '{service}'. choose one of: {', '.join(WORKLOADS)}")
        sys.exit(1)

    setup()
    os.makedirs(OUT, exist_ok=True)
    out_file = os.path.join(OUT, f"{service}_cpu.prof")

    profiler = cProfile.Profile()
    profiler.enable()
    WORKLOADS[service](iterations)
    profiler.disable()
    profiler.dump_stats(out_file)

    print(f"\n=== cProfile: {service} service, {iterations} iterations ===")
    stats = pstats.Stats(profiler).strip_dirs().sort_stats("cumulative")
    stats.print_stats(20)
    print(f"Saved {out_file}  (open with:  python -m pstats {out_file}  or  snakeviz {out_file})")


if __name__ == "__main__":
    main()
