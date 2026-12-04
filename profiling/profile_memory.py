import sys

from workload import WORKLOADS, setup

if "profile" not in dir(__builtins__):
    # does nothing when the file is not run with memory_profiler
    def profile(func):
        return func


# runs the workload of one service so memory_profiler can measure it
@profile
def run(service, iterations):
    setup()
    WORKLOADS[service](iterations)


if __name__ == "__main__":
    svc = sys.argv[1] if len(sys.argv) > 1 else "users"
    iters = int(sys.argv[2]) if len(sys.argv) > 2 else 200
    if svc not in WORKLOADS:
        print(f"unknown service '{svc}'. choose: {', '.join(WORKLOADS)}")
        sys.exit(1)
    run(svc, iters)
