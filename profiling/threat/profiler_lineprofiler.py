"""
line_profiler - Threat Intelligence Service (Sprint 2, same method as Lab 9)

    python profiler_lineprofiler.py
"""
from line_profiler import LineProfiler

from profiler import main
from threat_service import routes
from threat_service.repository import ThreatRepository


def profile_main():
    profiler = LineProfiler()
    profiler.add_function(ThreatRepository.search)
    profiler.add_function(ThreatRepository.find_by_type_and_value)
    profiler.add_function(ThreatRepository.get_by_id)
    profiler.add_function(routes.create_threat.__wrapped__)   # the route without its permission check
    profiler.runcall(main)
    profiler.print_stats()


if __name__ == "__main__":
    profile_main()
