"""
line_profiler - Incident Management Service (Sprint 2, same method as Lab 9)

    python profiler_lineprofiler.py
"""
from line_profiler import LineProfiler

from profiler import main
from incident_service import routes
from incident_service.repository import IncidentRepository


def profile_main():
    profiler = LineProfiler()
    profiler.add_function(IncidentRepository.list)
    profiler.add_function(IncidentRepository.get_by_id)
    profiler.add_function(IncidentRepository.get_notes)
    profiler.add_function(routes.create_incident.__wrapped__)   # the route without its permission check
    profiler.runcall(main)
    profiler.print_stats()


if __name__ == "__main__":
    profile_main()
