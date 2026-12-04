"""
memory_profiler - Incident Management Service (Sprint 2, same method as Lab 9)

    python -m memory_profiler profiler_memoryprofiler.py

Same as putting @profile on each function of profiler.py.
"""
from memory_profiler import profile

import profiler

profiler.list_incidents = profile(profiler.list_incidents)
profiler.view_incidents = profile(profiler.view_incidents)
profiler.report_incidents = profile(profiler.report_incidents)
profiler.assign_incidents = profile(profiler.assign_incidents)
profiler.update_statuses = profile(profiler.update_statuses)
profiler.add_notes = profile(profiler.add_notes)


if __name__ == "__main__":
    profiler.main()
