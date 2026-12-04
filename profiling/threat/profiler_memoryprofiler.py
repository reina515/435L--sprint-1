"""
memory_profiler - Threat Intelligence Service (Sprint 2, same method as Lab 9)

    python -m memory_profiler profiler_memoryprofiler.py

Same as putting @profile on each function of profiler.py.
"""
from memory_profiler import profile

import profiler

profiler.list_threats = profile(profiler.list_threats)
profiler.search_threats = profile(profiler.search_threats)
profiler.view_threats = profile(profiler.view_threats)
profiler.add_threats = profile(profiler.add_threats)
profiler.add_duplicate_threats = profile(profiler.add_duplicate_threats)
profiler.update_threats = profile(profiler.update_threats)
profiler.delete_threats = profile(profiler.delete_threats)


if __name__ == "__main__":
    profiler.main()
