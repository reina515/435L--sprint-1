"""
memory_profiler - Security Playbook and Response Automation Service (Sprint 2, same method as Lab 9)

    python -m memory_profiler profiler_memoryprofiler.py

Same as putting @profile on each function of profiler.py.
"""
from memory_profiler import profile

import profiler

profiler.list_playbooks = profile(profiler.list_playbooks)
profiler.view_playbooks = profile(profiler.view_playbooks)
profiler.create_playbooks = profile(profiler.create_playbooks)
profiler.add_steps = profile(profiler.add_steps)
profiler.update_steps = profile(profiler.update_steps)
profiler.delete_playbooks = profile(profiler.delete_playbooks)


if __name__ == "__main__":
    profiler.main()
