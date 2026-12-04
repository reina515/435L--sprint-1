"""
line_profiler - Security Playbook and Response Automation Service (Sprint 2, same method as Lab 9)

    python profiler_lineprofiler.py
"""
from line_profiler import LineProfiler

from profiler import main
from playbook_service import routes
from playbook_service.repository import PlaybookRepository


def profile_main():
    profiler = LineProfiler()
    profiler.add_function(PlaybookRepository.list)
    profiler.add_function(PlaybookRepository.get_by_id)
    profiler.add_function(PlaybookRepository.get_actions)
    profiler.add_function(routes.add_response_action.__wrapped__)   # routes without their permission check
    profiler.add_function(routes.update_action_status.__wrapped__)
    profiler.runcall(main)
    profiler.print_stats()


if __name__ == "__main__":
    profile_main()
