"""
Sprint 2 - part 4: profiling, done the same way as Lab 9.
Author: Hayam Itani

One folder per service (incident/, threat/, playbook/), each with the Lab 9 files:
    profiler.py                  the service operations + main()   python -m cProfile -s time profiler.py
    profiler_lineprofiler.py     line_profiler                     python profiler_lineprofiler.py
    profiler_memoryprofiler.py   memory_profiler                   python -m memory_profiler profiler_memoryprofiler.py
    test_profiler.py             timing + memory tests             python -m coverage run -m unittest discover
                                                                   python -m coverage report -m
                                                                   python -m coverage html
setup_service.py prepares the temporary database with synthetic data and the fake dependent services.
"""
