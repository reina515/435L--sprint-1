"""
Run independent service-to-service calls at the same time (Sprint 2 optimisation).
Implemented by: Hayam Itani

Profiling showed that alerting many users is slow because each notification is a network call
to the Notification service and the calls were made one after another, so the waiting time adds
up (12 analysts x one round trip each). The calls do not depend on each other, so they can wait
at the same time in a small pool of threads.

Only use this for calls that do not touch Flask's request context (``g``, ``request``):
``shared/service_client.py`` only uses its arguments and the settings, so notify() is safe.

Setting (optional, in .env): MAX_PARALLEL_CALLS, how many calls may run at once (default 8).
"""
import os
from concurrent.futures import ThreadPoolExecutor

import shared.config  # noqa: F401  (loads .env before the setting below is read)

MAX_PARALLEL_CALLS = max(1, int(os.getenv("MAX_PARALLEL_CALLS", "8")))


def run_concurrently(function, items, max_workers=MAX_PARALLEL_CALLS):
    """Call ``function(item)`` for every item, several at a time, and wait until all are done.

    With zero or one item no thread is started. If a call raises, the exception is raised here,
    the same as when the calls were made one by one in a for loop.

    :param function: the call to make for each item, e.g. sending one notification
    :type function: callable
    :param items: the values to call it with, e.g. the users to alert
    :type items: iterable
    :param max_workers: most calls running at the same time, defaults to MAX_PARALLEL_CALLS
    :type max_workers: int, optional
    :return: the results, in the same order as items
    :rtype: list
    """
    items = list(items)
    if len(items) <= 1:
        return [function(item) for item in items]
    with ThreadPoolExecutor(max_workers=min(max_workers, len(items))) as pool:
        return list(pool.map(function, items))
