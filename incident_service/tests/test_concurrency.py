"""
Unit tests - shared/concurrency.py, used by the incident and threat alerts (Sprint 2 optimisation).
Owner: Hayam Itani (Sprint 2)
"""
import threading

import pytest

from shared.concurrency import run_concurrently


def test_results_come_back_in_the_same_order_as_the_items():
    assert run_concurrently(lambda n: n * n, [3, 1, 2]) == [9, 1, 4]


def test_no_items_means_no_calls():
    assert run_concurrently(lambda n: 1 / 0, []) == []


def test_the_calls_really_run_at_the_same_time():
    all_started = threading.Barrier(3, timeout=5)   # times out if the calls run one after another
    assert run_concurrently(lambda n: all_started.wait() is not None and n, [1, 2, 3]) == [1, 2, 3]


def test_an_error_in_one_call_is_raised_like_in_a_for_loop():
    def fail_on_two(n):
        if n == 2:
            raise ValueError("call 2 failed")
        return n

    with pytest.raises(ValueError, match="call 2 failed"):
        run_concurrently(fail_on_two, [1, 2, 3])
