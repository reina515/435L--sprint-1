import time
import memory_profiler
import unittest
from profiler import (list_incidents, view_incidents, report_incidents, assign_incidents,
                      update_statuses, add_notes)


class TestProfiler(unittest.TestCase):
    """Time limits: on average each request should take less than 100 ms."""

    def time_function(self, func):
        """Times the execution of a function."""
        start_time = time.time()
        func()  # Execute the function
        end_time = time.time()
        return end_time - start_time

    def test_list_incidents(self):
        """Test list_incidents (10 pages of 100 incidents) for execution time."""
        duration = self.time_function(list_incidents)
        print(f"list_incidents executed in {duration:.2f} seconds.")
        self.assertLess(duration, 1, "list_incidents should take less than 1 second.")

    def test_view_incidents(self):
        """Test view_incidents (50 incidents) for execution time."""
        duration = self.time_function(view_incidents)
        print(f"view_incidents executed in {duration:.2f} seconds.")
        self.assertLess(duration, 5, "view_incidents should take less than 5 seconds.")

    def test_report_incidents(self):
        """Test report_incidents (10 incidents, 5 Critical) for execution time."""
        duration = self.time_function(report_incidents)
        print(f"report_incidents executed in {duration:.2f} seconds.")
        self.assertLess(duration, 1, "report_incidents should take less than 1 second.")

    def test_assign_incidents(self):
        """Test assign_incidents (10 incidents) for execution time."""
        duration = self.time_function(assign_incidents)
        print(f"assign_incidents executed in {duration:.2f} seconds.")
        self.assertLess(duration, 1, "assign_incidents should take less than 1 second.")

    def test_update_statuses(self):
        """Test update_statuses (10 incidents) for execution time."""
        duration = self.time_function(update_statuses)
        print(f"update_statuses executed in {duration:.2f} seconds.")
        self.assertLess(duration, 1, "update_statuses should take less than 1 second.")

    def test_add_notes(self):
        """Test add_notes (10 notes) for execution time."""
        duration = self.time_function(add_notes)
        print(f"add_notes executed in {duration:.2f} seconds.")
        self.assertLess(duration, 1, "add_notes should take less than 1 second.")

    def test_list_incidents_memory(self):
        """Test list_incidents and monitor memory usage."""
        mem_usage_before = memory_profiler.memory_usage()
        list_incidents()
        mem_usage_after = memory_profiler.memory_usage()
        print(f"Memory usage before: {mem_usage_before[0]:.2f} MiB, after: {mem_usage_after[0]:.2f} MiB.")
        self.assertLess(mem_usage_after[0] - mem_usage_before[0], 10,
                        "Listing incidents should not keep more than 10 MiB of memory.")


def main():
    unittest.main()


if __name__ == "__main__":
    main()
