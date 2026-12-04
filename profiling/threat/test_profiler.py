import time
import memory_profiler
import unittest
from profiler import (list_threats, search_threats, view_threats, add_threats, add_duplicate_threats,
                      update_threats, delete_threats)


class TestProfiler(unittest.TestCase):
    """Time limits: on average each request should take less than 100 ms."""

    def time_function(self, func):
        """Times the execution of a function."""
        start_time = time.time()
        func()  # Execute the function
        end_time = time.time()
        return end_time - start_time

    def test_list_threats(self):
        """Test list_threats (10 pages of 100 indicators) for execution time."""
        duration = self.time_function(list_threats)
        print(f"list_threats executed in {duration:.2f} seconds.")
        self.assertLess(duration, 1, "list_threats should take less than 1 second.")

    def test_search_threats(self):
        """Test search_threats (20 searches) for execution time."""
        duration = self.time_function(search_threats)
        print(f"search_threats executed in {duration:.2f} seconds.")
        self.assertLess(duration, 2, "search_threats should take less than 2 seconds.")

    def test_view_threats(self):
        """Test view_threats (50 indicators) for execution time."""
        duration = self.time_function(view_threats)
        print(f"view_threats executed in {duration:.2f} seconds.")
        self.assertLess(duration, 5, "view_threats should take less than 5 seconds.")

    def test_add_threats(self):
        """Test add_threats (10 High/Critical indicators, each alerting the analysts) for execution time."""
        duration = self.time_function(add_threats)
        print(f"add_threats executed in {duration:.2f} seconds.")
        self.assertLess(duration, 1, "add_threats should take less than 1 second.")

    def test_add_duplicate_threats(self):
        """Test add_duplicate_threats (5 duplicates, 409) for execution time."""
        duration = self.time_function(add_duplicate_threats)
        print(f"add_duplicate_threats executed in {duration:.2f} seconds.")
        self.assertLess(duration, 0.5, "add_duplicate_threats should take less than 0.5 seconds.")

    def test_update_threats(self):
        """Test update_threats (10 indicators) for execution time."""
        duration = self.time_function(update_threats)
        print(f"update_threats executed in {duration:.2f} seconds.")
        self.assertLess(duration, 1, "update_threats should take less than 1 second.")

    def test_delete_threats(self):
        """Test delete_threats (5 indicators) for execution time."""
        duration = self.time_function(delete_threats)
        print(f"delete_threats executed in {duration:.2f} seconds.")
        self.assertLess(duration, 0.5, "delete_threats should take less than 0.5 seconds.")

    def test_search_threats_memory(self):
        """Test search_threats and monitor memory usage."""
        mem_usage_before = memory_profiler.memory_usage()
        search_threats()
        mem_usage_after = memory_profiler.memory_usage()
        print(f"Memory usage before: {mem_usage_before[0]:.2f} MiB, after: {mem_usage_after[0]:.2f} MiB.")
        self.assertLess(mem_usage_after[0] - mem_usage_before[0], 10,
                        "Searching indicators should not keep more than 10 MiB of memory.")


def main():
    unittest.main()


if __name__ == "__main__":
    main()
