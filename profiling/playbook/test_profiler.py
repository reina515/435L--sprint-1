import time
import memory_profiler
import unittest
from profiler import (list_playbooks, view_playbooks, create_playbooks, add_steps, update_steps,
                      delete_playbooks)


class TestProfiler(unittest.TestCase):
    """Time limits: on average each request should take less than 100 ms."""

    def time_function(self, func):
        """Times the execution of a function."""
        start_time = time.time()
        func()  # Execute the function
        end_time = time.time()
        return end_time - start_time

    def test_list_playbooks(self):
        """Test list_playbooks (10 pages of 100 playbooks) for execution time."""
        duration = self.time_function(list_playbooks)
        print(f"list_playbooks executed in {duration:.2f} seconds.")
        self.assertLess(duration, 1, "list_playbooks should take less than 1 second.")

    def test_view_playbooks(self):
        """Test view_playbooks (50 playbooks) for execution time."""
        duration = self.time_function(view_playbooks)
        print(f"view_playbooks executed in {duration:.2f} seconds.")
        self.assertLess(duration, 5, "view_playbooks should take less than 5 seconds.")

    def test_create_playbooks(self):
        """Test create_playbooks (10 playbooks) for execution time."""
        duration = self.time_function(create_playbooks)
        print(f"create_playbooks executed in {duration:.2f} seconds.")
        self.assertLess(duration, 1, "create_playbooks should take less than 1 second.")

    def test_add_steps(self):
        """Test add_steps (10 steps, 5 assigned) for execution time."""
        duration = self.time_function(add_steps)
        print(f"add_steps executed in {duration:.2f} seconds.")
        self.assertLess(duration, 1, "add_steps should take less than 1 second.")

    def test_update_steps(self):
        """Test update_steps (10 status changes) for execution time."""
        duration = self.time_function(update_steps)
        print(f"update_steps executed in {duration:.2f} seconds.")
        self.assertLess(duration, 1, "update_steps should take less than 1 second.")

    def test_delete_playbooks(self):
        """Test delete_playbooks (5 playbooks) for execution time."""
        duration = self.time_function(delete_playbooks)
        print(f"delete_playbooks executed in {duration:.2f} seconds.")
        self.assertLess(duration, 0.5, "delete_playbooks should take less than 0.5 seconds.")

    def test_list_playbooks_memory(self):
        """Test list_playbooks and monitor memory usage."""
        mem_usage_before = memory_profiler.memory_usage()
        list_playbooks()
        mem_usage_after = memory_profiler.memory_usage()
        print(f"Memory usage before: {mem_usage_before[0]:.2f} MiB, after: {mem_usage_after[0]:.2f} MiB.")
        self.assertLess(mem_usage_after[0] - mem_usage_before[0], 10,
                        "Listing playbooks should not keep more than 10 MiB of memory.")


def main():
    unittest.main()


if __name__ == "__main__":
    main()
