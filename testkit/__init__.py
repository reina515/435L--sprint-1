"""
Sprint 2 test kit: a controlled test configuration for the pytest suites.

Why it exists
  * shared/config.py reads .env (real secrets) and database/security.db (demonstration data) at import
    time. The automated tests must never touch either, so ``environment.configure()`` replaces every
    setting with a test-only value BEFORE anything from ``shared`` is imported.
  * The services call each other over HTTP (Users, Audit Logging, Notifications). ``fakes.FakeServices``
    stands in for those services so a test suite runs on its own and can switch a dependency "off" to
    test the 503 paths.

Usage in a service's tests/conftest.py:
    from testkit import environment
    environment.configure()                 # must be the first thing the conftest does
    from testkit.fixtures import *          # noqa: F401,F403  (database, services, client, auth ...)

Author: Hayam Itani (Sprint 2). Generic on purpose, so any service of the project can reuse it.
"""
