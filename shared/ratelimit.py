# rate limiting for the expensive endpoints (reports and search).
# it is a sliding window kept in memory, one counter for each (scope, user).
# the limit comes from .env, for example RATE_LIMIT_REPORTS=10/60 means 10 requests every 60 seconds
# and RATE_LIMIT_ENABLED=false turns the whole thing off (the tests do that)
import math
import os
import threading
import time
from collections import defaultdict, deque
from functools import wraps

from flask import g, request

from shared.errors import RateLimitExceeded

# used when there is nothing in .env for that scope
DEFAULTS = {"reports": "10/60", "search": "30/60"}


class SlidingWindowLimiter:
    def __init__(self, clock=time.monotonic):
        self._clock = clock
        self._hits = defaultdict(deque)
        self._lock = threading.Lock()

    # records the request if allowed. returns (allowed, remaining, retry_after_seconds)
    def hit(self, key, limit, window):
        now = self._clock()  # the clock is a parameter so the tests can fake the time
        with self._lock:
            hits = self._hits[key]
            # throw away the requests that are older than the window
            while hits and now - hits[0] >= window:
                hits.popleft()
            # too many requests, the retry time is when the oldest one leaves the window
            if len(hits) >= limit:
                return False, 0, max(1, math.ceil(window - (now - hits[0])))
            hits.append(now)
            return True, limit - len(hits), 0

    def reset(self):
        with self._lock:
            self._hits.clear()


limiter = SlidingWindowLimiter()


def enabled():
    return os.getenv("RATE_LIMIT_ENABLED", "true").strip().lower() in ("1", "true", "yes", "on")


# reads "count/seconds" for a scope from the environment
def get_limit(scope):
    raw = os.getenv(f"RATE_LIMIT_{scope.upper()}", DEFAULTS.get(scope, "30/60"))
    count, window = raw.split("/")
    return int(count), int(window)


# decorator, put it under @require_permission so the user is known and unauthenticated calls get 401 first
def rate_limit(scope):
    def decorator(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            if not enabled():
                return view(*args, **kwargs)
            limit, window = get_limit(scope)
            # logged in users are counted by id, anyone else by ip
            user = g.get("current_user")
            who = f"user:{user['user_id']}" if user else f"ip:{request.remote_addr}"
            allowed, remaining, retry_after = limiter.hit(f"{scope}:{who}", limit, window)
            # these headers get added to the response later in hardening.py
            g.rate_headers = {"X-RateLimit-Limit": str(limit), "X-RateLimit-Remaining": str(remaining),
                              "X-RateLimit-Window": str(window)}
            if not allowed:
                raise RateLimitExceeded(scope, limit, window, retry_after)
            return view(*args, **kwargs)
        return wrapper
    return decorator
