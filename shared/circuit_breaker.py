# circuit breaker, used when one service calls another one.
# CLOSED    = everything is normal, we just count the failures in a row
# OPEN      = too many failures, so we stop calling and fail right away. this way every request does
#             not have to wait for a timeout while the other service is down
# HALF_OPEN = after the recovery time we let one request through to test. if it works the circuit
#             closes again, if it fails it opens again for another recovery time
import logging
import os
import threading
import time

log = logging.getLogger("circuit_breaker")

CLOSED, OPEN, HALF_OPEN = "CLOSED", "OPEN", "HALF_OPEN"

# every breaker registers itself here so /ready and /circuit can show their state
registry = {}


class CircuitOpenError(Exception):
    # raised instead of calling the dependency while the circuit is open
    def __init__(self, name, retry_after):
        super().__init__(f"Circuit '{name}' is open")
        self.name = name
        self.retry_after = retry_after


class CircuitBreaker:
    def __init__(self, name, failure_threshold=None, recovery_timeout=None,
                 failure_exceptions=(Exception,), clock=time.monotonic):
        self.name = name
        # configurable from .env so the demo can use small numbers
        self.failure_threshold = int(failure_threshold or os.getenv("CB_FAILURE_THRESHOLD", "3"))
        self.recovery_timeout = float(recovery_timeout or os.getenv("CB_RECOVERY_SECONDS", "10"))
        self.failure_exceptions = failure_exceptions
        self._clock = clock
        self._lock = threading.Lock()
        self._state = CLOSED
        self._failures = 0
        self._opened_at = None
        self._trial_in_progress = False
        self.total_calls = self.total_failures = self.total_rejected = 0
        registry[name] = self

    # the state, moving OPEN to HALF_OPEN once the recovery time has passed
    @property
    def state(self):
        with self._lock:
            return self._current_state()

    def _current_state(self):
        if self._state == OPEN and self._clock() - self._opened_at >= self.recovery_timeout:
            self._state = HALF_OPEN
            self._trial_in_progress = False
            log.warning("Circuit '%s' OPEN -> HALF_OPEN", self.name)
        return self._state

    def _open(self):
        self._state, self._opened_at, self._trial_in_progress = OPEN, self._clock(), False
        log.warning("Circuit '%s' -> OPEN after %s failure(s)", self.name, self._failures)

    # every call to the other service goes through here
    def call(self, func, *args, **kwargs):
        with self._lock:
            state = self._current_state()
            # open, or half open but another request is already doing the test call
            if state == OPEN or (state == HALF_OPEN and self._trial_in_progress):
                self.total_rejected += 1
                remaining = max(0.0, self.recovery_timeout - (self._clock() - (self._opened_at or 0)))
                raise CircuitOpenError(self.name, round(remaining, 1))
            if state == HALF_OPEN:
                self._trial_in_progress = True
            self.total_calls += 1
        try:
            result = func(*args, **kwargs)
        except self.failure_exceptions:
            self._record_failure()
            raise
        self._record_success()
        return result

    # a failed call: count it and open the circuit if we reached the threshold (or the test call failed)
    def _record_failure(self):
        with self._lock:
            self.total_failures += 1
            self._failures += 1
            if self._state == HALF_OPEN or self._failures >= self.failure_threshold:
                self._open()

    # a good call closes the circuit and resets the counter
    def _record_success(self):
        with self._lock:
            if self._state == HALF_OPEN:
                log.warning("Circuit '%s' HALF_OPEN -> CLOSED (recovered)", self.name)
            self._state, self._failures, self._trial_in_progress = CLOSED, 0, False

    # only used by the tests to start every test with a closed circuit
    def reset(self):
        with self._lock:
            self._state, self._failures, self._opened_at, self._trial_in_progress = CLOSED, 0, None, False

    # what /circuit and /ready show
    def snapshot(self):
        with self._lock:
            state = self._current_state()
            retry = None
            if state == OPEN:
                retry = round(max(0.0, self.recovery_timeout - (self._clock() - self._opened_at)), 1)
            return {"name": self.name, "state": state, "consecutive_failures": self._failures,
                    "failure_threshold": self.failure_threshold,
                    "recovery_timeout_seconds": self.recovery_timeout, "retry_after_seconds": retry,
                    "total_calls": self.total_calls, "total_failures": self.total_failures,
                    "total_rejected": self.total_rejected}
