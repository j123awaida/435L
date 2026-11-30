"""Sprint II enhancement: circuit breaker for Service 6's source calls (Mohammad Nasrallah).

Service 6 builds every report by calling up to six other services. Without a breaker, a
service that is down costs every report request a full connection timeout per page. With it:

* **closed** – calls pass through. Consecutive failures (connection errors, timeouts, 5xx) are
  counted; ``CIRCUIT_FAILURE_THRESHOLD`` of them in a row open the circuit.
* **open** – calls are not attempted at all. The report immediately uses the fallback (the
  shared database), or answers 503 when no fallback is possible. After
  ``CIRCUIT_RECOVERY_SECONDS`` the next request is let through as a trial.
* **half_open** – exactly one trial call is in flight; concurrent requests keep using the
  fallback. Success closes the circuit, failure re-opens it for another recovery period.

One breaker exists per source service. State is in process memory, which is correct for a
breaker (each instance judges its own network path) but means replicas learn independently.
"""
import os
import threading
import time

CLOSED, OPEN, HALF_OPEN = 'closed', 'open', 'half_open'


class CircuitBreaker:
    def __init__(self, name, failure_threshold=3, recovery_timeout=30.0, clock=time.monotonic):
        if failure_threshold < 1 or recovery_timeout <= 0:
            raise ValueError('failure_threshold must be >= 1 and recovery_timeout > 0')
        self.name, self.failure_threshold, self.recovery_timeout, self.clock = name, failure_threshold, recovery_timeout, clock
        self._lock = threading.Lock()
        self.state = CLOSED
        self.failures = 0
        self.opened_at = None
        self.trial_in_flight = False
        self.last_error = None
        self.transitions = []

    def _move(self, state):
        if state != self.state:
            self.transitions.append({'from': self.state, 'to': state, 'at': time.time()})
            del self.transitions[:-20]  # Keep a short, bounded history for the status endpoint.
            self.state = state

    def allow_request(self):
        """Return True when the caller may attempt the real call now."""
        with self._lock:
            if self.state == CLOSED:
                return True
            if self.state == OPEN and self.clock() - self.opened_at >= self.recovery_timeout:
                self._move(HALF_OPEN)
            if self.state == HALF_OPEN and not self.trial_in_flight:
                self.trial_in_flight = True
                return True
            return False

    def record_success(self):
        with self._lock:
            self.failures = 0
            self.trial_in_flight = False
            self.opened_at = None
            self._move(CLOSED)

    def record_failure(self, reason=None):
        with self._lock:
            self.last_error = reason
            self.trial_in_flight = False
            self.failures += 1
            if self.state == HALF_OPEN or self.failures >= self.failure_threshold:
                self.opened_at = self.clock()
                self._move(OPEN)

    def retry_after(self):
        with self._lock:
            if self.state != OPEN:
                return 0.0
            return max(0.0, self.recovery_timeout - (self.clock() - self.opened_at))

    def reset(self):
        with self._lock:
            self.state, self.failures, self.opened_at, self.trial_in_flight, self.last_error = CLOSED, 0, None, False, None
            self.transitions.clear()

    def snapshot(self):
        retry = self.retry_after()
        with self._lock:
            return {'name': self.name, 'state': self.state, 'consecutive_failures': self.failures,
                    'failure_threshold': self.failure_threshold, 'recovery_timeout_seconds': self.recovery_timeout,
                    'retry_after_seconds': round(retry, 1), 'last_error': self.last_error,
                    'transitions': list(self.transitions)}


def breaker_settings():
    return int(os.getenv('CIRCUIT_FAILURE_THRESHOLD', '3')), float(os.getenv('CIRCUIT_RECOVERY_SECONDS', '30'))


class BreakerRegistry(dict):
    """Lazily creates one breaker per source using the configured thresholds."""

    def __missing__(self, name):
        threshold, recovery = breaker_settings()
        breaker = self[name] = CircuitBreaker(name, threshold, recovery)
        return breaker

    def reset(self):
        self.clear()
