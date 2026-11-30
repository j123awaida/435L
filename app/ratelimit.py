"""Sprint II enhancement: rate limiting and throttling (Mohammad Nasrallah).

Protected endpoints and why:

* Service 6 report generation – each report fans out to up to six services and walks every
  page of their data, so it is the most resource-intensive operation in Services 4–6.
* Service 5 log ingestion (``POST /logs``) – a misbehaving or compromised integrating service
  could otherwise flood the immutable audit table.
* Service 5 log search – substring filters scan the audit table.

Each limit is a sliding window of ``N`` requests per ``S`` seconds per authenticated user,
configured with an environment variable in the form ``N/S`` (for example ``REPORT_RATE_LIMIT=10/60``).
Keys are user ids, not IP addresses, because every protected route is authenticated and several
users may share one address behind a proxy. Rejected requests receive **429 Too Many Requests**
with ``Retry-After``; every response carries ``X-RateLimit-Limit``, ``X-RateLimit-Remaining``
and ``X-RateLimit-Reset``.

Limitation: counters live in process memory, so each instance enforces its own budget. A shared
store such as Redis would be needed to enforce one budget across horizontally scaled replicas.
"""
import logging
import math
import os
import threading
import time
from collections import deque
from dataclasses import dataclass
from fastapi import Depends, HTTPException, Request, Response

logger = logging.getLogger('security.ratelimit')


def parse_limit(text):
    """Parse ``'N/S'`` into ``(N, S)``; reject anything that is not two positive numbers."""
    try:
        count, seconds = text.split('/')
        count, seconds = int(count), float(seconds)
    except (AttributeError, ValueError):
        raise ValueError(f'Rate limit must look like "10/60", got {text!r}')
    if count < 1 or seconds <= 0:
        raise ValueError(f'Rate limit must be positive, got {text!r}')
    return count, seconds


@dataclass(frozen=True)
class Decision:
    allowed: bool
    limit: int
    remaining: int
    reset_after: float

    def headers(self):
        return {'X-RateLimit-Limit': str(self.limit), 'X-RateLimit-Remaining': str(self.remaining),
                'X-RateLimit-Reset': str(math.ceil(self.reset_after))}


class SlidingWindowLimiter:
    """Allows at most ``limit`` hits per key in any rolling ``window`` seconds."""

    def __init__(self, name, limit, window, clock=time.monotonic):
        self.name, self.limit, self.window, self.clock = name, limit, window, clock
        self._hits = {}
        self._lock = threading.Lock()

    def hit(self, key):
        now = self.clock()
        with self._lock:
            hits = self._hits.setdefault(key, deque())
            while hits and hits[0] <= now - self.window:
                hits.popleft()
            if len(hits) >= self.limit:
                return Decision(False, self.limit, 0, hits[0] + self.window - now)
            hits.append(now)
            return Decision(True, self.limit, self.limit - len(hits), hits[0] + self.window - now)

    def reset(self):
        with self._lock:
            self._hits.clear()


LIMITERS = {}


def limiter_from_env(name, variable, default):
    limit, window = parse_limit(os.getenv(variable, default))
    limiter = LIMITERS[name] = SlidingWindowLimiter(name, limit, window)
    return limiter


def reset_all():
    for limiter in LIMITERS.values():
        limiter.reset()


def rate_limited(name, variable, default, authorize):
    """FastAPI dependency: authorize the caller, then charge one request to their budget.

    Authorization runs first, so unauthenticated (401) and forbidden (403) requests are
    rejected before they can consume anyone's budget.
    """
    limiter = limiter_from_env(name, variable, default)

    def check(request: Request, response: Response, user=Depends(authorize)):
        decision = limiter.hit(f'user:{user["id"]}')
        if not decision.allowed:
            logger.warning('rate limit %s exceeded by user %s on %s %s', name, user['id'], request.method,
                           request.url.path)
            raise HTTPException(429, f'Rate limit exceeded: {limiter.limit} requests per {limiter.window:g} seconds '
                                     f'for {name}. Retry after {math.ceil(decision.reset_after)} seconds.',
                                headers=decision.headers() | {'Retry-After': str(math.ceil(decision.reset_after))})
        response.headers.update(decision.headers())
        return user

    check.limiter = limiter
    return check
