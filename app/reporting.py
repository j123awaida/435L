"""Cross-service data collection for Service 6 (Mohammad Nasrallah).

Each source is read over HTTP from the owning service first, following its documented
``limit``/``offset`` pagination. If a service cannot be reached the collector falls back
to the shared database so a report is still produced, and records which path was used so
every response states where its figures came from.

The caller's own bearer token is forwarded rather than storing a service account: only
administrators and auditors can reach Service 6, and both roles already hold read
permission on every source.

Sprint II: every source call goes through a per-source circuit breaker (``app.circuit``).
While a breaker is open the HTTP call is skipped entirely and the fallback is used at once.
When no fallback is possible (``REPORT_DATABASE_FALLBACK=false``, or the database itself is
unavailable) the report fails with 503 Service Unavailable and a ``Retry-After`` header.
"""
import os
import sqlite3
from collections import Counter
import httpx
from .circuit import BreakerRegistry
from .db import connect
from .errors import ServiceUnavailable
from .sprint456_models import SourceStatus

PAGE_SIZE = 500
MAX_PAGES = 200  # Guards against a malformed upstream that never returns a short page.
TIMEOUT = float(os.getenv('REPORT_SOURCE_TIMEOUT', '5'))

BREAKERS = BreakerRegistry()


class SourceFailure(Exception):
    """The source service is unhealthy: unreachable, timed out or answering 5xx."""


class SourceRejected(Exception):
    """The source answered, but not with usable data (4xx or a malformed body)."""

# Defaults match the documented local ports and route prefixes of each owning service.
SOURCES = {
    'users': ('USERS_API_URL', 'http://127.0.0.1:8000/Hassan-Nasrallah/users'),
    'assets': ('ASSETS_API_URL', 'http://127.0.0.1:8002/Hassan-Nasrallah/assets'),
    'incidents': ('INCIDENTS_API_URL', 'http://127.0.0.1:8003/Hassan-Nasrallah/incidents'),
    'threats': ('THREATS_API_URL', 'http://127.0.0.1:8004/Mohammad-Nasrallah/threats'),
    'logs': ('LOGS_API_URL', 'http://127.0.0.1:8005/Mohammad-Nasrallah/logs'),
    'vulnerabilities': ('VULNERABILITIES_API_URL', 'http://127.0.0.1:8007/Joseph-Awaida/vulnerabilities'),
}

# Fallback queries mirror the field names and visibility rules of the corresponding APIs.
# Deleted accounts are excluded because Hassan's user APIs no longer return them.
FALLBACKS = {
    'users': 'SELECT id, full_name, username, role, account_status FROM users'
             ' WHERE id NOT IN (SELECT user_id FROM deleted_users) ORDER BY id',
    'assets': 'SELECT a.id, a.name, p.asset_type, p.criticality FROM assets a'
              ' LEFT JOIN asset_profiles p ON p.asset_id = a.id ORDER BY a.id',
    'incidents': 'SELECT id, severity, status FROM incidents ORDER BY id',
    'threats': 'SELECT id, threat_type, threat_value, description, severity, source, created_at FROM threats ORDER BY id',
    'logs': 'SELECT id, user_id, action, description, severity, related_service, created_at FROM audit_logs ORDER BY id',
    'vulnerabilities': 'SELECT id, severity, status FROM vulnerabilities ORDER BY id',
}


def base_url(name):
    variable, default = SOURCES[name]
    return os.getenv(variable, default).rstrip('/')


def http_client():
    """Overridden in tests to route these base URLs at in-process ASGI applications."""
    return httpx.Client(timeout=TIMEOUT)


def fallback_enabled():
    return os.getenv('REPORT_DATABASE_FALLBACK', 'true').lower() not in ('0', 'false', 'no')


def from_database(name):
    with connect() as db:
        return [dict(row) for row in db.execute(FALLBACKS[name])]


def fetch_pages(client, url, headers):
    records = []
    for page in range(MAX_PAGES):
        try:
            response = client.get(url, params={'limit': PAGE_SIZE, 'offset': page * PAGE_SIZE}, headers=headers)
        except httpx.HTTPError as error:
            raise SourceFailure(f'{type(error).__name__}: {error}'.strip(': ')) from error
        if response.status_code >= 500:
            raise SourceFailure(f'HTTP {response.status_code}')
        if response.status_code != 200:
            raise SourceRejected(f'HTTP {response.status_code}')
        try:
            batch = response.json()
        except ValueError as error:
            raise SourceRejected('Response was not JSON') from error
        if not isinstance(batch, list):
            raise SourceRejected('Expected a JSON array')
        records.extend(batch)
        if len(batch) < PAGE_SIZE:
            return records
    raise SourceRejected('Pagination did not terminate')


def fetch_object(client, url, headers):
    """Fetch one JSON object (an aggregate such as /logs/statistics) with the same failure rules."""
    try:
        response = client.get(url, headers=headers)
    except httpx.HTTPError as error:
        raise SourceFailure(f'{type(error).__name__}: {error}'.strip(': ')) from error
    if response.status_code >= 500:
        raise SourceFailure(f'HTTP {response.status_code}')
    if response.status_code != 200:
        raise SourceRejected(f'HTTP {response.status_code}')
    try:
        body = response.json()
    except ValueError as error:
        raise SourceRejected('Response was not JSON') from error
    if not isinstance(body, dict):
        raise SourceRejected('Expected a JSON object')
    return body


def log_statistics_from_database():
    with connect() as db:
        rows = db.execute('SELECT action, COUNT(*) AS count FROM audit_logs GROUP BY action').fetchall()
    return {'total': sum(row['count'] for row in rows), 'actions': {row['action']: row['count'] for row in rows}}


def degrade(name, url, reason, breaker, fallback):
    """Serve one source from the shared database, or fail the report with 503."""
    retry_after = max(1, round(breaker.retry_after()) or 1)
    if not fallback_enabled():
        raise ServiceUnavailable(f'The {name} source is unavailable ({reason}) and the database fallback is disabled',
                                 retry_after=retry_after, dependency=name)
    try:
        data = fallback()
    except sqlite3.OperationalError as error:
        raise ServiceUnavailable(f'The {name} source is unavailable ({reason}) and the database fallback failed',
                                 retry_after=retry_after, dependency=name) from error
    return data, SourceStatus(name=name, origin='database', circuit=breaker.state,
                              detail=f'{url} unavailable ({reason}); read from the shared database')


def guarded(name, url, authorization, fetch, fallback):
    """Call one source through its circuit breaker; ``name`` selects the breaker (one per service)."""
    breaker = BREAKERS[name]
    if not breaker.allow_request():
        return degrade(name, url, f'circuit {breaker.state}, next trial in {breaker.retry_after():.0f}s', breaker,
                       fallback)
    headers = {'Authorization': authorization} if authorization else {}
    client = http_client()
    try:
        data = fetch(client, url, headers)
    except SourceFailure as error:
        breaker.record_failure(str(error))
        return degrade(name, url, str(error), breaker, fallback)
    except SourceRejected as error:
        # The service is up (it answered), so this must not trip the breaker.
        breaker.record_success()
        return degrade(name, url, str(error), breaker, fallback)
    finally:
        client.close()
    breaker.record_success()
    return data, SourceStatus(name=name, origin='api', circuit=breaker.state, detail=url)


def collect(name, authorization):
    """Return ``(records, SourceStatus)`` for one source, honouring its circuit breaker."""
    return guarded(name, base_url(name), authorization, fetch_pages, lambda: from_database(name))


def collect_log_statistics(authorization):
    """Sprint II optimization: Service 5 aggregates audit activity; only the counts cross the network."""
    return guarded('logs', base_url('logs') + '/statistics', authorization, fetch_object,
                   log_statistics_from_database)


class Collection:
    """Lazily collects each requested source at most once per report request."""

    def __init__(self, authorization):
        self.authorization = authorization
        self.records = {}
        self.sources = {}

    def get(self, name):
        if name not in self.records:
            self.records[name], self.sources[name] = collect(name, self.authorization)
        return self.records[name]

    def log_statistics(self):
        if 'log_statistics' not in self.records:
            self.records['log_statistics'], self.sources['logs'] = collect_log_statistics(self.authorization)
        return self.records['log_statistics']

    def status(self):
        return [self.sources[name] for name in sorted(self.sources)]


def tally(records, field, default='Unspecified'):
    """Count records by one field, returning a deterministic ordering."""
    counts = Counter(record.get(field) or default for record in records)
    return dict(sorted(counts.items()))
