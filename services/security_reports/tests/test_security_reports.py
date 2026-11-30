"""Sprint II Pytest suite for Service 6: Security Reports (Mohammad Nasrallah).

Source services are simulated with ``httpx.MockTransport`` so each test controls exactly which
sources are up, slow, failing or returning bad data, without opening a network socket. The
circuit breakers use a fake clock so open -> half-open recovery is tested without sleeping.
"""
import sqlite3
import httpx
import pytest
from app import reporting, reports
from app.circuit import CLOSED, HALF_OPEN, OPEN, CircuitBreaker
from app.reporting import SourceFailure, SourceRejected, fetch_pages, tally
from app.sprint456_models import PREFIX
from services.testing_support import assert_error, bearer

URL = PREFIX + '/reports'

# What each simulated source service returns, keyed by the last path segment of its URL.
SOURCE_DATA = {
    'users': [{'id': 1, 'role': 'admin'}, {'id': 2, 'role': 'analyst'}],
    'assets': [{'id': 1, 'asset_type': 'Server', 'criticality': 'Critical'},
               {'id': 2, 'asset_type': 'Workstation', 'criticality': 'Low'}],
    'incidents': [{'id': 1, 'severity': 'High', 'status': 'Open'}, {'id': 2, 'severity': 'Low', 'status': 'Closed'}],
    'threats': [{'id': n, 'threat_type': 'Domain', 'threat_value': f'evil{n}.test', 'description': 'd',
                 'severity': 'Critical' if n % 2 else 'Low', 'source': 'feed', 'created_at': f'2026-11-{n:02d}'}
                for n in range(1, 8)],
    'logs': [{'id': 1, 'action': 'Login'}, {'id': 2, 'action': 'Login failed'}, {'id': 3, 'action': 'Login'}],
    'vulnerabilities': [{'id': 1, 'severity': 'Critical', 'status': 'Open'}],
}


class Sources:
    """Simulated upstream services. ``down`` sources refuse connections; ``status`` overrides responses."""

    def __init__(self):
        self.down, self.status, self.calls = set(), {}, []

    def handler(self, request):
        segments = request.url.path.rstrip('/').rsplit('/', 2)
        aggregate = segments[-1] == 'statistics'
        name = segments[-2] if aggregate else segments[-1]
        self.calls.append(name)
        if name in self.down:
            raise httpx.ConnectError('Connection refused', request=request)
        if name in self.status:
            return httpx.Response(self.status[name], json={'message': 'upstream says no'})
        if aggregate:  # Service 5's GET /logs/statistics
            actions = {}
            for record in SOURCE_DATA[name]:
                actions[record['action']] = actions.get(record['action'], 0) + 1
            return httpx.Response(200, json={'total': len(SOURCE_DATA[name]), 'actions': actions})
        offset = int(request.url.params.get('offset', 0))
        return httpx.Response(200, json=SOURCE_DATA[name] if offset == 0 else [])


class Clock:
    now = 0.0

    def __call__(self):
        return self.now


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def sources(monkeypatch, database, clock):
    simulated = Sources()
    monkeypatch.setattr(reporting, 'http_client', lambda: httpx.Client(transport=httpx.MockTransport(simulated.handler)))
    for name in reporting.SOURCES:  # threshold 3, 30 s recovery, controllable clock
        reporting.BREAKERS[name] = CircuitBreaker(name, failure_threshold=3, recovery_timeout=30, clock=clock)
    return simulated


@pytest.fixture
def api(make_client, sources):
    return make_client(reports.app)


def origins(report):
    return {s['name']: (s['origin'], s['circuit']) for s in report['sources']}


# ----------------------------------------------------------------------------- unit: circuit breaker state machine

def test_breaker_opens_after_consecutive_failures_only(clock):
    breaker = CircuitBreaker('s', failure_threshold=3, recovery_timeout=10, clock=clock)
    breaker.record_failure('x'); breaker.record_failure('x'); breaker.record_success()
    breaker.record_failure('x'); breaker.record_failure('x')
    assert breaker.state == CLOSED, 'a success in between resets the count'
    breaker.record_failure('timeout')
    assert breaker.state == OPEN and not breaker.allow_request()
    assert breaker.snapshot()['last_error'] == 'timeout'


def test_open_breaker_allows_one_half_open_trial_after_recovery(clock):
    breaker = CircuitBreaker('s', failure_threshold=1, recovery_timeout=10, clock=clock)
    breaker.record_failure()
    clock.now = 9.9
    assert not breaker.allow_request() and breaker.retry_after() == pytest.approx(0.1)
    clock.now = 10
    assert breaker.allow_request() and breaker.state == HALF_OPEN
    assert not breaker.allow_request(), 'only one trial call while half-open'
    breaker.record_success()
    assert breaker.state == CLOSED and breaker.allow_request()


def test_failed_trial_reopens_for_a_full_recovery_period(clock):
    breaker = CircuitBreaker('s', failure_threshold=5, recovery_timeout=10, clock=clock)
    for _ in range(5):
        breaker.record_failure()
    clock.now = 10
    assert breaker.allow_request()
    breaker.record_failure('still down')
    assert breaker.state == OPEN and breaker.retry_after() == pytest.approx(10)
    assert [t['to'] for t in breaker.snapshot()['transitions']] == [OPEN, HALF_OPEN, OPEN]


@pytest.mark.parametrize('threshold, recovery', [(0, 10), (3, 0), (3, -1)])
def test_breaker_rejects_invalid_configuration(threshold, recovery):
    with pytest.raises(ValueError):
        CircuitBreaker('s', threshold, recovery)


def test_tally_orders_keys_and_names_missing_values():
    assert tally([{'s': 'b'}, {'s': 'a'}, {'s': None}, {}], 's') == {'Unspecified': 2, 'a': 1, 'b': 1}


# ----------------------------------------------------------------------------- unit: source page collection

def client_for(handler):
    return httpx.Client(transport=httpx.MockTransport(handler))


def test_fetch_pages_follows_pagination(monkeypatch):
    monkeypatch.setattr(reporting, 'PAGE_SIZE', 2)
    data = list(range(5))
    handler = lambda request: httpx.Response(200, json=data[int(request.url.params['offset']):][:2])
    assert fetch_pages(client_for(handler), 'http://s/items', {}) == data


@pytest.mark.parametrize('response, error', [
    (httpx.Response(503), SourceFailure),          # unhealthy: counts against the breaker
    (httpx.Response(500), SourceFailure),
    (httpx.Response(403), SourceRejected),         # healthy but refused: must not trip the breaker
    (httpx.Response(200, json={'not': 'a list'}), SourceRejected),
    (httpx.Response(200, content=b'<html>'), SourceRejected),
])
def test_fetch_pages_classifies_failures(response, error):
    with pytest.raises(error):
        fetch_pages(client_for(lambda request: response), 'http://s/items', {})


def test_fetch_pages_treats_timeouts_as_failures():
    def slow(request):
        raise httpx.ReadTimeout('timed out', request=request)
    with pytest.raises(SourceFailure, match='ReadTimeout'):
        fetch_pages(client_for(slow), 'http://s/items', {})


# ----------------------------------------------------------------------------- API: reports

def test_reports_use_live_source_data(api):
    threats = api.get(URL + '/threats', headers=bearer('admin')).json()
    assert threats['total_threats'] == 7 and threats['threats_by_severity'] == {'Critical': 4, 'Low': 3}
    assert [t['id'] for t in threats['recent_threats']] == [7, 6, 5, 4, 3]
    assert origins(threats) == {'threats': ('api', CLOSED)}
    activity = api.get(URL + '/activity', headers=bearer('auditor')).json()
    assert (activity['login_attempts'], activity['failed_login_attempts']) == (3, 1)


def test_activity_report_uses_the_statistics_aggregate(api, sources):
    activity = api.get(URL + '/activity', headers=bearer('admin')).json()
    assert activity['total_activities'] == 3 and activity['most_performed_actions'][0] == {'action': 'Login', 'count': 2}
    assert sources.calls == ['logs'], 'one aggregate request replaces paging through every audit record'


def test_activity_falls_back_to_a_database_aggregate(api, sources, database):
    from app import db
    with db.connect() as conn:
        conn.executemany("INSERT INTO audit_logs(user_id,action,description,severity,related_service,created_at)"
                         " VALUES(1,?, 'd','Information','Identity','2026-11-30')", [('Login',), ('Login failed',)])
    sources.down.add('logs')
    activity = api.get(URL + '/activity', headers=bearer('admin')).json()
    assert (activity['login_attempts'], activity['failed_login_attempts']) == (2, 1)
    assert origins(activity)['logs'][0] == 'database'


def test_summary_counts_only_open_incident_states(api):
    summary = api.get(URL + '/summary', headers=bearer('admin')).json()
    assert summary | {'sources': None} == {'users': 2, 'assets': 2, 'open_incidents': 1, 'critical_threats': 4,
                                           'sources': None}


def test_401_and_403_on_reports(api):
    assert_error(api.get(URL + '/summary'), 401)
    for role in ('analyst', 'employee'):
        assert_error(api.get(URL + '/summary', headers=bearer(role)), 403)


def test_404_for_an_unknown_report(api):
    assert_error(api.get(URL + '/payroll', headers=bearer('admin')), 404, 'does not exist')


def test_500_hides_internal_details(api, monkeypatch):
    def broken(*args, **kwargs):
        raise KeyError('internal_column_name')
    monkeypatch.setattr(reports, 'tally', broken)
    body = assert_error(api.get(URL + '/incidents', headers=bearer('admin')), 500)
    assert 'internal_column_name' not in str(body)


# ----------------------------------------------------------------------------- Sprint II circuit breaker through the API

def test_unreachable_source_falls_back_until_the_breaker_opens(api, sources):
    sources.down.add('threats')
    for attempt in range(3):
        report = api.get(URL + '/threats', headers=bearer('admin')).json()
        assert origins(report)['threats'] == ('database', CLOSED if attempt < 2 else OPEN)
    calls_before = sources.calls.count('threats')
    report = api.get(URL + '/threats', headers=bearer('admin')).json()
    assert sources.calls.count('threats') == calls_before, 'an open circuit must not call the source at all'
    assert 'circuit open' in report['sources'][0]['detail']


def test_breaker_recovers_through_half_open(api, sources, clock):
    sources.down.add('threats')
    for _ in range(3):
        api.get(URL + '/threats', headers=bearer('admin'))
    sources.down.clear()                       # the service comes back ...
    assert origins(api.get(URL + '/threats', headers=bearer('admin')).json())['threats'] == ('database', OPEN)
    clock.now += 30                            # ... and the recovery period elapses
    assert origins(api.get(URL + '/threats', headers=bearer('admin')).json())['threats'] == ('api', CLOSED)


def test_source_4xx_does_not_trip_the_breaker(api, sources):
    sources.status['threats'] = 403
    for _ in range(5):
        report = api.get(URL + '/threats', headers=bearer('admin')).json()
    assert origins(report)['threats'] == ('database', CLOSED)


def test_503_when_source_is_down_and_fallback_is_disabled(api, sources, monkeypatch):
    monkeypatch.setenv('REPORT_DATABASE_FALLBACK', 'false')
    sources.down.add('vulnerabilities')
    response = api.get(URL + '/vulnerabilities', headers=bearer('admin'))
    body = assert_error(response, 503, 'vulnerabilities source is unavailable')
    assert body['dependency'] == 'vulnerabilities' and int(response.headers['Retry-After']) >= 1


def test_503_retry_after_reflects_the_open_circuit(api, sources, monkeypatch, clock):
    monkeypatch.setenv('REPORT_DATABASE_FALLBACK', 'false')
    sources.down.add('logs')
    for _ in range(3):
        api.get(URL + '/activity', headers=bearer('admin'))
    clock.now += 12
    response = api.get(URL + '/activity', headers=bearer('admin'))
    assert_error(response, 503, 'circuit open')
    assert response.headers['Retry-After'] == '18'


def test_503_when_the_fallback_database_also_fails(api, sources, monkeypatch):
    sources.down.add('assets')
    def unavailable(name):
        raise sqlite3.OperationalError('unable to open database file')
    monkeypatch.setattr(reporting, 'from_database', unavailable)
    assert_error(api.get(URL + '/assets', headers=bearer('admin')), 503, 'database fallback failed')


def test_circuits_endpoint_reports_every_source(api, sources):
    sources.down.add('incidents')
    for _ in range(3):
        api.get(URL + '/incidents', headers=bearer('admin'))
    circuits = {c['name']: c for c in api.get(URL + '/circuits', headers=bearer('auditor')).json()}
    assert set(circuits) == set(reporting.SOURCES)
    assert circuits['incidents']['state'] == OPEN and circuits['incidents']['consecutive_failures'] == 3
    assert circuits['threats']['state'] == CLOSED
    assert_error(api.get(URL + '/circuits', headers=bearer('analyst')), 403)


# ----------------------------------------------------------------------------- Sprint II rate limiting

def test_429_when_the_report_budget_is_spent(api, monkeypatch):
    monkeypatch.setattr(reports.report_budget.limiter, 'limit', 2)
    responses = [api.get(URL + '/assets', headers=bearer('admin')) for _ in range(3)]
    assert [r.status_code for r in responses] == [200, 200, 429]
    assert_error(responses[2], 429, 'report generation')
    assert api.get(URL + '/assets', headers=bearer('auditor')).status_code == 200, 'other users keep their budget'
    assert api.get(URL + '/circuits', headers=bearer('admin')).status_code == 200, 'operators can still inspect'
