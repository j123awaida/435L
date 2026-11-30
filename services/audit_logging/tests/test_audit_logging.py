"""Sprint II Pytest suite for Service 5: Security Audit Logging (Mohammad Nasrallah).

Covers the log model rules, idempotent ingestion, immutability enforced by the database,
date-range boundaries, the Sprint II rate limiter (unit and API level), every Sprint II status
code and the query plans of the new audit-log indexes.
"""
import sqlite3
import pytest
from pydantic import ValidationError
from app import db, logs, ratelimit
from app.ratelimit import SlidingWindowLimiter, parse_limit
from app.sprint456_models import PREFIX, LogCreate
from services.testing_support import assert_error, bearer, query_plan

URL = PREFIX + '/logs'


@pytest.fixture
def api(make_client):
    return make_client(logs.app)


@pytest.fixture
def entry():
    def build(**changes):
        return {'user_id': 2, 'action': 'Threat reviewed', 'description': 'Analyst reviewed an indicator',
                'severity': 'Information', 'related_service': 'Service 4: Threat Intelligence'} | changes
    return build


@pytest.fixture
def dated_logs(database):
    """Audit rows on fixed dates, inserted directly so the date-range tests are deterministic."""
    rows = [(1, 'Login', 'Information', 'Identity', '2026-11-28T23:59:59+00:00'),
            (2, 'Login failed', 'Warning', 'Identity', '2026-11-29T00:00:00+00:00'),
            (2, 'Threat reviewed', 'Information', 'Service 4: Threat Intelligence', '2026-11-29T12:30:00+00:00'),
            (4, 'Report generated', 'Critical', 'Service 6: Security Reports', '2026-11-30T00:00:00+00:00')]
    with db.connect() as conn:
        conn.executemany('INSERT INTO audit_logs(user_id,action,description,severity,related_service,created_at)'
                         ' VALUES(?,?,?,?,?,?)', [(u, a, a + ' event', s, r, c) for u, a, s, r, c in rows])
    return rows


@pytest.fixture
def clock():
    """A controllable clock so rate-limit windows are tested without sleeping."""
    class Clock:
        now = 1000.0
        def __call__(self):
            return self.now
    return Clock()


# ----------------------------------------------------------------------------- unit: model and limiter rules

def test_log_model_rejects_bad_values(entry):
    with pytest.raises(ValidationError, match='Information'):
        LogCreate(**entry(severity='Fatal'))
    with pytest.raises(ValidationError, match='greater than 0'):
        LogCreate(**entry(user_id=0))
    with pytest.raises(ValidationError, match='extra'):
        LogCreate(**entry(ip='10.0.0.1'))
    assert LogCreate(**entry(user_id=None)).user_id is None  # system events have no user


@pytest.mark.parametrize('text, expected', [('10/60', (10, 60.0)), ('1/0.5', (1, 0.5))])
def test_parse_limit_accepts_n_per_seconds(text, expected):
    assert parse_limit(text) == expected


@pytest.mark.parametrize('text', ['10', 'ten/60', '0/60', '5/0', '-1/60', None])
def test_parse_limit_rejects_bad_configuration(text):
    with pytest.raises(ValueError, match='Rate limit'):
        parse_limit(text)


def test_sliding_window_allows_exactly_the_limit(clock):
    limiter = SlidingWindowLimiter('test', limit=3, window=60, clock=clock)
    assert [limiter.hit('u').allowed for _ in range(4)] == [True, True, True, False]
    assert limiter.hit('other-user').allowed, 'budgets are per key'


def test_sliding_window_frees_capacity_as_hits_expire(clock):
    limiter = SlidingWindowLimiter('test', limit=2, window=10, clock=clock)
    limiter.hit('u'); clock.now += 5; limiter.hit('u')
    rejected = limiter.hit('u')
    assert not rejected.allowed and rejected.reset_after == pytest.approx(5)
    clock.now += 5  # the first hit is now exactly one window old
    assert limiter.hit('u').allowed and not limiter.hit('u').allowed


# ----------------------------------------------------------------------------- API: success paths and business rules

def test_create_records_exactly_one_row(api, entry):
    response = api.post(URL, json=entry(), headers=bearer('admin'))
    assert response.status_code == 201 and response.json()['created_at']
    with db.connect() as conn:
        assert conn.execute("SELECT COUNT(*) FROM audit_logs WHERE action='Threat reviewed'").fetchone()[0] == 1


def test_replayed_idempotency_key_returns_the_original(api, entry):
    first = api.post(URL, json=entry(), headers=bearer('admin') | {'Idempotency-Key': 'evt-1'})
    replay = api.post(URL, json=entry(), headers=bearer('admin') | {'Idempotency-Key': 'evt-1'})
    assert (first.status_code, replay.status_code) == (201, 200) and first.json() == replay.json()


def test_reused_idempotency_key_with_new_payload_is_409(api, entry):
    api.post(URL, json=entry(), headers=bearer('admin') | {'Idempotency-Key': 'evt-2'})
    conflict = api.post(URL, json=entry(action='Other'), headers=bearer('admin') | {'Idempotency-Key': 'evt-2'})
    assert_error(conflict, 409, 'different log payload')


def test_audit_rows_cannot_be_updated(database, api, entry):
    log_id = api.post(URL, json=entry(), headers=bearer('admin')).json()['id']
    with pytest.raises(sqlite3.IntegrityError, match='immutable'):
        with db.connect() as conn:
            conn.execute("UPDATE audit_logs SET action='tampered' WHERE id=?", (log_id,))


def test_deletion_leaves_an_immutable_tombstone(api, entry):
    log_id = api.post(URL, json=entry(), headers=bearer('admin')).json()['id']
    assert api.delete(f'{URL}/{log_id}', headers=bearer('admin')).status_code == 200
    with db.connect() as conn:
        assert conn.execute('SELECT deleted_by FROM log_tombstones WHERE log_id=?', (log_id,)).fetchone()[0] == 1
        with pytest.raises(sqlite3.IntegrityError, match='immutable'):
            conn.execute('DELETE FROM log_tombstones')


@pytest.mark.parametrize('params, actions', [
    ({'date_from': '2026-11-29', 'date_to': '2026-11-29'}, ['Threat reviewed', 'Login failed']),  # inclusive, one day
    ({'date_from': '2026-11-29'}, ['Report generated', 'Threat reviewed', 'Login failed']),
    ({'date_to': '2026-11-28'}, ['Login']),                                    # 23:59:59 still counts
    ({'severity': 'Warning'}, ['Login failed']),
    ({'related_service': 'Identity', 'user_id': 2}, ['Login failed']),
    ({'action': 'login'}, ['Login failed', 'Login']),                          # case-insensitive substring
    ({'action': '%'}, []),                                                     # wildcards are literal
])
def test_search_filters_and_date_boundaries(api, dated_logs, params, actions):
    found = api.get(URL + '/search', params=params, headers=bearer('auditor')).json()
    assert [row['action'] for row in found] == actions


def test_logs_by_user_returns_404_for_unknown_user_and_empty_for_quiet_user(api, dated_logs):
    assert api.get(URL + '/user/3', headers=bearer('admin')).json() == []
    assert_error(api.get(URL + '/user/99', headers=bearer('admin')), 404, 'User not found')


def test_statistics_counts_every_action(api, dated_logs):
    body = api.get(URL + '/statistics', headers=bearer('auditor')).json()
    assert body == {'total': 4, 'actions': {'Login': 1, 'Login failed': 1, 'Threat reviewed': 1, 'Report generated': 1}}
    assert_error(api.get(URL + '/statistics', headers=bearer('analyst')), 403)


@pytest.mark.parametrize('params, actions', [({'limit': 2}, ['Report generated', 'Threat reviewed']),
                                             ({'limit': 2, 'offset': 2}, ['Login failed', 'Login']),
                                             ({'offset': 4}, [])])
def test_search_results_are_paginated_newest_first(api, dated_logs, params, actions):
    found = api.get(URL + '/search', params=params, headers=bearer('admin')).json()
    assert [row['action'] for row in found] == actions


@pytest.mark.parametrize('limit, status', [(1, 200), (500, 200), (0, 400), (501, 400)])
def test_search_limit_boundaries(api, limit, status):
    assert api.get(URL + '/search', params={'limit': limit}, headers=bearer('admin')).status_code == status


# ----------------------------------------------------------------------------- API: status codes

@pytest.mark.parametrize('params, message', [
    ({'date_from': 'yesterday'}, 'Invalid request'),
    ({'date_from': '2026-02-30'}, 'real calendar date'),
    ({'date_from': '2026-12-01', 'date_to': '2026-11-01'}, 'must not be after'),
    ({'severity': 'Fatal'}, 'Invalid request'),
    ({'user_id': 0}, 'Invalid request'),
])
def test_400_for_invalid_search_input(api, params, message):
    assert_error(api.get(URL + '/search', params=params, headers=bearer('admin')), 400, message)


def test_400_for_a_reference_to_an_unknown_user(api, entry):
    assert_error(api.post(URL, json=entry(user_id=999), headers=bearer('admin')), 400, 'Referenced user does not exist')


def test_400_for_missing_fields_lists_each_one(api):
    body = assert_error(api.post(URL, json={'action': 'x'}, headers=bearer('admin')), 400)
    assert {'description', 'severity', 'related_service'} <= {e['field'] for e in body['errors']}


def test_401_without_a_token(api):
    assert_error(api.get(URL), 401, 'Bearer token required')


@pytest.mark.parametrize('role, method, path', [('employee', 'get', '/search'), ('analyst', 'get', ''),
                                                ('auditor', 'delete', '/1'), ('analyst', 'post', '')])
def test_403_for_roles_without_permission(api, entry, role, method, path):
    kwargs = {'json': entry()} if method == 'post' else {}
    assert_error(getattr(api, method)(URL + path, headers=bearer(role), **kwargs), 403)


def test_403_denials_are_themselves_audited(api):
    api.get(URL, headers=bearer('employee'))
    with db.connect() as conn:
        row = conn.execute("SELECT * FROM audit_logs WHERE action='Permission denied' ORDER BY id DESC").fetchone()
    assert row['user_id'] == 3 and row['severity'] == 'Warning'


def test_404_for_a_missing_log(api):
    assert_error(api.get(URL + '/123456', headers=bearer('admin')), 404, 'Log not found')
    assert_error(api.delete(URL + '/123456', headers=bearer('admin')), 404, 'Log not found')


def test_500_for_unexpected_failures_without_leaking_details(api, monkeypatch):
    monkeypatch.setattr(logs, 'fetch', lambda *a: 1 / 0)
    body = assert_error(api.get(URL + '/1', headers=bearer('admin')), 500)
    assert 'ZeroDivision' not in str(body) and 'division' not in str(body)


def test_503_when_the_database_cannot_be_opened(api, database, monkeypatch, tmp_path):
    # A directory cannot be opened as a database file: the dependency itself is unavailable.
    monkeypatch.setattr(db, 'DB_PATH', str(tmp_path))
    response = api.get(URL, headers=bearer('admin'))
    assert_error(response, 503, 'temporarily unavailable')
    assert response.headers['Retry-After'] == '5'


# ----------------------------------------------------------------------------- Sprint II rate limiting

def test_429_after_the_ingestion_budget_is_spent(api, entry, monkeypatch, clock):
    monkeypatch.setattr(logs.ingest.limiter, 'limit', 2)
    monkeypatch.setattr(logs.ingest.limiter, 'clock', clock)
    statuses = [api.post(URL, json=entry(), headers=bearer('admin')) for _ in range(3)]
    assert [r.status_code for r in statuses] == [201, 201, 429]
    assert statuses[0].headers['X-RateLimit-Remaining'] == '1'
    rejected = assert_error(statuses[2], 429, 'Rate limit exceeded')
    assert statuses[2].headers['Retry-After'] == '60' and 'log ingestion' in rejected['message']
    clock.now += 60
    assert api.post(URL, json=entry(), headers=bearer('admin')).status_code == 201, 'budget refills after the window'


def test_search_budget_is_per_user(api, monkeypatch):
    monkeypatch.setattr(logs.search_limited.limiter, 'limit', 1)
    assert api.get(URL + '/search', headers=bearer('admin')).status_code == 200
    assert api.get(URL + '/search', headers=bearer('admin')).status_code == 429
    assert api.get(URL + '/search', headers=bearer('auditor')).status_code == 200


def test_rejected_callers_do_not_consume_budget(api, monkeypatch):
    monkeypatch.setattr(logs.search_limited.limiter, 'limit', 1)
    for _ in range(3):
        assert api.get(URL + '/search', headers=bearer('employee')).status_code == 403
        assert api.get(URL + '/search').status_code == 401
    assert ratelimit.LIMITERS['log search']._hits == {}


# ----------------------------------------------------------------------------- Sprint II indexing

@pytest.mark.parametrize('where, parameters, index', [
    ("created_at>=? AND created_at<date(?,'+1 day')", ('2026-11-29', '2026-11-29'), 'audit_logs_by_created'),
    ("severity=? AND created_at>=? AND created_at<date(?,'+1 day')", ('Critical', '2026-11-29', '2026-11-29'),
     'audit_logs_by_severity_created'),
])
def test_search_predicates_use_the_sprint2_indexes(database, where, parameters, index):
    plan = query_plan(f'SELECT * FROM audit_logs WHERE {where} ORDER BY id DESC', parameters)
    assert f'USING INDEX {index}' in plan, plan


def test_the_sprint1_date_predicate_could_not_use_an_index(database):
    plan = query_plan("SELECT * FROM audit_logs WHERE substr(created_at,1,10)>=? ORDER BY id DESC", ('2026-11-29',))
    assert 'audit_logs_by_created' not in plan
