"""Shared pytest fixtures for the Sprint II per-service suites (Mohammad Nasrallah).

Every test gets its own throwaway SQLite file under pytest's ``tmp_path``. The demonstration
database in ``data/`` is never opened, so running the suites cannot corrupt demo data.
"""
import hashlib
import time
import pytest
from fastapi.testclient import TestClient
from app import db, ratelimit, reporting

# Fixed identities for every suite. Tokens are '<role>-token'; only their SHA-256 is stored.
ROLES = {'admin': 1, 'analyst': 2, 'employee': 3, 'auditor': 4}


def bearer(role):
    return {'Authorization': f'Bearer {role}-token'}


def reset_process_state():
    """Circuit breakers and rate-limit counters live in process memory; isolate tests from each other."""
    reporting.BREAKERS.reset()
    ratelimit.reset_all()


@pytest.fixture
def database(tmp_path, monkeypatch):
    """Controlled test configuration: an initialized database containing one user per role."""
    path = tmp_path / 'sprint2-test.sqlite3'
    monkeypatch.setattr(db, 'DB_PATH', str(path))
    reset_process_state()
    db.initialize()
    with db.connect() as conn:
        for role, user_id in ROLES.items():
            conn.execute('INSERT INTO users(id,full_name,username,password_hash,role) VALUES(?,?,?,?,?)',
                         (user_id, f'Test {role.title()}', role, 'unused$unused', role))
            conn.execute('INSERT INTO sessions VALUES(?,?,?)',
                         (hashlib.sha256(f'{role}-token'.encode()).hexdigest(), user_id, time.time() + 3600))
    yield path
    reset_process_state()


@pytest.fixture
def make_client(database):
    """Return a factory that opens a TestClient for an application against the test database.

    Server exceptions are turned into HTTP responses (as in production) so 500 handling is testable.
    """
    opened = []

    def factory(application):
        client = TestClient(application, raise_server_exceptions=False)
        client.__enter__()
        opened.append(client)
        return client

    yield factory
    for client in opened:
        client.__exit__(None, None, None)


def assert_error(response, status, message=None):
    """Every Services 4-6 error shares one body shape (app/errors.py)."""
    assert response.status_code == status, response.text
    body = response.json()
    assert body['status'] == 'error' and body['code'] == status
    assert body['request_id'] and body['path'] and body['error']
    assert response.headers['X-Request-ID'] == body['request_id']
    if message is not None:
        assert message in body['message'], body
    return body


def query_plan(sql, parameters=()):
    with db.connect() as conn:
        return ' | '.join(row['detail'] for row in conn.execute('EXPLAIN QUERY PLAN ' + sql, parameters))
