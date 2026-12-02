"""Sprint II enhancement: health and readiness checks for Services 1-3 (Hasan Nasrallah).

* GET <prefix>/health (Sprint I) stays the liveness probe: the process is up and answering.
* GET <prefix>/ready is the readiness probe: can this instance serve real requests now?
  It checks the dependencies the service actually needs and answers 200 only when all of them
  pass, otherwise 503 with Retry-After, so a load balancer or Docker stops sending traffic
  until the dependency recovers.

Checks (each reports status, duration in milliseconds and a short reason):
* database        - the shared SQLite file opens and answers a query within the timeout;
* schema          - the tables this service reads and writes exist;
* writable        - a write lock can be taken (a held lock or read-only volume fails it);
* notification_outbox (Service 3 only) - pending incident notifications are not stuck for
  longer than READINESS_OUTBOX_MAX_AGE_SECONDS; a stuck queue is reported as "degraded"
  without failing readiness, because incidents can still be served.

The endpoint is unauthenticated (probes carry no token) and reveals no data, paths or errors
beyond the check names and short reasons.
"""
import os
import sqlite3
import time
from datetime import datetime, timezone
from fastapi.responses import JSONResponse
from . import db

READY_TIMEOUT = float(os.getenv('READINESS_DB_TIMEOUT', '1'))


def _timed(check):
    started = time.perf_counter()
    try:
        status, detail = check()
    except sqlite3.Error as error:
        status, detail = 'fail', type(error).__name__ + (': database is locked' if 'locked' in str(error) else '')
    return {'status': status, 'detail': detail, 'duration_ms': round((time.perf_counter() - started) * 1000, 1)}


def _connect():
    return sqlite3.connect(db.DB_PATH, timeout=READY_TIMEOUT, isolation_level=None)


def database_check():
    conn = _connect()
    try:
        conn.execute('SELECT 1').fetchone()
        return 'pass', 'query answered'
    finally:
        conn.close()


def schema_check(tables):
    def check():
        conn = _connect()
        try:
            present = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        finally:
            conn.close()
        missing = sorted(set(tables) - present)
        return ('fail', 'missing tables: ' + ', '.join(missing)) if missing else ('pass', f'{len(tables)} tables present')
    return check


def writable_check():
    conn = _connect()
    try:
        conn.execute('BEGIN IMMEDIATE')
        conn.execute('ROLLBACK')
        return 'pass', 'write lock available'
    finally:
        conn.close()


def outbox_check():
    limit = float(os.getenv('READINESS_OUTBOX_MAX_AGE_SECONDS', '300'))
    conn = _connect()
    try:
        pending, oldest = conn.execute("SELECT COUNT(*), MIN(created_at) FROM notification_outbox "
                                       "WHERE status='Pending'").fetchone()
    finally:
        conn.close()
    if not pending:
        return 'pass', 'no pending notifications'
    age = (datetime.now(timezone.utc) - datetime.fromisoformat(oldest)).total_seconds()
    if age > limit:
        return 'degraded', f'{pending} pending notification(s), oldest {age:.0f} s (limit {limit:.0f} s)'
    return 'pass', f'{pending} pending notification(s), oldest {age:.0f} s'


def install_health_checks(app, prefix, tables, extra_checks=None):
    checks = {'database': database_check, 'schema': schema_check(tables), 'writable': writable_check}
    checks |= extra_checks or {}

    @app.get(prefix + '/ready', tags=['Operations'], summary='Readiness probe',
             description='Sprint II. 200 when every dependency this service needs is operational, otherwise 503 '
                         'with Retry-After and the failing checks. "degraded" checks are reported but do not fail '
                         'readiness. Unauthenticated, for load balancers and container health checks.')
    def ready():
        results = {name: _timed(check) for name, check in checks.items()}
        failing = [name for name, result in results.items() if result['status'] == 'fail']
        degraded = [name for name, result in results.items() if result['status'] == 'degraded']
        status = 'not_ready' if failing else ('degraded' if degraded else 'ready')
        body = {'status': status, 'service': app.title, 'checked_at': datetime.now(timezone.utc).isoformat(),
                'checks': results}
        if failing:
            return JSONResponse(status_code=503, content=body, headers={'Retry-After': '10'})
        return body

    return app
