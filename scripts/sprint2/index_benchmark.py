"""Justify the Sprint II indexes with query plans and timings (Mohammad Nasrallah).

    python -m scripts.sprint2.index_benchmark

Builds a throwaway database (50,000 threat indicators, 200,000 audit records, fixed seed), then
runs each search query the services issue twice: once with only the Sprint I indexes (the
Sprint II indexes dropped) and once with them. It records EXPLAIN QUERY PLAN for both and the
median of 25 timed executions. Output: evidence/sprint2/indexing/benchmark.{txt,json}.
"""
import json
import random
import sqlite3
import statistics
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from app import db

OUTPUT = Path('evidence/sprint2/indexing')
THREATS, LOGS, RUNS = 50_000, 200_000, 25
ADOPT_AT = 1.5  # adopt a candidate index only if it makes its query at least 1.5x faster

# (index, DDL, service, endpoint, SQL exactly as issued by the service, parameters)
CANDIDATES = [
    ('threats_by_value', 'CREATE INDEX threats_by_value ON threats(threat_value)',
     'Service 4', 'GET /threats/search?threat_value=10.0.42.7&match=exact',
     'SELECT * FROM threats WHERE threat_value IN (?,?) ORDER BY id LIMIT ? OFFSET ?', ('10.0.42.7', '10.0.42.7 ', 100, 0)),
    ('audit_logs_by_created', 'CREATE INDEX audit_logs_by_created ON audit_logs(created_at)',
     'Service 5', 'GET /logs/search?date_from=2026-10-15&date_to=2026-10-15',
     "SELECT * FROM audit_logs WHERE created_at>=? AND created_at<date(?,'+1 day') ORDER BY id DESC LIMIT ? OFFSET ?",
     ('2026-10-15', '2026-10-15', 100, 0)),
    ('audit_logs_by_severity_created', 'CREATE INDEX audit_logs_by_severity_created ON audit_logs(severity, created_at)',
     'Service 5', 'GET /logs/search?severity=Critical&date_from=2026-10-15&date_to=2026-10-15',
     "SELECT * FROM audit_logs WHERE severity=? AND created_at>=? AND created_at<date(?,'+1 day') "
     "ORDER BY id DESC LIMIT ? OFFSET ?", ('Critical', '2026-10-15', '2026-10-15', 100, 0)),
    ('threats_by_severity', 'CREATE INDEX threats_by_severity ON threats(severity)',
     'Service 4', 'GET /threats/search?severity=Critical',
     'SELECT * FROM threats WHERE severity=? ORDER BY id LIMIT ? OFFSET ?', ('Critical', 100, 0)),
    ('threats_by_source', 'CREATE INDEX threats_by_source ON threats(source)',
     'Service 4', 'GET /threats/search?source=DNS logs',
     'SELECT * FROM threats WHERE source=? ORDER BY id LIMIT ? OFFSET ?', ('DNS logs', 100, 0)),
    ('audit_logs_by_severity', 'CREATE INDEX audit_logs_by_severity ON audit_logs(severity)',
     'Service 5', 'GET /logs/search?severity=Critical',
     'SELECT * FROM audit_logs WHERE severity=? ORDER BY id DESC LIMIT ? OFFSET ?', ('Critical', 100, 0)),
    ('audit_logs_by_service', 'CREATE INDEX audit_logs_by_service ON audit_logs(related_service)',
     'Service 5', 'GET /logs/search?related_service=Identity',
     'SELECT * FROM audit_logs WHERE related_service=? ORDER BY id DESC LIMIT ? OFFSET ?', ('Identity', 100, 0)),
]
ADOPTED = {'threats_by_value', 'audit_logs_by_created', 'audit_logs_by_severity_created'}


def populate(path):
    db.DB_PATH = str(path)
    db.initialize()
    rng = random.Random(435)
    start = datetime(2026, 9, 1, tzinfo=timezone.utc)
    with db.connect() as conn:
        conn.execute("INSERT INTO users(id,full_name,username,password_hash,role) VALUES(1,'Bench','bench','x$y','admin')")
        conn.executemany('INSERT INTO threats(threat_type,threat_value,description,severity,source,created_at) VALUES(?,?,?,?,?,?)',
                         [('IP Address', f'10.{n // 65536}.{n // 256 % 256}.{n % 256}', 'Benchmark indicator',
                           rng.choice(['Low', 'Medium', 'High', 'Critical']),
                           rng.choice(['Threat feed', 'Firewall logs', 'DNS logs', 'Endpoint agent', 'Network sensor']),
                           (start + timedelta(minutes=n)).isoformat()) for n in range(THREATS)])
        conn.executemany('INSERT INTO audit_logs(user_id,action,description,severity,related_service,created_at) VALUES(?,?,?,?,?,?)',
                         [(rng.choice([1, None]), rng.choice(['Login', 'Login failed', 'Data modification']), 'Benchmark event',
                           rng.choice(['Information', 'Warning', 'Error', 'Critical']),
                           rng.choice(['Identity', 'Service 4: Threat Intelligence', 'Service 5: Security Audit Logging',
                                       'Service 6: Security Reports', 'Service 7: Vulnerability Management']),
                           (start + timedelta(seconds=n * 30)).isoformat()) for n in range(LOGS)])


def measure(conn, sql, parameters):
    plan = ' | '.join(row[3] for row in conn.execute('EXPLAIN QUERY PLAN ' + sql, parameters))
    rows = len(conn.execute(sql, parameters).fetchall())  # warm the page cache
    samples = []
    for _ in range(RUNS):
        started = time.perf_counter()
        conn.execute(sql, parameters).fetchall()
        samples.append((time.perf_counter() - started) * 1000)
    return {'plan': plan, 'rows': rows, 'median_ms': round(statistics.median(samples), 3)}


def main():
    OUTPUT.mkdir(parents=True, exist_ok=True)
    results = []
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / 'index-benchmark.sqlite3'
        populate(path)
        conn = sqlite3.connect(path)
        for index, *_ in CANDIDATES:  # start from the Sprint I indexes only
            conn.execute(f'DROP INDEX IF EXISTS {index}')
        for index, ddl, service, endpoint, sql, parameters in CANDIDATES:
            before = measure(conn, sql, parameters)
            conn.execute(ddl)
            after = measure(conn, sql, parameters)
            conn.execute(f'DROP INDEX {index}')
            speedup = round(before['median_ms'] / after['median_ms'], 1)
            results.append({'index': index, 'ddl': ddl, 'service': service, 'endpoint': endpoint, 'sql': sql,
                            'before': before, 'after': after, 'speedup': speedup,
                            'decision': 'adopted' if index in ADOPTED else 'rejected',
                            'meets_threshold': speedup >= ADOPT_AT})
        conn.close()
    (OUTPUT / 'benchmark.json').write_text(json.dumps({'threat_rows': THREATS, 'audit_rows': LOGS, 'runs': RUNS,
                                                       'adopt_at_speedup': ADOPT_AT, 'results': results}, indent=2))
    lines = [f'Index benchmark: {THREATS:,} threats, {LOGS:,} audit records, median of {RUNS} runs, '
             f'adopt when >= {ADOPT_AT}x faster', '']
    for r in results:
        lines += [f'{r["index"]}  [{r["decision"].upper()}]  {r["service"]}  {r["endpoint"]}  ({r["before"]["rows"]} rows)',
                  f'  without: {r["before"]["median_ms"]:>8.3f} ms   {r["before"]["plan"]}',
                  f'  with   : {r["after"]["median_ms"]:>8.3f} ms   {r["after"]["plan"]}',
                  f'  speed-up: {r["speedup"]}x', '']
    (OUTPUT / 'benchmark.txt').write_text(chr(10).join(lines), encoding='utf-8')
    print(chr(10).join(lines))
    mismatched = [r['index'] for r in results if r['meets_threshold'] != (r['decision'] == 'adopted')]
    if mismatched:
        print('WARNING: measurement disagrees with the adoption decision for: ' + ', '.join(mismatched))


if __name__ == '__main__':
    main()
