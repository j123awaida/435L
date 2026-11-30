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
SPRINT2_INDEXES = ['threats_by_severity', 'threats_by_source', 'threats_by_value', 'audit_logs_by_created',
                   'audit_logs_by_severity', 'audit_logs_by_service']
THREATS, LOGS, RUNS = 50_000, 200_000, 25

# (service, endpoint, SQL as issued by the service, parameters)
QUERIES = [
    ('Service 4', 'GET /threats/search?severity=Critical',
     'SELECT * FROM threats WHERE severity=? ORDER BY id LIMIT 100 OFFSET 0', ('Critical',)),
    ('Service 4', 'GET /threats/search?source=DNS logs',
     'SELECT * FROM threats WHERE source=? ORDER BY id LIMIT 100 OFFSET 0', ('DNS logs',)),
    ('Service 4', 'exact indicator lookup without a type',
     'SELECT * FROM threats WHERE threat_value=?', ('10.0.42.7',)),
    ('Service 5', 'GET /logs/search?date_from=2026-10-15&date_to=2026-10-15',
     "SELECT * FROM audit_logs WHERE created_at>=? AND created_at<date(?,'+1 day') ORDER BY id DESC LIMIT 100 OFFSET 0",
     ('2026-10-15', '2026-10-15')),
    ('Service 5', 'GET /logs/search?severity=Critical',
     'SELECT * FROM audit_logs WHERE severity=? ORDER BY id DESC LIMIT 100 OFFSET 0', ('Critical',)),
    ('Service 5', 'GET /logs/search?related_service=Identity',
     'SELECT * FROM audit_logs WHERE related_service=? ORDER BY id DESC LIMIT 100 OFFSET 0', ('Identity',)),
]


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
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / 'index-benchmark.sqlite3'
        populate(path)
        conn = sqlite3.connect(path)
        for index in SPRINT2_INDEXES:
            conn.execute(f'DROP INDEX {index}')
        before = [measure(conn, sql, p) for _, _, sql, p in QUERIES]
        conn.executescript((Path('app') / 'sprint456_indexes.sql').read_text())
        after = [measure(conn, sql, p) for _, _, sql, p in QUERIES]
        sizes = {name: conn.execute("SELECT SUM(pgsize) FROM dbstat WHERE name=?", (name,)).fetchone()[0]
                 for name in SPRINT2_INDEXES} if conn.execute("SELECT 1 FROM pragma_module_list WHERE name='dbstat'").fetchone() else {}
        conn.close()
    results = [{'service': s, 'endpoint': e, 'sql': q, 'before': b, 'after': a,
                'speedup': round(b['median_ms'] / a['median_ms'], 1) if a['median_ms'] else None}
               for (s, e, q, _), b, a in zip(QUERIES, before, after)]
    (OUTPUT / 'benchmark.json').write_text(json.dumps({'threat_rows': THREATS, 'audit_rows': LOGS, 'runs': RUNS,
                                                       'index_bytes': sizes, 'results': results}, indent=2))
    lines = [f'Index benchmark: {THREATS:,} threats, {LOGS:,} audit records, median of {RUNS} runs', '']
    for r in results:
        lines += [f'{r["service"]}  {r["endpoint"]}  ({r["before"]["rows"]} rows)',
                  f'  before: {r["before"]["median_ms"]:>8.3f} ms   {r["before"]["plan"]}',
                  f'  after : {r["after"]["median_ms"]:>8.3f} ms   {r["after"]["plan"]}',
                  f'  speed-up: {r["speedup"]}x', '']
    if sizes:
        lines.append('Index sizes: ' + ', '.join(f'{k} {v / 1024:.0f} KiB' for k, v in sizes.items() if v))
    (OUTPUT / 'benchmark.txt').write_text('\n'.join(lines), encoding='utf-8')
    print('\n'.join(lines))


if __name__ == '__main__':
    main()
