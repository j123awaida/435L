"""Sprint II profiling harness for Services 4-6 (Mohammad Nasrallah).

Runs a fixed, repeatable workload through each service's real FastAPI application and
records CPU (cProfile), line-level (line_profiler) and memory (memory_profiler) measurements.

    python -m scripts.sprint2.profile_services threats  --label before
    python -m scripts.sprint2.profile_services logs     --label after
    python -m scripts.sprint2.profile_services reports  --label before
    python -m scripts.sprint2.profile_services all      --label after

Measurement mode: cProfile and line_profiler only observe the thread they run in, while
FastAPI normally runs synchronous endpoints and dependencies in a worker thread. The harness
therefore runs each service's ASGI application inline on the main thread (run_in_threadpool is
replaced by a direct call and requests go through httpx.ASGITransport), so the profilers see the
service code itself instead of a thread waiting on a lock. Service 6's source services still run
in their own threads, exactly as remote services would: that time appears as waiting.

Controlled configuration: every run builds a fresh SQLite database in a temporary directory with
a fixed random seed, so the demonstration database in data/ is never touched and the same
workload is replayed before and after an optimization. Outputs go to
evidence/sprint2/profiling/<service>/<label>/.
"""
import argparse
import asyncio
import cProfile
import gc
import hashlib
import io
import json
import os
import platform
import pstats
import random
import statistics
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import psutil
from fastapi.testclient import TestClient
from line_profiler import LineProfiler
from memory_profiler import LineProfiler as MemoryLineProfiler, memory_usage, show_results

import fastapi.concurrency
import fastapi.dependencies.utils
import fastapi.routing
import starlette.routing


async def run_inline(func, *args, **kwargs):
    return func(*args, **kwargs)


# Must happen before any service application is imported (routes capture the helper).
for module in (fastapi.concurrency, fastapi.dependencies.utils, fastapi.routing, starlette.routing):
    module.run_in_threadpool = run_inline

from app import db, ratelimit, reporting  # noqa: E402


class InlineClient:
    """Synchronous facade over an ASGI app executed on the calling (main) thread."""

    def __init__(self, app):
        self.loop = asyncio.new_event_loop()
        self.client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://service')

    def request(self, method, url, **kwargs):
        return self.loop.run_until_complete(self.client.request(method, url, **kwargs))

    def get(self, url, **kwargs):
        return self.request('GET', url, **kwargs)

    def post(self, url, **kwargs):
        return self.request('POST', url, **kwargs)

    def put(self, url, **kwargs):
        return self.request('PUT', url, **kwargs)

    def close(self):
        self.loop.run_until_complete(self.client.aclose())
        self.loop.close()

OUTPUT = Path('evidence/sprint2/profiling')
ADMIN = {'Authorization': 'Bearer profiling-admin'}
SEED = 435
THREATS, LOGS = 5_000, 50_000
SEVERITIES = ['Low', 'Medium', 'High', 'Critical']
SOURCES = ['Threat feed', 'Firewall logs', 'DNS logs', 'Endpoint agent', 'Malware analysis', 'Network sensor']
ACTIONS = ['Login', 'Login failed', 'Data modification', 'Permission denied', 'Threat reviewed', 'Report generated']
SERVICES_NAMES = ['Identity', 'Service 4: Threat Intelligence', 'Service 5: Security Audit Logging',
                  'Service 6: Security Reports', 'Service 7: Vulnerability Management']


# --------------------------------------------------------------------------- controlled database

def build_database(directory):
    """Initialize a fresh database and bulk-load a deterministic dataset."""
    db.DB_PATH = str(Path(directory) / 'profiling.sqlite3')
    db.initialize()
    rng = random.Random(SEED)
    start = datetime(2026, 9, 1, tzinfo=timezone.utc)
    with db.connect() as conn:
        for user_id, role in enumerate(['admin', 'analyst', 'employee', 'auditor'], start=1):
            conn.execute('INSERT INTO users(id,full_name,username,password_hash,role) VALUES(?,?,?,?,?)',
                         (user_id, f'Profiling {role}', role, 'unused$unused', role))
        conn.execute('INSERT INTO sessions VALUES(?,?,?)',
                     (hashlib.sha256(b'profiling-admin').hexdigest(), 1, time.time() + 86400))
        conn.executemany(
            'INSERT INTO threats(threat_type,threat_value,description,severity,source,created_at) VALUES(?,?,?,?,?,?)',
            [('IP Address', f'10.{n // 65536}.{n // 256 % 256}.{n % 256}', f'Indicator {n} observed in telemetry',
              rng.choice(SEVERITIES), rng.choice(SOURCES), (start + timedelta(minutes=n)).isoformat())
             for n in range(THREATS)])
        conn.executemany(
            'INSERT INTO audit_logs(user_id,action,description,severity,related_service,created_at) VALUES(?,?,?,?,?,?)',
            [(rng.choice([1, 2, 3, 4, None]), rng.choice(ACTIONS), f'Event {n}',
              rng.choice(['Information', 'Warning', 'Error', 'Critical']), rng.choice(SERVICES_NAMES),
              (start + timedelta(seconds=n * 100)).isoformat()) for n in range(LOGS)])


def generous_limits():
    """The workload measures the services, not the rate limiter, so budgets are raised for the run."""
    for limiter in ratelimit.LIMITERS.values():
        limiter.limit = 10 ** 9
    ratelimit.reset_all()
    reporting.BREAKERS.reset()


# --------------------------------------------------------------------------- workloads

def threats_workload(client):
    rng = random.Random(SEED)
    url = '/Mohammad-Nasrallah/threats'
    for n in range(150):
        client.post(url, json={'threat_type': 'Domain', 'threat_value': f'workload-{n}.test',
                               'description': 'Profiling indicator', 'severity': rng.choice(SEVERITIES),
                               'source': rng.choice(SOURCES)}, headers=ADMIN)
    for page in range(60):
        client.get(url, params={'limit': 100, 'offset': page * 80}, headers=ADMIN)
    for _ in range(40):
        client.get(url + '/search', params={'severity': rng.choice(SEVERITIES)}, headers=ADMIN)
        client.get(url + '/search', params={'source': rng.choice(SOURCES)}, headers=ADMIN)
        client.get(url + '/search', params={'threat_type': 'IP Address',
                                            'threat_value': f'10.0.{rng.randrange(19)}.{rng.randrange(256)}'},
                   headers=ADMIN)
        client.get(url + '/search', params={'threat_value': 'workload-1'}, headers=ADMIN)
    for _ in range(100):
        client.get(f'{url}/{rng.randrange(1, THREATS)}', headers=ADMIN)
    for _ in range(50):
        client.put(f'{url}/{rng.randrange(1, THREATS)}', json={'severity': rng.choice(SEVERITIES)}, headers=ADMIN)


def logs_workload(client):
    rng = random.Random(SEED)
    url = '/Mohammad-Nasrallah/logs'
    for n in range(150):
        client.post(url, json={'user_id': 2, 'action': 'Threat reviewed', 'description': f'Workload event {n}',
                               'severity': 'Information', 'related_service': 'Service 4: Threat Intelligence'},
                    headers=ADMIN | {'Idempotency-Key': f'workload-{n % 120}'})
    for _ in range(40):
        day = datetime(2026, 9, 1) + timedelta(days=rng.randrange(55))
        client.get(url + '/search', params={'date_from': day.date().isoformat(),
                                            'date_to': (day + timedelta(days=1)).date().isoformat()}, headers=ADMIN)
        client.get(url + '/search', params={'severity': 'Critical', 'date_from': day.date().isoformat()},
                   headers=ADMIN)
        client.get(url + '/search', params={'related_service': rng.choice(SERVICES_NAMES),
                                            'date_from': day.date().isoformat(),
                                            'date_to': (day + timedelta(days=2)).date().isoformat()}, headers=ADMIN)
        client.get(url + '/search', params={'action': 'failed', 'date_from': day.date().isoformat(),
                                            'date_to': day.date().isoformat()}, headers=ADMIN)
    for _ in range(60):
        client.get(f'{url}/user/{rng.randrange(1, 5)}', params={'limit': 100}, headers=ADMIN)
    for page in range(30):
        client.get(url, params={'limit': 200, 'offset': page * 200}, headers=ADMIN)
    for _ in range(100):
        client.get(f'{url}/{rng.randrange(1, LOGS)}', headers=ADMIN)


class InProcessTransport(httpx.BaseTransport):
    """Routes Service 6's real HTTP calls to the source applications in this process."""

    DROPPED = {'host', 'content-length', 'transfer-encoding', 'connection'}

    def __init__(self, clients):
        self.clients = clients  # {'host:port': TestClient}

    def handle_request(self, request):
        client = self.clients[f'{request.url.host}:{request.url.port}']
        response = client.request(request.method, request.url.raw_path.decode(),
                                  headers=[(k.decode(), v.decode()) for k, v in request.headers.raw
                                           if k.decode().lower() not in self.DROPPED])
        return httpx.Response(response.status_code, content=response.content,
                              headers=[(k, v) for k, v in response.headers.items() if k.lower() not in self.DROPPED])


def reports_workload(client):
    for _ in range(4):
        for name in ('summary', 'threats', 'activity', 'incidents', 'assets', 'vulnerabilities'):
            client.get(f'/Mohammad-Nasrallah/reports/{name}', headers=ADMIN)


# --------------------------------------------------------------------------- measurement

def environment():
    return {'python': platform.python_version(), 'platform': platform.platform(),
            'processor': platform.processor(), 'logical_cpus': psutil.cpu_count(),
            'memory_gib': round(psutil.virtual_memory().total / 2 ** 30, 1), 'threat_rows': THREATS,
            'audit_rows': LOGS, 'seed': SEED, 'measured_at': datetime.now(timezone.utc).isoformat()}


def prepare(service, stack, inline):
    """Return (client, workload, line targets, memory targets) for one service."""
    from app import logs, reports, threats, users, assets, incidents, vulnerabilities
    if service == 'threats':
        return inline(threats.app), threats_workload, [threats.search, threats.all_records, threats.update], \
            [threats.all_records]
    if service == 'logs':
        return inline(logs.app), logs_workload, [logs.search, logs.by_user, logs.create], [logs.search]
    sources = {'127.0.0.1:8000': users.app, '127.0.0.1:8002': assets.app, '127.0.0.1:8003': incidents.app,
               '127.0.0.1:8004': threats.app, '127.0.0.1:8005': logs.app, '127.0.0.1:8007': vulnerabilities.app}
    transport = InProcessTransport({key: stack(app) for key, app in sources.items()})
    reporting.http_client = lambda: httpx.Client(transport=transport, timeout=reporting.TIMEOUT)
    targets = [reporting.collect, reporting.fetch_pages, reports.threats, reports.activity]
    if hasattr(reporting, 'Collection') and hasattr(reporting.Collection, 'prefetch'):
        targets.append(reporting.Collection.prefetch)
    return inline(reports.app), reports_workload, targets, [reports.activity, reports.threats]


def run(service, label):
    out = OUTPUT / service / label
    out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as directory:
        build_database(directory)
        clients = []

        def stack(app):
            client = TestClient(app, raise_server_exceptions=True)
            client.__enter__()
            clients.append(client)
            return client

        client, workload, line_targets, memory_targets = prepare(service, stack, InlineClient)
        generous_limits()
        workload(client)  # warm-up: imports, SQLite page cache, pydantic schema compilation
        generous_limits()

        # 1. Wall-clock time of the identical workload, five repetitions.
        timings = []
        for _ in range(5):
            gc.collect()
            started = time.perf_counter()
            workload(client)
            timings.append(time.perf_counter() - started)
            generous_limits()

        # 2. cProfile: which functions consume the time.
        profiler = cProfile.Profile()
        profiler.runcall(workload, client)
        generous_limits()
        profiler.dump_stats(out / 'cprofile.prof')
        for order in ('cumulative', 'tottime'):
            text = io.StringIO()
            pstats.Stats(profiler, stream=text).strip_dirs().sort_stats(order).print_stats(30)
            (out / f'cprofile_{order}.txt').write_text(text.getvalue(), encoding='utf-8')

        # 3. line_profiler: which lines inside the service's own functions are expensive.
        lines = LineProfiler()
        for function in line_targets:
            lines.add_function(function)
        lines.runcall(workload, client)
        generous_limits()
        text = io.StringIO()
        lines.print_stats(stream=text, output_unit=1e-3)
        (out / 'line_profile.txt').write_text(text.getvalue(), encoding='utf-8')

        # 4. memory_profiler: peak process memory for the workload and line-by-line increments.
        gc.collect()
        samples = memory_usage((workload, (client,)), interval=0.01, include_children=False)
        generous_limits()
        memory_lines = MemoryLineProfiler(backend='psutil')
        for function in memory_targets:
            memory_lines.add_function(function)
        memory_lines.enable_by_count()
        try:
            workload(client)
        finally:
            memory_lines.disable_by_count()
        text = io.StringIO()
        show_results(memory_lines, stream=text, precision=2)
        (out / 'memory_profile.txt').write_text(text.getvalue(), encoding='utf-8')

        client.close()
        for opened in clients:
            opened.__exit__(None, None, None)

    summary = {'service': service, 'label': label, 'environment': environment(),
               'workload_seconds': {'runs': [round(t, 4) for t in timings], 'median': round(statistics.median(timings), 4),
                                    'min': round(min(timings), 4)},
               'memory_mib': {'baseline': round(samples[0], 2), 'peak': round(max(samples), 2),
                              'growth': round(max(samples) - samples[0], 2)}}
    (out / 'summary.json').write_text(json.dumps(summary, indent=2), encoding='utf-8')
    print(f'{service} [{label}] median {summary["workload_seconds"]["median"]:.3f}s over 5 runs '
          f'(min {summary["workload_seconds"]["min"]:.3f}s); peak memory {summary["memory_mib"]["peak"]:.1f} MiB '
          f'(+{summary["memory_mib"]["growth"]:.1f} MiB) -> {out}')
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('service', choices=['threats', 'logs', 'reports', 'all'])
    parser.add_argument('--label', default='current', help='output folder name, e.g. before or after')
    args = parser.parse_args()
    for service in (['threats', 'logs', 'reports'] if args.service == 'all' else [args.service]):
        run(service, args.label)


if __name__ == '__main__':
    sys.exit(main())
