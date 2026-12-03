"""Sprint II profiling harness for Services 4-6 (Mohamad Nasrallah) and 1-3 (Hasan Nasrallah).

Runs a fixed, repeatable workload through each service's real FastAPI application and
records CPU (cProfile), line-level (line_profiler) and memory (memory_profiler) measurements.

    python -m scripts.sprint2.profile_services threats  --label before
    python -m scripts.sprint2.profile_services logs     --label after
    python -m scripts.sprint2.profile_services reports  --label before
    python -m scripts.sprint2.profile_services users    --label before   (also: assets, incidents)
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
from app.auth import hash_password  # noqa: E402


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
# Services 1-3 (Hasan Nasrallah): loaded only for these services, so Services 4-6 keep their dataset.
HASAN_ROWS = {'users': {'users': 20_000}, 'assets': {'assets': 20_000, 'history': 40_000},
              'incidents': {'assets': 1_000, 'incidents': 20_000, 'notes': 60_000}}
LOGIN_USERS, LOGIN_PASSWORD = 8, 'Profiling-only-435!'  # throwaway accounts in the temporary database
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


def seed_hasan(service):
    """Bulk-load the deterministic Services 1-3 dataset on top of the shared rows (Hasan Nasrallah)."""
    rows, rng = HASAN_ROWS[service], random.Random(SEED)
    created = datetime(2026, 9, 1, tzinfo=timezone.utc).isoformat()
    kinds = ['Server', 'Workstation', 'Database', 'Application', 'Network Device', 'Cloud Resource']
    departments = ['Finance', 'Engineering', 'Operations', 'Human Resources']
    with db.connect() as conn:
        if 'users' in rows:
            # Accounts that really log in carry a real PBKDF2 hash; the others never authenticate.
            encoded = hash_password(LOGIN_PASSWORD)
            ids = range(5, rows['users'] + 1)
            logins = set(login_accounts())
            conn.executemany('INSERT INTO users(id,full_name,username,password_hash,role) VALUES(?,?,?,?,?)',
                             [(n, f'User {n}', f'user{n}', encoded if n in logins else 'unused$unused', 'employee')
                              for n in ids])
            conn.executemany('INSERT INTO user_profiles(user_id,email,department,created_at) VALUES(?,?,?,?)',
                             [(n, f'user{n}@example.test', rng.choice(departments), created) for n in ids])
        if 'assets' in rows:
            conn.executemany('INSERT INTO assets(id,name,owner_id) VALUES(?,?,?)',
                             [(n, f'Asset {n}', 1) for n in range(1, rows['assets'] + 1)])
            conn.executemany('INSERT INTO asset_profiles(asset_id,asset_type,ip_address,operating_system,department,'
                             'location,criticality,status,created_at) VALUES(?,?,?,?,?,?,?,?,?)',
                             [(n, rng.choice(kinds), f'10.{n // 65536}.{n // 256 % 256}.{n % 256}', 'Linux',
                               rng.choice(departments), 'Beirut', rng.choice(SEVERITIES), 'Active', created)
                              for n in range(1, rows['assets'] + 1)])
        if 'history' in rows:
            def snapshot(asset):
                return json.dumps({'id': asset, 'name': f'Asset {asset}', 'owner_id': 1, 'asset_type': 'Server',
                                   'ip_address': '192.0.2.10', 'operating_system': 'Linux', 'department': 'Finance',
                                   'location': 'Beirut', 'criticality': 'High', 'status': 'Active',
                                   'created_at': created})
            conn.executemany('INSERT INTO asset_history(asset_id,actor_id,action,snapshot_json,created_at) VALUES(?,?,?,?,?)',
                             [(asset, 1, 'Created' if n < rows['assets'] else 'Updated', snapshot(asset), created)
                              for n in range(rows['history']) for asset in [n % rows['assets'] + 1]])
        if 'incidents' in rows:
            conn.executemany('INSERT INTO incidents(id,title,description,category,severity,reporter_id,asset_id,'
                             'assigned_analyst_id,created_at) VALUES(?,?,?,?,?,?,?,?,?)',
                             [(n, f'Incident {n}', f'Description of incident {n}', 'Malware', rng.choice(SEVERITIES), 3,
                               rng.randrange(1, rows['assets'] + 1), 2, created) for n in range(1, rows['incidents'] + 1)])
            conn.executemany('INSERT INTO investigation_notes(incident_id,analyst_id,content,created_at) VALUES(?,?,?,?)',
                             [(rng.randrange(1, rows['incidents'] + 1), 2, f'Investigation note {n}', created)
                              for n in range(rows['notes'])])


def login_accounts():
    ids = range(5, HASAN_ROWS['users']['users'] + 1)
    step = len(ids) // LOGIN_USERS
    return list(ids[step - 1::step][:LOGIN_USERS])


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


# Services 1-3 (Hasan Nasrallah). Every response status is checked, so a run that silently failed
# cannot be mistaken for a fast one.

def expect(response, *statuses):
    if response.status_code not in statuses:
        raise AssertionError(f'{response.request.method} {response.request.url}: {response.status_code} {response.text}')
    return response


def users_workload(client):
    """Logins by username and e-mail (real PBKDF2 cost), unknown-account attempts, and profile reads."""
    rng = random.Random(SEED)
    url = '/Hassan-Nasrallah/users'
    for n, account in enumerate(login_accounts()):
        name = f'user{account}' if n % 2 else f'USER{account}@example.test'
        expect(client.post(url + '/login', json={'username': name, 'password': LOGIN_PASSWORD}), 200)
    for n in range(150):  # unknown accounts (typing errors, credential stuffing): no hash to verify
        expect(client.post(url + '/login', json={'username': f'nobody{n}', 'password': LOGIN_PASSWORD}), 401)
    for page in range(20):
        expect(client.get(url, params={'limit': 100, 'offset': page * 900}, headers=ADMIN), 200)
    for _ in range(100):
        expect(client.get(f'{url}/user{rng.randrange(5, 20_000)}', headers=ADMIN), 200)
    for _ in range(40):
        expect(client.get(url + '/session', headers=ADMIN), 200)


def assets_workload(client):
    """Create, update, read history, retrieve, list and search assets."""
    rng = random.Random(SEED)
    url = '/Hassan-Nasrallah/assets'
    rows = HASAN_ROWS['assets']['assets']
    for n in range(100):
        expect(client.post(url, headers=ADMIN, json={
            'name': f'Workload asset {n}', 'owner_id': 1, 'asset_type': 'Server', 'ip_address': f'192.0.2.{n + 1}',
            'operating_system': 'Linux', 'department': 'Finance', 'location': 'Beirut', 'criticality': 'High',
            'status': 'Active'}), 201)
    for _ in range(40):
        expect(client.put(f'{url}/{rng.randrange(1, rows)}', json={'location': 'Byblos'}, headers=ADMIN), 200)
    for _ in range(60):
        expect(client.get(f'{url}/{rng.randrange(1, rows)}/history', headers=ADMIN), 200)
    for _ in range(60):
        expect(client.get(f'{url}/{rng.randrange(1, rows)}', headers=ADMIN), 200)
    for page in range(10):
        expect(client.get(url, params={'limit': 100, 'offset': page * 900}, headers=ADMIN), 200)
    for _ in range(10):
        expect(client.get(url + '/search', params={'asset_type': 'Server', 'criticality': rng.choice(SEVERITIES)},
                          headers=ADMIN), 200)


def incidents_workload(client):
    """Report, investigate (notes), retrieve with notes, and list incidents."""
    rng = random.Random(SEED)
    url = '/Hassan-Nasrallah/incidents'
    rows = HASAN_ROWS['incidents']['incidents']
    for n in range(40):
        expect(client.post(url, headers=ADMIN, json={
            'title': f'Workload incident {n}', 'description': 'Profiling incident', 'category': 'Phishing',
            'severity': rng.choice(SEVERITIES), 'reporter_id': 1, 'asset_id': rng.randrange(1, 1000)}), 201)
    for n in range(40):
        expect(client.post(f'{url}/{rng.randrange(1, rows)}/notes', json={'content': f'Workload note {n}'},
                           headers=ADMIN), 201)
    for _ in range(200):
        expect(client.get(f'{url}/{rng.randrange(1, rows)}', headers=ADMIN), 200)
    for page in range(20):
        expect(client.get(url, params={'limit': 100, 'offset': page * 900}, headers=ADMIN), 200)


# --------------------------------------------------------------------------- measurement

def environment():
    return {'python': platform.python_version(), 'platform': platform.platform(),
            'processor': platform.processor(), 'logical_cpus': psutil.cpu_count(),
            'memory_gib': round(psutil.virtual_memory().total / 2 ** 30, 1), 'threat_rows': THREATS,
            'audit_rows': LOGS, 'seed': SEED, 'measured_at': datetime.now(timezone.utc).isoformat()}


def prepare(service, stack, inline):
    """Return (client, workload, line targets, memory targets) for one service."""
    from app import logs, reports, threats, users, assets, incidents, vulnerabilities
    if service in ('vulnerabilities', 'notifications', 'playbooks'):
        from scripts.sprint2.profile_joseph import prepare as prepare_joseph
        return prepare_joseph(service, inline)
    if service == 'threats':
        return inline(threats.app), threats_workload, [threats.search, threats.all_records, threats.update], \
            [threats.all_records]
    if service == 'logs':
        return inline(logs.app), logs_workload, [logs.search, logs.by_user, logs.create], [logs.search]
    if service == 'users':
        return inline(users.app), users_workload, [users.login, users.list_users, users.retrieve], [users.login]
    if service == 'assets':
        return inline(assets.app), assets_workload, [assets.create, assets.asset_history, assets.update], [assets.create]
    if service == 'incidents':
        return inline(incidents.app), incidents_workload, [incidents.retrieve, incidents.check_access, incidents.notes], \
            [incidents.retrieve]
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
        if service in HASAN_ROWS:
            seed_hasan(service)
        if service in ('vulnerabilities', 'notifications', 'playbooks'):
            from scripts.sprint2.profile_joseph import seed
            seed(service)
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

    summary = {'service': service, 'label': label,
               'environment': environment() | ({'dataset': HASAN_ROWS[service]} if service in HASAN_ROWS else
                   {'dataset': __import__('scripts.sprint2.profile_joseph', fromlist=['ROWS']).ROWS[service]}
                   if service in ('vulnerabilities', 'notifications', 'playbooks') else {}),
               'workload_seconds': {'runs': [round(t, 4) for t in timings], 'median': round(statistics.median(timings), 4),
                                    'min': round(min(timings), 4)},
               'memory_mib': {'baseline': round(samples[0], 2), 'peak': round(max(samples), 2),
                              'growth': round(max(samples) - samples[0], 2)}}
    (out / 'summary.json').write_text(json.dumps(summary, indent=2), encoding='utf-8')
    print(f'{service} [{label}] median {summary["workload_seconds"]["median"]:.3f}s over 5 runs '
          f'(min {summary["workload_seconds"]["min"]:.3f}s); peak memory {summary["memory_mib"]["peak"]:.1f} MiB '
          f'(+{summary["memory_mib"]["growth"]:.1f} MiB) -> {out}')
    return summary


ALL = ['users', 'assets', 'incidents', 'threats', 'logs', 'reports', 'vulnerabilities', 'notifications', 'playbooks']


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('service', choices=ALL + ['all'])
    parser.add_argument('--label', default='current', help='output folder name, e.g. before or after')
    args = parser.parse_args()
    for service in (ALL if args.service == 'all' else [args.service]):
        run(service, args.label)


if __name__ == '__main__':
    sys.exit(main())
