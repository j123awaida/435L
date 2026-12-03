"""Build Hasan Nasrallah's Sprint II report sections (Services 1-3) as a Word file.

    python -m scripts.sprint2.build_hasan_report

Headings follow the shared report so Mohamad can paste each section into its placeholder. Figures
are console captures made by capture_hasan.ps1; every number is read from generated files (JUnit and
coverage XML in evidence/sprint2/reports, profiling summaries), so the text cannot drift from them.
Output: docs/sprint2/Hasan-Nasrallah-Sprint2-Sections.docx
"""
import re
from pathlib import Path
from scripts.sprint2 import build_report as base

base.ME = ME = 'Hasan Nasrallah'
base.SHOTS = Path('evidence/sprint2/screenshots/hasan')
OUTPUT = Path('docs/sprint2/Hasan-Nasrallah-Sprint2-Sections.docx')
REPORTS = Path('evidence/sprint2/reports')
COLLECTION = 'postman/Hasan-Sprint2-Services-1-2-3.postman_collection.json'
S1, S2, S3 = 'Service 1 (Users and Identity)', 'Service 2 (Asset Management)', 'Service 3 (Incident Management)'
ALL = 'Services 1-3 (Users and Identity, Asset Management, Incident Management)'
# id, label, short title, folder, profile name, container port, hot function, hot line before, hot line after
SERVICES = [
    ('hs1', S1, 'Service 1 Users and Identity', 'services/identity', 'users', 8000, 'login', 'user = db.execute',
     'user = find_login_account'),
    ('hs2', S2, 'Service 2 Asset Management', 'services/asset_management', 'assets', 8002, 'create', 'next_id = db.execute',
     'next_id = db.execute'),
    ('hs3', S3, 'Service 3 Incident Management', 'services/incident_management', 'incidents', 8003, 'retrieve',
     "record['investigation_notes']", "record['investigation_notes']"),
]


# --------------------------------------------------------------------------- evidence readers

def report_xml(profile):
    """(JUnit counts, coverage) of the last PyBuilder run, saved before make clean removed target/."""
    folder = REPORTS / profile
    root = base.ElementTree.parse(folder / 'pytest.xml').getroot()
    suite = root if root.tag == 'testsuite' else root.find('testsuite')
    total, failures, errors, skipped = (int(suite.get(k, 0)) for k in ('tests', 'failures', 'errors', 'skipped'))
    tests = {'total': total, 'passed': total - failures - errors - skipped, 'failed': failures + errors, 'skipped': skipped}
    cover = base.ElementTree.parse(folder / 'coverage.xml').getroot()
    return tests, {'line': float(cover.get('line-rate')) * 100, 'branch': float(cover.get('branch-rate')) * 100}


def line_ms(profile, label, text):
    """Total milliseconds line_profiler attributed to the line containing `text`."""
    content = (base.PROFILES / profile / label / 'line_profile.txt').read_text(encoding='utf-8')
    for line in content.splitlines():
        match = re.match(r'\s*\d+\s+\d+\s+([\d.]+)\s+[\d.]+\s+([\d.]+)\s+(.*)', line)
        if match and text in match.group(3):
            return float(match.group(1)), float(match.group(2))
    raise SystemExit(f'{profile}/{label}: no profiled line contains {text!r}')


def change(before, after):
    return f'{(after - before) / before * 100:+.1f}%'


# --------------------------------------------------------------------------- sections

def overview(r):
    r.heading('3. Sprint II Overview', 1)
    r.heading(f'Sprint II overview - Services 1-3 ({ME})', 2)
    r.para('My scope is Service 1 Users and Identity Management, Service 2 Asset Management and Service 3 Incident '
           'Management, all under the prefix /Hassan-Nasrallah. Sprint II keeps their Sprint I behavior and adds '
           'the engineering around it: repeatable builds, isolated tests, containers, measured performance, a consistent '
           'error policy and three professional enhancements.')
    r.bullets([
        ('Build automation: ', 'one PyBuilder build.py and one Makefile per service, producing a wheel and source distribution.'),
        ('Automated testing: ', 'one Pytest suite per service on a throwaway database: '
         + '; '.join(f'{title} {report_xml(p)[0]["total"]} tests' for _, _, title, _, p, *_ in SERVICES) + '.'),
        ('Containerization: ', 'one Dockerfile per service and the team Compose deployment (host ports 18000, 18002 and 18003).'),
        ('Profiling and optimization: ', 'cProfile, line_profiler and memory_profiler on a seeded workload, with one measured '
                                         'optimization in each service.'),
        ('HTTP status codes: ', '400, 401, 403, 404, 409, 500 and 503 with one error body, demonstrated with Postman/Newman.'),
        ('Professional enhancements: ', 'Multi-Factor Authentication (Service 1), Health and Readiness Checks (Services 1-3) '
                                        'and Saved Investigations / Favorites (Service 3).'),
    ])


def build_section(r):
    r.heading('4. Automated Build: PyBuilder and Makefile', 1)
    r.heading(f'PyBuilder and Makefile - Services 1-3 ({ME})', 2)
    r.para('The nine services share one app package. Each of my build directories therefore stages only the modules that its '
           'service imports, plus the SQL schema files that db.initialize() executes, into a generated and git-ignored '
           'src/main/python/app folder. The shared package remains the single source of truth, and each wheel '
           'contains one service only.')
    r.table([['build.py element', 'Purpose'],
             ['python.core, python.install_dependencies, python.distutils', 'Lifecycle tasks; build and test virtual environments with pinned dependencies; wheel and sdist.'],
             ['name, version, summary, authors, license, requires_python', 'Metadata written into the distribution.'],
             ['@init initialize()', 'Stages the modules and schemas, declares dependencies and includes the SQL files as package data.'],
             ['@after("run_unit_tests") run_pytest()', 'Runs the service suite with branch coverage inside the build environment, writes pytest.xml, pytest.log and coverage.xml, and fails the build if a test fails.'],
             ['default_task', 'clean, run_unit_tests, publish.']], widths=[6, 11])
    r.table([['Makefile target', 'What it does'],
             ['help / install', 'Lists the targets / installs runtime, build and profiling requirements.'],
             ['build / package', 'Full PyBuilder lifecycle / wheel and sdist without the tests.'],
             ['test / coverage', 'Verbose Pytest run / line and branch coverage with an HTML report.'],
             ['profile', 'cProfile, line_profiler and memory_profiler on the service workload.'],
             ['run / docker-build / docker-run', 'Local uvicorn server / service image / one container.'],
             ['clean', 'Removes target/, src/, htmlcov/ and coverage data.']], widths=[5, 12])
    for key, label, title, folder, name, port, *_ in SERVICES:
        tests, _ = report_xml(name)
        r.heading(f'{title} - build evidence ({ME})', 2)
        r.file(f'{folder}/build.py', 29, 41, title=f'{folder}/build.py (staged modules and metadata)')
        req = 'Req. 1 PyBuilder and Makefile'
        r.shot(f'{key}-01-make-help', label, req, 'make help lists the Makefile targets',
               f'Run from {folder}. Every documented target is listed; make run serves this service on port {port}.')
        r.shot(f'{key}-02-make-build', label, req, 'make build runs the full PyBuilder lifecycle',
               f'The end of the pyb run: the Pytest suite inside the build environment ({tests["passed"]} passed, {tests["failed"]} failed, '
               f'{tests["skipped"]} skipped), the per-file coverage, the wheel and sdist being built and checked, and the BUILD '
               'SUCCESSFUL summary with the duration of each task.')
        r.shot(f'{key}-03-build-artifacts', label, req, 'contents of the generated files',
               'The wheel and sdist in target/dist, the files inside the wheel (only the modules of this service, the '
               'SQL schemas and the metadata) and the generated reports in target/reports.')
        r.shot(f'{key}-04-make-clean', label, req, 'make clean removes generated output',
               'After make clean only committed files remain, so the next build starts from a known state.')
    r.para('Limitation: the first build spends most of its time creating virtual environments and downloading packages. The '
           'staging step exists because the team kept one shared app package.', italic=True)


TESTS = {
    'users': ['RFC 6238 test vector for the TOTP implementation, the drift window (one step either side is accepted, two steps '
              'is refused) and malformed codes, all parametrized at the boundary.',
              'Replay protection: a code that was accepted once is refused, at login and as a step-up.',
              'Registration rules with pytest.raises; final-administrator protection; session revocation on a role change.',
              'Every status code (400, 401, 403, 404, 409, 500, 503), including that a 500 leaks no internals.',
              'Optimization: login by username or e-mail in any letter case, and a query-plan test that no account table is scanned.'],
    'assets': ['IPv4/IPv6 canonicalization and invalid-field boundaries with pytest.raises.',
               'Immutable history: an initial snapshot, before/after snapshots on update, and history that survives deletion.',
               'A deleted identifier is never reused, and the first asset of an empty database is number 1.',
               'Relationship-scoped reads for analysts, pagination limits and every status code.',
               'Optimization: query-plan test that the next identifier and the history endpoint use the new index.'],
    'incidents': ['One-step lifecycle with the resolution date stamped by the server; closed incidents refuse notes.',
                  'Visibility by role, and private notes hidden from employees.',
                  'Assignment queues exactly one notification; a stuck outbox degrades readiness without failing it.',
                  'Favorites: live status, duplicates (409), visibility (403), ownership and unknown items (404).',
                  'Optimization: query-plan test that notes are read through the new index without sorting.'],
}


def testing_section(r):
    r.heading('5. Automated Testing with Pytest', 1)
    r.heading(f'Pytest - Services 1-3 ({ME})', 2)
    r.para('Strategy: each service has its own suite and pytest.ini. The fixtures in services/testing_support.py give every '
           'test a new SQLite file in pytest\'s tmp_path, with one user per role and fixed tokens of which only the hash is stored. The '
           'demonstration database is never opened. Unit tests check models and the TOTP code directly; API tests '
           'use FastAPI\'s TestClient. Sprint I\'s tests/test_hassan_services.py (28 tests) is unchanged and still passes.')
    rows = [['Service', 'Tests', 'Passed', 'Failed', 'Skipped', 'Line coverage', 'Branch coverage']]
    for _, _, title, _, name, *_ in SERVICES:
        t, c = report_xml(name)
        rows.append([title, t['total'], t['passed'], t['failed'], t['skipped'], f'{c["line"]:.0f}%', f'{c["branch"]:.0f}%'])
    r.table(rows, widths=[5.4, 1.5, 1.6, 1.6, 1.6, 2.5, 2.8])
    for key, label, title, folder, name, *_ in SERVICES:
        t, c = report_xml(name)
        r.heading(f'{title} - tests ({ME})', 2)
        r.bullets(TESTS[name])
        r.shot(f'{key}-05-pytest-verbose-top', label, 'Req. 2 Pytest', 'verbose run, test names and parameters',
               f'Beginning of the run in {folder}: one line per test case, with its boundary value in brackets.')
        r.shot(f'{key}-06-make-test', label, 'Req. 2 Pytest', 'make test, final results and totals',
               f'End of make test: {t["passed"]} passed, {t["failed"]} failed, {t["skipped"]} skipped.')
        r.shot(f'{key}-07-make-coverage', label, 'Req. 2 Pytest and Req. 4 Coverage', 'make coverage, line and branch coverage',
               f'Branch coverage over the modules of the service ({c["line"]:.0f}% of lines and {c["branch"]:.0f}% of branches in the PyBuilder '
               'report). The Missing column lists the lines that no test executes.')


def docker_section(r):
    r.heading('6. Docker and Containerization', 1)
    r.heading(f'Docker - Services 1-3 ({ME})', 2)
    req = 'Req. 3 Docker'
    r.bullets([
        ('Images: ', 'python:3.11-slim, a dependency layer before the code, only the imported modules, and an unprivileged user (uid 10001).'),
        ('Health: ', 'HEALTHCHECK probes /Hassan-Nasrallah/ready, so a container is healthy only if it can really serve requests.'),
        ('Network and ports: ', 'private bridge network with service-name DNS; host ports 18000, 18002 and 18003 map to 8000, 8002 and 8003.'),
        ('Storage: ', 'the SQLite file is on the named volume mohammad-security-data and survives container removal.'),
        ('Configuration: ', 'environment variables with safe defaults; no secret is in an image or in Git. Demo passwords are random and stored as PBKDF2 hashes.'),
        ('Start order: ', 'assets and incidents wait until identity is healthy.'),
    ])
    r.file('services/identity/Dockerfile', 5, None, title='services/identity/Dockerfile (Services 2 and 3 differ in port, modules and requirements)')
    r.shot('hd-11-compose-config', S1, req, 'resolved Compose configuration', 'docker compose config, filtered to the identity service: build context, '
           'environment with variable references instead of values, the published port, the volume and the private network.')
    r.shot('hd-01-compose-build', S1, req, 'docker compose build identity', 'BuildKit output for the identity image. Unchanged layers come from '
           'the cache, which is the reason for installing dependencies before copying code.')
    for key, label, _, folder, *_ in SERVICES:
        r.shot(f'{key}-08-make-docker-build', label, req, 'make docker-build', f'The Makefile target in {folder} builds the service image from the repository root.')
    r.shot('hd-02-images', ALL, req, 'docker images', 'The team images, including identity, asset-management and incident-management, with tag, id and size.')
    r.shot('hd-03-up-and-ps', ALL, req, 'docker compose up and ps', 'The three containers are up and healthy; the PORTS column shows the host-to-container mapping.')
    r.shot('hd-04-network', ALL, req, 'private network and container-to-container call', 'Each container has its own address on '
           'mohammad-security-net. The last line is a request from inside the incidents container to http://identity:8000 by service name.')
    r.shot('hd-05-volume', S1, req, 'persistent named volume', 'The named volume and its mount point, and the database inside /srv/data owned by the unprivileged service user.')
    r.shot('hd-06-ports', ALL, req, 'port mapping verified from the host', 'Each service answers 200 on its host port; docker compose port confirms each mapping.')
    r.shot('hd-07-environment', S1, req, 'environment configuration without secrets', 'The environment of the running container and of '
           'the image: paths, timeouts and feature switches only. No password, token or key appears.')
    r.shot('hd-08-logs', ALL, req, 'docker compose logs', 'Uvicorn access logs of the three containers, including the readiness probes of the health checks.')
    r.shot('hd-09-stop-restart', S1 + ' and ' + S3, req, 'stop, start and restart', 'incidents is stopped (Exited), started again and healthy; identity is then restarted and becomes healthy.')
    r.shot('hd-10-persistence', S2, req, 'data survives container removal', 'The asset count is read, the container is removed and recreated, and the same count is read again from the volume.')


PROFILE_TEXT = {
    'users': ('Two indexed login lookups', 'Login searched WHERE u.username=? OR p.email=?. An OR across two joined tables cannot use the unique index of '
              'either, so every login scanned all 20,000 accounts. find_login_account() now looks up the username and, only if that '
              'finds nothing, the e-mail; each lookup uses an existing unique index. Usernames cannot contain @, so the two never overlap.'),
    'assets': ('Two MAX() lookups and an index', 'Creating an asset computed MAX(id) over a UNION ALL of assets and the whole asset_history table, so each insert read '
               'every row of both. It now takes two separate MAX() values, each read from one end of an index, with a new index '
               'asset_history(asset_id). The history endpoint filters on the same column and benefits from the same index.'),
    'incidents': ('Index on notes by incident', 'Retrieving an incident selected its notes by incident_id without an index, so every read scanned all 60,000 notes. The new '
                  'index investigation_notes(incident_id) returns only the notes of that incident, already in id order.'),
}


def profiling_section(r):
    r.heading('7. Performance, Memory and Coverage Profiling', 1)
    r.heading(f'Profiling - Services 1-3 ({ME})', 2)
    env = base.profile('users', 'after')['environment']
    r.para('I extended scripts/sprint2/profile_services.py with three workloads. Each one drives the real FastAPI application on a new database that '
           f'is seeded deterministically (seed {env["seed"]}), after a warm-up run. Every response status is checked, so a run that failed could not look fast.')
    r.bullets([('Service 1: ', '20,000 users with profiles; 8 successful logins (username and e-mail, real PBKDF2), 150 logins with unknown accounts, 20 list pages, 100 profile reads and 40 session checks.'),
               ('Service 2: ', '20,000 assets and 40,000 history rows; 100 creates, 40 updates, 60 history reads, 60 retrievals, 10 list pages and 10 searches.'),
               ('Service 3: ', '1,000 assets, 20,000 incidents and 60,000 notes; 40 reports, 40 notes, 200 retrievals and 20 list pages.')])
    r.para(f'Environment: Python {env["python"]}, {env["platform"]}, {env["logical_cpus"]} logical CPUs, {env["memory_gib"]} GiB RAM. '
           'Tools: wall clock (median of five runs), cProfile, line_profiler, memory_profiler and coverage.py (Section 5). The harness runs '
           'the service on the main thread, because the profilers observe only the thread they run in.')
    rows = [['Service', 'Optimization', 'Workload median', 'Change', 'Hot function (line_profiler)', 'Optimized line', 'Peak memory (MiB)']]
    for _, _, title, _, name, _, function, hot_before, hot_after in SERVICES:
        b, a = base.profile(name, 'before'), base.profile(name, 'after')
        tb, ta = b['workload_seconds']['median'], a['workload_seconds']['median']
        fb, fa = base.function_seconds(name, 'before', function), base.function_seconds(name, 'after', function)
        lb, la = line_ms(name, 'before', hot_before)[0], line_ms(name, 'after', hot_after)[0]
        rows.append([title, PROFILE_TEXT[name][0], f'{tb:.2f} -> {ta:.2f} s', change(tb, ta), f'{function}(): {fb:.2f} -> {fa:.2f} s ({change(fb, fa)})',
                     f'{lb:,.0f} -> {la:,.0f} ms', f'{b["memory_mib"]["peak"]:.1f} -> {a["memory_mib"]["peak"]:.1f}'])
    r.table(rows, widths=[2.5, 2.7, 2.5, 1.5, 3.6, 2.4, 2.2], size=8)
    for key, label, title, _, name, _, function, hot_before, hot_after in SERVICES:
        b, a = base.profile(name, 'before')['workload_seconds'], base.profile(name, 'after')['workload_seconds']
        lb, pb = line_ms(name, 'before', hot_before)
        la, _ = line_ms(name, 'after', hot_after)
        r.heading(f'{title} - profiling and optimization ({ME})', 2)
        r.para(PROFILE_TEXT[name][1], bold_prefix='Finding and fix: ')
        r.para(f'The line took {lb:,.0f} ms, {pb:.1f}% of {function}(), before the change and {la:,.0f} ms after it. The median workload went from '
               f'{b["median"]:.2f} s to {a["median"]:.2f} s ({change(b["median"], a["median"])}). Runs before: {b["runs"]}. Runs after: {a["runs"]}.', bold_prefix='Measured result: ')
        r.shot(f'{key}-09-make-profile', label, 'Req. 4 Profiling', 'make profile, repeatable profiling run',
               'The harness finishes the timed, CPU, line and memory passes and writes its reports; the summary gives median time and peak memory. This '
               'demonstration run is labelled current and is separate from the before and after measurements; its time differs because the machine load differs.')
        r.shot(f'{key}-10-cprofile-before', label, 'Req. 4 CPU profiling', 'cProfile before the optimization',
               'Functions by internal time before the change. ' + ('PBKDF2 password hashing is first, by design; SQLite execute is second and contains the account scan.'
               if name == 'users' else 'SQLite calls dominate.'))
        r.para('line_profiler before (excerpt of the generated file):', italic=True)
        r.code(base.line_excerpt(base.PROFILES / name / 'before' / 'line_profile.txt', function, 8), size=6)
        r.shot(f'{key}-11-cprofile-after', label, 'Req. 4 CPU profiling', 'cProfile after the optimization', 'The identical workload after the change: the time spent in SQLite calls is lower.')
        r.para('line_profiler after (excerpt):', italic=True)
        r.code(base.line_excerpt(base.PROFILES / name / 'after' / 'line_profile.txt', function, 8), size=6)
        for stage in ('before', 'after'):
            r.para(f'memory_profiler {stage} (excerpt):', italic=True)
            r.code(base.memory_excerpt(base.PROFILES / name / stage / 'memory_profile.txt', 6), size=6)
        r.shot(f'{key}-14-compare', label, 'Req. 4 Before-and-after comparison', 'measurements compared',
               'compare_profiles.py prints all five runs before and after, the hot function, memory and the top internal-time entries from the saved files.')
    users_before, users_after = base.profile('users', 'before')['workload_seconds'], base.profile('users', 'after')['workload_seconds']
    r.para('Limitations: the timings come from one laptop with background processes, so individual runs vary (all five are shown). Before and after were run one after the other with the project containers stopped. The Service 1 workload '
           f'changes by {change(users_before["median"], users_after["median"])} (runs before {min(users_before["runs"]):.2f}-{max(users_before["runs"]):.2f} s, '
           f'after {min(users_after["runs"]):.2f}-{max(users_after["runs"]):.2f} s): password hashing dominates a successful login and must stay expensive. '
           'The clear evidence there is the lookup line and the query plan. No memory improvement is claimed: peak memory changed by at most a few MiB, and '
           'memory growth between runs is not consistent. The two new indexes add a small cost to each insert. '
           'They are part of requirement 4, not an enhancement: Database Indexing is Mohamad\'s enhancement for Services 4 and 5.', italic=True)


def http_section(r):
    r.heading('8. HTTP Status Codes and Error Handling', 1)
    r.heading(f'HTTP status codes - Services 1-3 ({ME})', 2)
    req = 'Req. 5 HTTP status codes'
    r.table([['Code', 'Returned in Services 1-3 when', 'Example'],
             ['400 Bad Request', 'Validation fails, the JSON is malformed or a business rule on the input is broken (replaces FastAPI\'s 422).', 'Weak password; invalid IP; unknown severity'],
             ['401 Unauthorized', 'The caller is not authenticated. WWW-Authenticate: Bearer is sent.', 'Wrong password; no token; missing MFA code'],
             ['403 Forbidden', 'The caller is known but the role or ownership does not allow it. The denial is audited.', 'Employee lists users; employee reports as someone else'],
             ['404 Not Found', 'The record or route does not exist.', 'Unknown username, asset or incident'],
             ['409 Conflict', 'The request conflicts with the current state.', 'Duplicate username; asset with incidents; skipped lifecycle step'],
             ['500 Internal Server Error', 'Anything unexpected; generic message and request_id only.', 'Injected RuntimeError'],
             ['503 Service Unavailable', 'The database is locked or cannot be opened; Retry-After is sent.', 'Exclusive lock held by another process']], widths=[3.4, 8.2, 5.4], size=8)
    r.para('app/errors.py is installed on my three applications. Every error has the same body: status, code, error, message, path and request_id, plus errors[] for '
           'validation failures and dependency for 503. An unexpected exception is logged on the server with its traceback and request id, and the client '
           'receives only "An unexpected error occurred. Quote the request_id when reporting it." The 500 is demonstrated with an administrator-only '
           'route that exists only when ENABLE_FAULT_INJECTION=true.')
    r.para(f'The Postman collection {COLLECTION} runs against the Docker deployment with Newman, Postman\'s command-line runner. A collection script prints the '
           'request, the status and the response body. Login and setup requests are summarized by name and status, and passwords, tokens and MFA secrets are masked.', italic=True)
    shots = [
        ('hh-s1-201-200', S1, '201 Created and 200 OK', 'Public registration creates an employee (201) and an existing profile is read (200): the success baseline.'),
        ('hh-s1-400-invalid-registration', S1, '400 invalid registration', 'The username, e-mail and password are invalid. errors[] has one entry per field, so the client can correct all of them.'),
        ('hh-s1-400-malformed-json', S1, '400 malformed JSON', 'The document is truncated and cannot be parsed, so no field is even examined.'),
        ('hh-s1-401-wrong-password', S1, '401 wrong password', 'The message does not reveal whether the username or the password was wrong.'),
        ('hh-s1-401-no-token', S1, '401 missing token', 'Without a token the server does not know the caller; WWW-Authenticate names the scheme.'),
        ('hh-s1-403', S1, '403 employee lists users', 'The employee is authenticated, so this is not 401; the role simply does not permit it.'),
        ('hh-s1-404', S1, '404 unknown user', 'An authorized administrator asks for a username that does not exist.'),
        ('hh-s1-409', S1, '409 duplicate username', 'The request is well formed, but the username is already taken.'),
        ('hh-s2-201-200', S2, '201 Created and 200 OK', 'An asset is created (201), and its history already holds the immutable first snapshot (200).'),
        ('hh-s2-400', S2, '400 invalid IP address', '999.1.1.1 is not an IP address; errors[] names the field.'),
        ('hh-s2-401-403', S2, '401 and 403', 'No token gives 401. An analyst, who is authenticated, may not create assets: 403.'),
        ('hh-s2-404', S2, '404 unknown asset', 'Asset 999999 does not exist.'),
        ('hh-s2-409', S2, '409 delete an asset with incidents', 'The setup request reports an incident on the asset. The foreign key then protects the asset from deletion.'),
        ('hh-s3-201-200', S3, '201 Created and 200 OK', 'An employee reports an incident (201) and tracks it (200).'),
        ('hh-s3-400', S3, '400 invalid severity', 'The severity is not one of the allowed values, which the message lists.'),
        ('hh-s3-401-403', S3, '401 and 403', 'No token gives 401. An employee who sets another user as reporter gets 403.'),
        ('hh-s3-404', S3, '404 unknown incident', 'Incident 999999 does not exist.'),
        ('hh-s3-409', S3, '409 skipped lifecycle step', 'Open cannot jump to Resolved; the lifecycle advances one step at a time.'),
        ('hh-500-s1', S1, '500 unexpected error', 'The injected exception message contains a database path, but the client sees only the generic message and request_id.'),
        ('hh-500-s2', S2, '500 unexpected error', 'The same policy in Service 2.'),
        ('hh-500-s3', S3, '500 unexpected error', 'The same policy in Service 3.'),
        ('hh-500-server-log', S1, '500 server-side diagnostics', 'The container log keeps the exception and the request id for operators. The injected path is visible here only.'),
        ('hh-503-s1-database-locked', S1, '503 database locked', 'After login, hold_database_lock.py takes an exclusive lock. The write waits 3 s (DATABASE_BUSY_TIMEOUT) and then gets 503 with Retry-After instead of hanging.'),
        ('hh-503-s2-database-locked', S2, '503 database locked', 'The same condition in Service 2; dependency names the database.'),
        ('hh-503-s3-database-locked', S3, '503 database locked', 'The same condition in Service 3. When the lock is released, writes succeed again.'),
    ]
    for name, label, operation, explanation in shots:
        r.shot(name, label, req, operation, explanation, width=16.5)


def enhancement_facts(r, target, design, implementation):
    r.para(ME, bold_prefix='Owner: ')
    r.para(target, bold_prefix='Target service: ')
    r.heading(f'Design ({ME})', 2)
    r.bullets(design)
    r.heading(f'Implementation ({ME})', 2)
    r.para(implementation)
    r.heading(f'Demonstration and evidence ({ME})', 2)


def enhancement1(r):
    req = 'Enhancement 1 Multi-Factor Authentication'
    r.heading('9. Professional Enhancement 1 - Multi-Factor Authentication', 1)
    enhancement_facts(r, S1, [
        ('Standard: ', 'TOTP (RFC 6238) with HMAC-SHA1, 30-second steps and six digits, so any authenticator app works.'),
        ('Enrollment: ', 'a secret is issued once; MFA starts only after a valid code proves that the user holds it.'),
        ('Login: ', 'when MFA is enabled, the password alone is refused.'),
        ('Step-up: ', 'deleting users and changing roles need a fresh code in X-MFA-Code.'),
        ('Replay protection: ', 'the last accepted time step is stored, and an equal or older step is refused.'),
        ('Policy: ', 'MFA_REQUIRED_ROLES forces the listed roles to enroll before sensitive operations.')],
        'app/mfa.py implements TOTP with the standard library and compares codes in constant time. app/users.py adds /users/mfa/enroll, /users/mfa/activate and '
        '/users/mfa/status and checks the code inside the login transaction; the table user_mfa is in app/sprint2_hasan.sql. '
        'The demonstrations use a separate mfa.admin account, created through registration by an administrator, so the shared admin keeps working. The '
        'Postman script computes the codes as an authenticator app would.')
    for name, operation, text in [
        ('mfa-01-enroll-activate', 'enrollment and activation', 'Enrollment returns the secret (masked here). A wrong code gives 400 and leaves MFA off; the right code gives 200 and enabled becomes true.'),
        ('mfa-02-login-refused', 'login refused', 'With the correct password but no code the answer is 401 "MFA code required"; with a wrong code it is 401 "Invalid or expired MFA code".'),
        ('mfa-03-login-and-replay', 'login accepted and replay refused', 'The right code gives 200. Sending exactly the same code again gives 401, although it is still inside its time window.'),
        ('mfa-04-step-up-role', 'step-up for a role change', 'With a valid session but no X-MFA-Code the role change gets 401; with a fresh code it gets 200.'),
        ('mfa-05-step-up-delete', 'step-up for a deletion', 'DELETE /users/{id} is refused without the code (401) and succeeds with it (200).'),
        ('mfa-06-required-role', 'MFA required for a role', 'The container runs with MFA_REQUIRED_ROLES=admin. The administrator has not enrolled, so the deletion gets 403, and the last request shows that the user still exists.'),
        ('mfa-07-audit-log', 'audit trail', 'Enrollment, activation, rejected second factors, failed step-ups and the refused deletion are all recorded with user and time. No code or secret is logged.'),
        ('mfa-08-unit-tests', 'automated tests', 'The tests of the TOTP code, enrollment, login, replay, step-up and required roles, all passing.')]:
        r.shot(name, S1, req, operation, text)
    r.para('Result: a stolen password alone is no longer enough for an enrolled account, and a stolen session alone cannot delete users or change roles.')
    r.para('Limitations: the secret is stored unencrypted in the database, because the server must compute codes; there are no recovery codes; and failed codes are audited but not '
           'rate limited. Encryption with an external key, recovery codes and a lockout would be the next steps.', italic=True)


def enhancement2(r):
    req = 'Enhancement 2 Health and Readiness Checks'
    r.heading('10. Professional Enhancement 2 - Health and Readiness Checks', 1)
    enhancement_facts(r, ALL, [
        ('Liveness: ', 'GET /health (Sprint I) says that the process is running.'),
        ('Readiness: ', 'GET /ready says whether the instance can serve real requests now: 200 when every check passes, otherwise 503 with Retry-After.'),
        ('Checks: ', 'database answers, the required tables exist, a write lock can be taken; Service 3 also checks the age of pending notifications.'),
        ('Degraded: ', 'an old notification backlog is reported, but does not fail readiness, because incidents can still be served.'),
        ('Safety: ', 'the probe needs no token and returns only check names, short reasons and durations.')],
        'app/health.py installs /ready on the three applications with the tables that each one needs. Each check uses its own connection with a one-second timeout. The Docker HEALTHCHECK of each image '
        'calls it every 10 s, with three retries. READINESS_OUTBOX_MAX_AGE_SECONDS (default 300) sets the backlog limit.')
    for name, label, operation, text in [
        ('ready-01-all-pass', ALL, 'all checks pass', 'The three services answer 200 and ready, with the duration of every check. Service 3 also shows its notification outbox. The notification worker had delivered the earlier backlog.'),
        ('ready-02-not-ready', S1, 'database locked', 'While the lock is held, /ready answers 503 with writable: fail (the exclusive lock blocks the schema read too) and Retry-After. /health stays 200: the process is alive but not ready.'),
        ('ready-03-degraded', S3, 'degraded by a stuck notification backlog', 'The limit is set to 10 s and Joseph\'s notification service and worker are not running. The pending assignment exceeds the limit: status degraded, still 200.'),
        ('ready-04-docker-health', ALL, 'Docker health follows readiness', 'docker compose ps before, during and after a 75-second lock: healthy, then unhealthy, then healthy again without a restart.'),
        ('ready-05-unit-tests', ALL, 'automated tests', 'The readiness tests of the three services, all passing.')]:
        r.shot(name, label, req, operation, text)
    r.para('Result: Docker and any load balancer can distinguish "running" from "able to serve", and an operator sees which dependency is the problem.')
    r.para('Limitations: a long write by another service can fail one probe, so three failures are required; the probe does not test other services over HTTP; Docker alone marks a container unhealthy but does not restart it.', italic=True)


def enhancement3(r):
    req = 'Enhancement 3 Saved Investigations / Favorites'
    r.heading('11. Professional Enhancement 3 - Saved Investigations / Favorites', 1)
    enhancement_facts(r, S3, [
        ('Purpose: ', 'an analyst keeps a personal list of incidents and assets to return to, with an optional note.'),
        ('Visibility: ', 'a user can save only what the normal retrieval rules let them see (403 otherwise).'),
        ('Ownership: ', 'the list shows only the caller\'s items, and only the owner can remove one.'),
        ('Live data: ', 'the bookmark stores a reference; title, status and severity are read when the list is requested.'),
        ('Uniqueness: ', 'a database constraint and a 409 prevent saving the same item twice.')],
        'app/incidents.py adds POST, GET and DELETE /Hassan-Nasrallah/favorites, reusing the incident visibility rule. The table favorites in app/sprint2_hasan.sql has UNIQUE(user_id, item_type, item_id).')
    for name, operation, text in [
        ('fav-01-save-and-list', 'save, list and live status', 'The analyst saves an assigned incident (201) and sees it as Open. The incident is then advanced, and the same bookmark shows Under Investigation.'),
        ('fav-02-rules', 'conflict, visibility and unknown item', 'Saving it again gives 409, saving an incident that is not assigned to the analyst gives 403, and an unknown incident gives 404.'),
        ('fav-03-ownership', 'ownership and removal', 'The employee\'s own list does not contain the analyst\'s bookmark, and deleting it gives 403. The analyst deletes it (200) and the list is empty.'),
        ('fav-04-unit-tests', 'automated tests', 'The favorites tests, all passing.')]:
        r.shot(name, S3, req, operation, text)
    r.para('Result: each user has a private, access-controlled list that always shows current data.')
    r.para('Limitations: a bookmark stays in the list if the incident is later reassigned, so its owner still sees the title, status and severity, but retrieving the incident itself is refused; '
           'bookmarks cannot be shared or put into folders.', italic=True)


def enhancements(r):
    enhancement1(r)
    enhancement2(r)
    enhancement3(r)


def limitations(r):
    r.heading('12. Limitations and Lessons Learned', 1)
    r.heading(f'Limitations and lessons learned - Services 1-3 ({ME})', 2)
    r.bullets([
        'A profile must be read in context: for login, the largest entry (password hashing) is intentional, and the useful finding was the second entry.',
        'A query can be slow although every column has an index: the OR across two tables made both indexes unusable.',
        'Measurements must be taken under the same conditions: my first runs overlapped Docker work and a changing machine load, so I discarded them and measured before and after back to back with the project containers stopped.',
        'Liveness and readiness answer different questions; a locked database showed a process that was alive and not ready.',
        'Writing the audit entry after releasing the transaction matters in SQLite: otherwise the audit connection waits for the lock of its own request.',
        'All services share one SQLite file, so one exclusive lock affects all of them. A server database would remove this limit.'])


def references(r):
    r.heading('13. References', 1)
    r.bullets(['RFC 6238, TOTP: Time-Based One-Time Password Algorithm; RFC 4226, HOTP',
               'RFC 9110, HTTP Semantics (status codes, Retry-After)',
               'OWASP Multifactor Authentication Cheat Sheet, https://cheatsheetseries.owasp.org/',
               'FastAPI documentation, https://fastapi.tiangolo.com/',
               'PyBuilder, https://pybuilder.io/; GNU Make manual, https://www.gnu.org/software/make/manual/',
               'pytest, https://docs.pytest.org/; coverage.py, https://coverage.readthedocs.io/',
               'Python cProfile, https://docs.python.org/3/library/profile.html; line_profiler, https://github.com/pyutils/line_profiler; memory_profiler, https://pypi.org/project/memory-profiler/',
               'SQLite query planner, https://www.sqlite.org/queryplanner.html',
               'Docker HEALTHCHECK, https://docs.docker.com/reference/dockerfile/#healthcheck',
               'Postman and Newman, https://learning.postman.com/docs/collections/using-newman-cli/'])


def appendix(r):
    r.heading('Appendix - Git history', 1)
    r.shot('hgit-01-branch-and-history', ALL, 'Git history', 'my Sprint II branch and commits',
           'The commits on hasan/sprint-2-evidence on top of sprint2, followed by my commits in the repository.')


def closing(r):
    limitations(r)
    references(r)
    appendix(r)


def main():
    r = base.Report()
    r.heading('Sprint II sections - Services 1-3', 1)
    r.para(f'{ME} - Service 1 Users and Identity Management, Service 2 Asset Management, Service 3 Incident Management. The headings match the shared report.')
    for section in (overview, build_section, testing_section, docker_section, profiling_section, http_section, enhancements, closing):
        section(r)
    r.doc.save(OUTPUT)
    print(f'Saved {OUTPUT} with {r.figure} figures.')
    if base.MISSING:
        raise SystemExit('Missing screenshots: ' + ', '.join(base.MISSING))


if __name__ == '__main__':
    main()
