"""Build Joseph Awaida's standalone Sprint II sections from genuine generated evidence.

Use the bundled document Python runtime. Does not modify the Sprint I or common team report.
"""
import json
import xml.etree.ElementTree as ET
from pathlib import Path
from docx.shared import Pt, RGBColor
from scripts.sprint2 import build_report as shared

ROOT=Path(__file__).resolve().parents[2]
OUT=ROOT/'docs/sprint2/Joseph-Awaida-Sprint2-Sections.docx'
E=ROOT/'evidence/sprint2/joseph'
SERVICES={7:('Vulnerability Management','vulnerability_management','vulnerabilities'),
          8:('Notification and Alert Management','notification_management','notifications'),
          9:('Security Playbooks','playbook_management','playbooks')}


def metrics(profile):
    base=ROOT/'evidence/sprint2/reports'/profile
    suite=ET.parse(base/'pytest.xml').getroot()
    suites=[suite] if suite.tag=='testsuite' else list(suite.findall('testsuite'))
    total=sum(int(s.get('tests',0)) for s in suites)
    failed=sum(int(s.get('failures',0))+int(s.get('errors',0)) for s in suites)
    cov=ET.parse(base/'coverage.xml').getroot()
    return total,failed,float(cov.get('line-rate'))*100,float(cov.get('branch-rate'))*100


def figure_jobs(r,predicate):
    jobs=json.loads((E/'capture-jobs.json').read_text())
    for j in jobs:
        if not predicate(j):continue
        service=f'Service {j["service"]} ({SERVICES[j["service"]][0]})'
        r.shot(j['id'],service,j['group'],j['operation'],j['explanation'])


def overview(r):
    r.heading('Sprint II overview',1)
    r.para('I completed the Sprint II engineering and demonstration work for Service 7 Vulnerability Management, '
           'Service 8 Notification and Alert Management, and Service 9 Security Playbooks. The work adds measured '
           'performance improvements and reproducible evidence for the existing versioned API, external notification '
           'adapter and stalled-workflow alerts. It covers build automation, isolated tests, Docker deployment, '
           'profiling and consistent HTTP errors without repeating the Sprint I implementation report.')
    r.para('The three pre-existing service suites initially passed 36, 23 and 19 tests. After adding pagination '
           'regressions, the final service suites pass 41, 30 and 19 tests. All twelve targeted legacy service and '
           'integration tests also pass. Detailed results below are read from generated JUnit and coverage XML.')
    summary=json.loads((E/'newman-summary.json').read_text())
    r.para(f'The live Docker demonstrations completed {summary["requests"]} requests and {summary["assertions"]} '
           f'assertions across {summary["runs"]} Newman runs, with {summary["failed_assertions"]} failed assertions. '
           'Repeated authentication requests are included in these totals but excluded from public exchanges to protect credentials.')
    r.para('Every figure is an unedited browser capture of a real generated build/profiling file, Docker command log, '
           'or sanitized Newman exchange. The evidence viewer identifies the underlying file; it does not simulate '
           'Terminal or the Postman desktop. Complete outputs and the executable Postman collection accompany this report.')


def build_section(r):
    r.heading('PyBuilder and Makefile',1)
    r.para('Each service has an independent build.py, Makefile, runtime requirements and development requirements. '
           'PyBuilder stages only its required modules plus the SQL schemas into the generated source tree, runs pytest '
           'with branch coverage, and publishes a source distribution and wheel. All three real builds ended BUILD SUCCESSFUL. '
           'make help exposes the supported lifecycle targets; make clean removes generated staging, target and coverage files. '
           'The generated wheels and XML reports were copied into evidence before cleaning, so their contents remain reviewable.')
    figure_jobs(r,lambda j:j['group']=='Requirement 1')


def tests_section(r):
    r.heading('Pytest',1)
    r.para('The shared services/testing_support.py fixture creates a different throwaway SQLite file for each test, '
           'initializes the actual schemas and inserts four known roles and hashed session tokens. In-memory rate limiter '
           'and circuit state are reset around tests. TestClient exercises the actual FastAPI handlers; exceptions are '
           'converted into HTTP responses so 500 and 503 behavior can be asserted. The live demonstration database is never used.')
    rows=[['Service','Tests','Failures','Line coverage','Branch coverage']]
    for n,(_,folder,profile) in SERVICES.items():
        count,failed,line,branch=metrics(profile)
        rows.append([str(n),str(count),str(failed),f'{line:.1f}%',f'{branch:.1f}%'])
    r.table(rows,widths=[2,2,2,4,4])
    r.para('Representative unit cases use pytest.raises for invalid models and test CVSS 0, 10 and 10.1, malformed '
           'CVE identifiers, risk-band boundaries, provider severity thresholds, exponential retry delays and positive '
           'integer step numbers. API tests cover role and ownership restrictions, status transitions, idempotency, '
           'version headers and representation, bounded pages with disjoint IDs, invalid pagination and empty later pages. '
           'Provider tests use the real mock-provider FastAPI app through an in-process HTTP transport; workflow tests '
           'use a controlled clock to verify staleness, deduplication, progression and completed-action exclusion. '
           'Coverage is evidence of exercised paths, not a claim that every production failure is covered.')
    figure_jobs(r,lambda j:j['group']=='Requirement 2')


def docker_section(r):
    r.heading('Docker',1)
    r.para('Each assigned service has its own Dockerfile and image. Images use Python 3.11 slim, install dependencies '
           'before copying code to reuse layers, run as the non-root secsvc user and expose an HTTP health check. '
           'The six-container demonstration includes the real identity service, Services 7–9, the mock provider and '
           'the outbox worker. Only these required containers were started. Host ports 18000, 18007, 18008, 18009 and '
           '19100 map to container ports 8000, 8007, 8008, 8009 and 9100.')
    r.para('An isolated Compose override names the bridge network joseph-security-sprint2-net and the named volume '
           'joseph-security-sprint2-data. Services use Docker DNS names internally. Database state and generated '
           'demo credentials live in the volume; the mock provider stores messages in memory and is not a production '
           'mail service. Successful stop/start/restart and removal/recreation of the vulnerability container retained '
           'the same committed vulnerability count, as shown in the persistence evidence.')
    r.para('A random mock-provider key was generated into git-ignored .env and passed at runtime to notifications and '
           'mock-provider. No key is baked into an image. Provider configuration also supports a secret file. '
           'The public environment template has blank secrets; actual role passwords and tokens stay in ignored data/. '
           'Configuration evidence uses an allowlist of non-sensitive environment names. Fault injection and the '
           'one-minute workflow threshold were enabled only in this isolated demonstration.')
    figure_jobs(r,lambda j:j['group']=='Requirement 3')


def profiling_section(r):
    r.heading('Profiling',1)
    env=json.loads((ROOT/'evidence/sprint2/profiling/vulnerabilities/after/summary.json').read_text())['environment']
    r.para(f'The measurements ran on {env["platform"]}, Python {env["python"]}, {env["logical_cpus"]} logical CPUs '
           f'and {env["memory_gib"]} GiB RAM. Each before/after run creates a new temporary SQLite database with seed '
           '435, warms the same workload once and times five repetitions. cProfile plus pstats provides function costs; '
           'line_profiler locates hot lines; memory_profiler samples process RSS and per-line memory; coverage.py through '
           'pytest-cov measures line and branch execution in the tests. Wall-clock medians are measured separately from profiler overhead.')
    r.para('InlineClient sends real ASGI requests on the calling thread so cProfile and line_profiler observe endpoint '
           'execution rather than waiting for a FastAPI worker thread. This is an in-process microbenchmark; it does not '
           'measure Docker networking or concurrent throughput. The database also retains the harness’s common fixed '
           '5,000 threat and 50,000 audit rows. No other application activity runs inside the measured temporary database.')
    r.para('Service 7 has 20,000 vulnerabilities across 500 assets, with twelve severity searches and four single-record '
           'reads per repetition. Service 8 has 50,000 notifications across 50 users, with twelve user-list requests and '
           'two severity searches. Both before and after requests explicitly ask for limit=100 and offset=100. Before '
           'optimization the unbounded endpoints ignored those parameters; after optimization they honor them. '
           'Therefore these performance gains include returning fewer records; they are not equal-payload SQL speedups. '
           'Callers retrieving the entire dataset must follow pages, so the new bounded default is a migration consideration.')
    r.para('Service 9 has 2,000 playbooks, 20,000 actions and 20,000 history rows. A repetition retrieves forty playbooks '
           'and calls the real workflow scan with a fixed clock. Two thousand pending actions are recent at that clock, '
           'so the correlated history queries execute without creating alerts or growing the dataset between repetitions.')
    rows=[['Service','Change','Median before','Median after','Change percent','Peak RSS before and after']]
    for n,(_,_,profile) in SERVICES.items():
        b=json.loads((ROOT/f'evidence/sprint2/profiling/{profile}/before/summary.json').read_text())
        a=json.loads((ROOT/f'evidence/sprint2/profiling/{profile}/after/summary.json').read_text())
        bt,at=b['workload_seconds']['median'],a['workload_seconds']['median']
        rows.append([str(n),'Bound search pages' if n==7 else 'Bound user and search pages' if n==8 else 'History indexes',
                     f'{bt:.4f} s',f'{at:.4f} s',f'{(at-bt)/bt*100:+.1f}%',f'{b["memory_mib"]["peak"]:.2f} / {a["memory_mib"]["peak"]:.2f} MiB'])
    r.table(rows,widths=[1.3,3.2,2.4,2.4,2.4,4.2],size=8)
    r.para('Profiles confirmed that result materialization dominated the unbounded vulnerability and notification '
           'queries. I added validated limit/offset parameters with default 100 and maximum 500 while preserving '
           'filters, ID ordering and authorization. For Service 9, the history MAX(recorded_at) query consumed nearly '
           'all scan time. I added action_history_by_action(action_id, recorded_at) and '
           'action_history_by_playbook(playbook_id) using idempotent CREATE INDEX statements in sprint2_joseph.sql. '
           'These indexes accelerate both correlated action lookups and playbook history retrieval without deleting '
           'or changing history. The existing workflow and append-only-history tests remain green.')
    r.para('Peak RSS is process memory, including imports, caches and allocations retained from warm-up. '
           'The sampled growth is small and depends on sampling interval and allocator behavior; it does not establish '
           'a memory-leak fix. Before/after data and request sequences are identical, but timings remain specific '
           'to this machine and one workload. The deterministic workload source and all raw profiler outputs are retained.')
    figure_jobs(r,lambda j:j['group']=='Requirement 4')


def http_section(r):
    r.heading('HTTP status codes',1)
    r.para('All three services install the common error policy. Invalid schemas, query values and malformed input '
           'return 400; missing/invalid/expired sessions return 401; insufficient role or ownership returns 403; '
           'missing records return 404; skipped lifecycle/step transitions and idempotency payload conflicts return '
           '409. Successful creation returns 201 and reads/updates return 200. Validation tests explicitly reject '
           'out-of-range limits and negative offsets.')
    r.para('An unexpected exception returns 500 with a generic message and request_id. The full exception is logged '
           'server-side; SQL paths and stack traces never appear in the response. The administrator-only diagnostics '
           'route is registered only when ENABLE_FAULT_INJECTION is explicitly enabled. A temporary database lock '
           'returns 503 with Retry-After instead of hanging indefinitely. For the live demo, authentication was completed '
           'before a real exclusive SQLite lock was acquired inside the identity container. The three subsequent '
           'requests all received 503. Service 8 also returns a dependency-specific 503 when provider configuration is absent.')
    r.para('Every error includes status, code, error, message, path and request_id; X-Request-ID correlates the response '
           'with server logs. Newman assertions verify the shape and absence of internals. The figures show actual '
           'requests and response bodies from the executed Postman collection, including 400, 401, 403, 404, 500 '
           'and database/provider 503 cases. Full bodies are preserved in sanitized JSON when a long response is excerpted in a figure.')
    figure_jobs(r,lambda j:j['group']=='Requirement 5')


def enhancements_section(r):
    r.heading('Enhancements',1)
    r.heading('API versioning Service 7 Joseph Awaida',2)
    r.para('The original /Joseph-Awaida/vulnerabilities route and the explicit /Joseph-Awaida/v1/vulnerabilities alias '
           'remain writable v1 endpoints. v2 provides a read API with cve, nested cvss.score/severity/risk_band, '
           'discovered_by and resolved_at, plus API-Version, filtering, validated sort options, pagination totals and '
           'a next link. Both versions read the same stored record. The screenshots compare that record, demonstrate '
           'a v1 write and headers, follow a v2 page and reject an unsupported sort with 400.')
    r.para('v1 responses announce Deprecation: true, Sunset: Wed, 30 Jun 2027 23:59:59 GMT, and a successor-version '
           'Link to v2. Clients can migrate read parsing and follow v2 next links before that advertised date. '
           'The current implementation advertises a sunset; it does not automatically disable v1 on that date. '
           'v2 writes are outside this enhancement. The new bounded v1 search default is documented separately as '
           'a performance-related behavior change; the unchanged resource shape and existing write routes preserve compatibility.')
    figure_jobs(r,lambda j:j['group']=='Enhancement API versioning')
    r.heading('Third party notification provider Service 8 Joseph Awaida',2)
    r.para('Creating a High or Critical notification transactionally queues one external email delivery; Low/Medium '
           'notifications remain in-app unless the configured threshold changes. An administrator dispatches due '
           'deliveries. The provider is a local HTTP mock implementing bearer-key authentication, idempotent message '
           'creation, message IDs and a controlled outage mode; these demonstrations do not send real email.')
    r.para('Successful dispatch records Delivered and the provider message ID. A 503 outage schedules Retrying with '
           'an exponential 30-second then 60-second backoff and a retry limit. The live demo waited for the actual '
           'backoff before showing recovery. A wrong API key makes the provider return 401 and the delivery fail '
           'immediately after one attempt. An absent key causes the dispatch endpoint itself to return 503. Only '
           'error categories, not provider response bodies or credentials, are persisted.')
    r.para('To rotate a provider key, update the provider’s accepted secret and the notification service’s runtime '
           'secret together, recreate only the affected containers, and verify a fresh test delivery. Keep the old '
           'secret out of Git, logs and screenshots. Pending/retrying deliveries use the new configuration on their '
           'next attempt; already Failed deliveries need an explicit operational retry decision, since the current '
           'API has no retry-failed endpoint. The provider’s in-memory received-message list is lost on restart.')
    figure_jobs(r,lambda j:j['group']=='Enhancement Notification provider')
    r.heading('Incomplete workflow alerts Service 9 Joseph Awaida',2)
    r.para('An administrator scans Pending/In Progress actions whose latest immutable history timestamp is older '
           'than WORKFLOW_STALE_MINUTES. The responsible recipient is the assigned qualified user, or the creator '
           'when no assignee exists. The scan inserts a unique (action, status, stalled_since) receipt and a '
           'transactional outbox event; the worker authenticates with Service 1 and delivers it over HTTP to Service 8.')
    r.para('The live deployment used a one-minute threshold. I created two assigned actions, waited more than one '
           'minute, scanned and observed alerts, then scanned again without duplicates. After advancing the first '
           'action and waiting another minute, a new stall produced another alert. The resulting notifications are '
           'visible through Service 8. Analysts see only their addressed workflow alerts; employees receive 403. '
           'The scan can be invoked explicitly; automatic scanning is optional and was not enabled for these controlled demonstrations.')
    figure_jobs(r,lambda j:j['group']=='Enhancement Workflow alerts')


def lessons_section(r):
    r.heading('Limitations and lessons learned',1)
    r.para('Small isolated service builds make failures easier to locate and avoid running unnecessary containers '
           'on a memory-limited laptop. Profiling the actual handler thread matters: otherwise a thread wait can '
           'look like application work. Pagination gave substantial gains by bounding response size, while indexing '
           'addressed a verified repeated table scan. These are different improvements and should be interpreted differently.')
    r.para('The mock provider proves the adapter’s protocol and failure handling but not real email deliverability. '
           'RSS sampling does not establish allocation-level savings. The services share SQLite, so concurrent '
           'writers can still contend and receive 503. The provider dispatcher is an explicit administrator operation; '
           'scheduling, multi-worker delivery claiming, production secrets management, full-load testing and '
           'deployment hardening remain future work. The public examples contain no real passwords, tokens or provider keys.')
    r.para('My changes are isolated on joseph/sprint-2-evidence. The Sprint I report, main branch and sprint1-final '
           'tag were not edited. Existing teammate code and report sections are retained. Mohamad can review and '
           'merge this branch and insert these eight sections into the common report, then refresh its contents '
           'and check the final merged submission. No teammate message or Moodle upload is claimed.')
    figure_jobs(r,lambda j:j['group']=='Requirement 6')
    r.heading('References',2)
    for text in ['PyBuilder documentation https://pybuilder.io/documentation',
                 'pytest documentation https://docs.pytest.org/',
                 'coverage.py documentation https://coverage.readthedocs.io/',
                 'Docker Compose documentation https://docs.docker.com/compose/',
                 'Python cProfile and pstats https://docs.python.org/3/library/profile.html',
                 'line_profiler project documentation https://github.com/pyutils/line_profiler',
                 'memory_profiler project documentation https://github.com/pythonprofilers/memory_profiler',
                 'Newman documentation https://learning.postman.com/docs/collections/using-newman-cli/command-line-integration-with-newman/',
                 'Team source and preserved generated measurements https://github.com/j123awaida/435L/tree/joseph/sprint-2-evidence']:
        r.para(text)


def main():
    import os
    os.chdir(ROOT)
    r=shared.Report()
    p=r.doc.add_paragraph('Joseph Awaida Sprint II Report Sections',style='Title')
    for run in p.runs:run.font.color.rgb=RGBColor(0,0,0)
    r.para('EECE 435L Software Tools Lab   Fall 2026 to 2027')
    r.para('Services 7 8 and 9   Joseph Awaida   3 December 2026')
    r.para('Standalone sections for insertion into the common Sprint II report. The evidence covers only my assigned services and their integration dependencies.')
    with shared.authored_by('Joseph Awaida',ROOT/'evidence/sprint2/screenshots/joseph'):
        for fn in (overview,build_section,tests_section,docker_section,profiling_section,http_section,enhancements_section,lessons_section):fn(r)
    if shared.MISSING:raise RuntimeError('Missing screenshots: '+str(shared.MISSING))
    # Remove the default Word Title border; keep a plain black title.
    for root in (r.doc.element,r.doc.styles.element):
        for border in root.xpath('.//w:pBdr'):border.getparent().remove(border)
    OUT.parent.mkdir(parents=True,exist_ok=True);r.doc.save(OUT)
    print(f'Built {OUT.name}: {r.figure} actual evidence figures.')

if __name__=='__main__':main()
