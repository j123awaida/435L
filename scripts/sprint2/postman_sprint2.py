"""Generate the Sprint II Postman collection and environment for Services 4-6 (Mohammad Nasrallah).

    python -m scripts.sprint2.postman_sprint2

The collection targets the Docker Compose deployment (host ports 18000/18004/18005/18006).
Folders 0-4 run in one pass. Folders 5-8 need a deployment condition first (described on each
folder) and are run one at a time by scripts/sprint2/demonstrate.py or manually in Postman.

A collection-level test script prints every request (method, URL, body) and every response
(status code, reason, body) to the Postman/Newman console, so a run shows the input, the
execution and the output. Login requests are excluded: their bodies hold passwords and tokens.
"""
import json
from pathlib import Path

COLLECTION = Path('postman/Mohammad-Sprint2-Services-4-5-6.postman_collection.json')
ENVIRONMENT = Path('postman/Mohammad-Sprint2-Docker.postman_environment.json')
ROLES = ['admin', 'analyst', 'employee', 'auditor']

ERROR_SHAPE = ('const e = pm.response.json();',
               'pm.test("consistent error body", () => { pm.expect(e.status).to.eql("error"); '
               'pm.expect(e.code).to.eql(pm.response.code); pm.expect(e.request_id).to.be.a("string"); '
               'pm.expect(e.message).to.be.a("string"); });',
               'pm.test("no internals leaked", () => pm.expect(pm.response.text()).to.not.match(/Traceback|sqlite3\\.|File \\"/));')

LOG_EXCHANGE = [
    'if (!pm.info.requestName.startsWith("Login")) {',
    '  console.log("REQUEST  " + pm.request.method + " " + pm.request.url.toString());',
    '  if (pm.request.body && pm.request.body.raw) console.log("BODY     " + pm.request.body.raw.replace(/\\s+/g, " "));',
    '  console.log("RESPONSE " + pm.response.code + " " + pm.response.status);',
    '  ["Retry-After", "X-RateLimit-Limit", "X-RateLimit-Remaining"].forEach(h => { if (pm.response.headers.has(h)) console.log("HEADER   " + h + ": " + pm.response.headers.get(h)); });',
    '  console.log("BODY     " + pm.response.text().substring(0, 700));',
    '}',
]


def script(lines):
    return {'listen': 'test', 'script': {'type': 'text/javascript', 'exec': list(lines)}}


def item(name, method, url, description, status, body=None, raw=None, token='admin', tests=(), headers=()):
    header = [{'key': 'Authorization', 'value': '{{' + token + '_token}}'}] if token else []
    header += [{'key': k, 'value': v} for k, v in headers]
    request = {'method': method, 'header': header, 'url': url, 'description': description}
    if body is not None or raw is not None:
        header.append({'key': 'Content-Type', 'value': 'application/json'})
        request['body'] = {'mode': 'raw', 'raw': raw if raw is not None else json.dumps(body),
                           'options': {'raw': {'language': 'json'}}}
    checks = [f'pm.test("status {status}", () => pm.response.to.have.status({status}));']
    if status >= 400:
        checks += ERROR_SHAPE
    return {'name': name, 'request': request, 'event': [script(checks + list(tests))]}


def folder(name, description, items):
    return {'name': name, 'description': description, 'item': items}


THREAT = {'threat_type': 'IP Address', 'threat_value': '198.51.100.{{octet}}', 'description': 'Sprint II demo indicator',
          'severity': 'High', 'source': 'Postman demonstration'}
LOG = {'user_id': 2, 'action': 'Threat reviewed', 'description': 'Sprint II demo audit record',
       'severity': 'Information', 'related_service': 'Service 4: Threat Intelligence'}


def build():
    login = []
    for role in ROLES:
        login.append({'name': f'Login as {role}', 'request': {
            'method': 'POST', 'url': '{{identity_url}}/users/login',
            'header': [{'key': 'Content-Type', 'value': 'application/json'}],
            'description': f'Authenticate {role} against Service 1 and keep the token in a collection variable. '
                           'Never screenshot this response: it contains the bearer token.',
            'body': {'mode': 'raw', 'raw': json.dumps({'username': role, 'password': '{{' + role + '_password}}'}),
                     'options': {'raw': {'language': 'json'}}}},
            'event': [script([
                'pm.test("login 200", () => pm.response.to.have.status(200));',
                f'pm.collectionVariables.set("{role}_token", "Bearer " + pm.response.json().access_token);',
                f'console.log("Logged in as {role} (token stored, not printed)");'])]})
    login[0]['event'][0]['script']['exec'].insert(0, 'pm.collectionVariables.set("octet", String(Math.floor(Math.random() * 200) + 20));')

    s4 = [
        item('201 Create threat indicator', 'POST', '{{threats_url}}/threats', 'Valid indicator: 201 Created.', 201,
             body=THREAT, tests=['pm.collectionVariables.set("threat_id", pm.response.json().id);']),
        item('200 Retrieve threat indicator', 'GET', '{{threats_url}}/threats/{{threat_id}}', 'Existing record.', 200),
        item('400 Invalid IP address and severity', 'POST', '{{threats_url}}/threats',
             'Schema validation fails: 400 with one entry per invalid field.', 400,
             body=THREAT | {'threat_value': '999.1.1.1', 'severity': 'Catastrophic'},
             tests=['pm.test("names the fields", () => pm.expect(e.errors.map(x => x.field)).to.include("severity"));']),
        item('400 Missing required fields', 'POST', '{{threats_url}}/threats', 'Only the type is sent.', 400,
             body={'threat_type': 'Domain'}),
        item('400 Malformed JSON body', 'POST', '{{threats_url}}/threats', 'Truncated JSON document.', 400,
             raw='{"threat_type": "Domain", "threat_value": '),
        item('401 Missing bearer token', 'GET', '{{threats_url}}/threats', 'No Authorization header.', 401, token=None),
        item('401 Invalid bearer token', 'GET', '{{threats_url}}/threats', 'A forged token.', 401, token=None,
             headers=[('Authorization', 'Bearer forged-token-value')]),
        item('403 Analyst cannot create indicators', 'POST', '{{threats_url}}/threats',
             'Authenticated, but the analyst role may not add indicators.', 403, body=THREAT, token='analyst'),
        item('403 Employee cannot read threat intelligence', 'GET', '{{threats_url}}/threats',
             'Employees have no access to Service 4.', 403, token='employee'),
        item('404 Threat indicator does not exist', 'GET', '{{threats_url}}/threats/999999', 'Unknown id.', 404),
        item('404 Unknown route', 'GET', '{{threats_url}}/threat-feeds', 'No such endpoint.', 404),
        item('409 Duplicate indicator', 'POST', '{{threats_url}}/threats', 'Same type and value as the first request.',
             409, body=THREAT),
        item('200 Paginated search (Sprint II optimization)', 'GET', '{{threats_url}}/threats/search?severity=High&limit=5',
             'Search results are bounded by limit/offset.', 200,
             tests=['pm.test("at most 5 results", () => pm.expect(pm.response.json().length).to.be.at.most(5));']),
    ]
    s5 = [
        item('201 Create audit log with Idempotency-Key', 'POST', '{{logs_url}}/logs', 'First delivery: 201.', 201,
             body=LOG, headers=[('Idempotency-Key', 'sprint2-{{octet}}')],
             tests=['pm.collectionVariables.set("log_id", pm.response.json().id);']),
        item('200 Replayed Idempotency-Key returns the original', 'POST', '{{logs_url}}/logs',
             'Retry of the same delivery: 200 and the same id, no duplicate row.', 200, body=LOG,
             headers=[('Idempotency-Key', 'sprint2-{{octet}}')],
             tests=['pm.test("same id", () => pm.expect(pm.response.json().id).to.eql(Number(pm.collectionVariables.get("log_id"))));']),
        item('400 Referenced user does not exist', 'POST', '{{logs_url}}/logs', 'Business rule on the input.', 400,
             body=LOG | {'user_id': 999999}),
        item('400 Impossible calendar date', 'GET', '{{logs_url}}/logs/search?date_from=2026-02-30', '30 February.', 400),
        item('400 Inverted date range', 'GET', '{{logs_url}}/logs/search?date_from=2026-12-01&date_to=2026-11-01',
             'date_from after date_to.', 400),
        item('401 Missing bearer token', 'GET', '{{logs_url}}/logs', 'No Authorization header.', 401, token=None),
        item('403 Employee cannot search audit logs', 'GET', '{{logs_url}}/logs/search', 'Role not permitted.', 403,
             token='employee'),
        item('403 Analyst cannot list all logs', 'GET', '{{logs_url}}/logs', 'Analysts may search, not list all.', 403,
             token='analyst'),
        item('404 Audit log does not exist', 'GET', '{{logs_url}}/logs/999999', 'Unknown id.', 404),
        item('409 Idempotency-Key reused for a different payload', 'POST', '{{logs_url}}/logs',
             'Same key, different body.', 409, body=LOG | {'action': 'Different action'},
             headers=[('Idempotency-Key', 'sprint2-{{octet}}')]),
        item('200 Audit statistics (Sprint II optimization)', 'GET', '{{logs_url}}/logs/statistics',
             'Counts per action, aggregated in SQL; used by Service 6.', 200, token='auditor'),
    ]
    s6 = [
        item('200 Summary report', 'GET', '{{reports_url}}/reports/summary', 'Admin generates a report.', 200,
             tests=['pm.test("names each source and its circuit", () => pm.response.json().sources.forEach(s => pm.expect(s.circuit).to.be.oneOf(["closed","open","half_open"])));']),
        item('401 Missing bearer token', 'GET', '{{reports_url}}/reports/summary', 'No Authorization header.', 401,
             token=None),
        item('403 Analyst cannot generate reports', 'GET', '{{reports_url}}/reports/summary', 'Role not permitted.',
             403, token='analyst'),
        item('404 Unknown report type', 'GET', '{{reports_url}}/reports/payroll', 'No such report.', 404),
        item('200 Circuit breaker status', 'GET', '{{reports_url}}/reports/circuits', 'One breaker per source.', 200,
             token='auditor'),
    ]
    throttle = [
        item('Report request until throttled', 'GET', '{{reports_url}}/reports/threats',
             'Repeats itself (auditor budget: REPORT_RATE_LIMIT, default 10 per 60 s) until 429 is returned.',
             200, token='auditor', tests=[]),
        item('200 Another user keeps their own budget', 'GET', '{{reports_url}}/reports/threats',
             'The admin is not affected by the auditor being throttled.', 200),
    ]
    # The looping request accepts 200 until the budget is spent, then must see 429 with Retry-After.
    throttle[0]['event'] = [script([
        'const n = Number(pm.collectionVariables.get("throttle_count") || 0) + 1;',
        'pm.collectionVariables.set("throttle_count", n);',
        'if (pm.response.code === 429) {',
        '  pm.test("429 after " + (n - 1) + " permitted requests", () => pm.expect(n - 1).to.eql(Number(pm.response.headers.get("X-RateLimit-Limit"))));',
        '  pm.test("Retry-After present", () => pm.expect(Number(pm.response.headers.get("Retry-After"))).to.be.above(0));',
        '  pm.collectionVariables.set("throttle_count", 0);',
        '} else {',
        '  pm.test("request " + n + " permitted, remaining " + pm.response.headers.get("X-RateLimit-Remaining"), () => pm.response.to.have.status(200));',
        '  if (n < 30) pm.execution.setNextRequest(pm.info.requestName);',
        '}'])]

    circuit = [
        item('Threat report (shows source origin and circuit)', 'GET', '{{reports_url}}/reports/threats',
             'With threat-intelligence stopped: database fallback, then circuit opens after 3 failures.', 200),
        item('Circuit breaker status', 'GET', '{{reports_url}}/reports/circuits', 'State of every breaker.', 200),
    ]
    faults = [
        item('500 Service 4 unexpected error', 'GET', '{{threats_url}}/diagnostics/fault', 'Injected RuntimeError.', 500),
        item('500 Service 5 unexpected error', 'GET', '{{logs_url}}/diagnostics/fault', 'Injected RuntimeError.', 500),
        item('500 Service 6 unexpected error', 'GET', '{{reports_url}}/diagnostics/fault', 'Injected RuntimeError.', 500),
    ]
    locked = [
        item('503 Service 4 write while database is locked', 'POST', '{{threats_url}}/threats',
             'The shared database is held by an exclusive lock.', 503,
             body=THREAT | {'threat_value': '203.0.113.{{octet}}'},
             tests=['pm.test("Retry-After", () => pm.expect(pm.response.headers.get("Retry-After")).to.eql("5"));']),
        item('503 Service 5 write while database is locked', 'POST', '{{logs_url}}/logs',
             'The shared database is held by an exclusive lock.', 503, body=LOG),
    ]
    source_down = [
        item('503 Report source unavailable, no fallback', 'GET', '{{reports_url}}/reports/threats',
             'threat-intelligence stopped and REPORT_DATABASE_FALLBACK=false.', 503,
             tests=['pm.test("Retry-After", () => pm.expect(Number(pm.response.headers.get("Retry-After"))).to.be.above(0));']),
    ]
    collection = {
        'info': {'name': 'Mohammad Nasrallah - Sprint II - Services 4-6',
                 'description': __doc__,
                 'schema': 'https://schema.getpostman.com/json/collection/v2.1.0/collection.json'},
        'event': [script(LOG_EXCHANGE)],
        'variable': [{'key': f'{role}_token', 'value': ''} for role in ROLES] +
                    [{'key': k, 'value': ''} for k in ('threat_id', 'log_id', 'octet', 'throttle_count')],
        'item': [
            folder('0 Authentication', 'Log in each role (Service 1).', login),
            folder('1 Service 4 status codes', 'Threat Intelligence: 201/200/400/401/403/404/409.', s4),
            folder('2 Service 5 status codes', 'Audit Logging: 201/200/400/401/403/404/409.', s5),
            folder('3 Service 6 status codes', 'Security Reports: 200/401/403/404.', s6),
            folder('4 Rate limiting', 'Sprint II enhancement: 429 after the configured budget.', throttle),
            folder('5 Circuit breaker', 'Run after: docker compose stop threat-intelligence. Repeat to see '
                                        'closed -> open; start it again and wait CIRCUIT_RECOVERY_SECONDS for half-open -> closed.', circuit),
            folder('6 Internal server errors', 'Run after starting the stack with ENABLE_FAULT_INJECTION=true.', faults),
            folder('7 Database unavailable', 'Run while scripts/sprint2/hold_database_lock.py holds the lock.', locked),
            folder('8 Report source unavailable', 'Run with REPORT_DATABASE_FALLBACK=false and threat-intelligence stopped.',
                   source_down),
        ],
    }
    environment = {'name': 'Mohammad Sprint II - Docker', 'values': [
        {'key': 'identity_url', 'value': 'http://127.0.0.1:18000/Hassan-Nasrallah', 'enabled': True},
        {'key': 'threats_url', 'value': 'http://127.0.0.1:18004/Mohammad-Nasrallah', 'enabled': True},
        {'key': 'logs_url', 'value': 'http://127.0.0.1:18005/Mohammad-Nasrallah', 'enabled': True},
        {'key': 'reports_url', 'value': 'http://127.0.0.1:18006/Mohammad-Nasrallah', 'enabled': True},
    ] + [{'key': f'{role}_password', 'value': '', 'type': 'secret', 'enabled': True} for role in ROLES]}
    COLLECTION.write_text(json.dumps(collection, indent=2), encoding='utf-8')
    ENVIRONMENT.write_text(json.dumps(environment, indent=2), encoding='utf-8')
    print(f'Wrote {COLLECTION} ({sum(len(f["item"]) for f in collection["item"])} requests) and {ENVIRONMENT}')


if __name__ == '__main__':
    build()
