"""Generate the Sprint II Postman collection and environment for Services 1-3 (Hasan Nasrallah).

    python -m scripts.sprint2.postman_hasan_sprint2

The collection targets the Docker Compose deployment (host ports 18000/18002/18003). Folder 0 logs
in; each request group in folders 4 and 6 begins with "Login setup" requests that prepare its own
data, so groups can be run on their own. Folders 4d, 5b, 7, 8 and 8b need a deployment condition
first (described on each folder; scripts/sprint2/capture_hasan.ps1 sets them up).

A collection-level test script prints every exchange to the console. Requests whose name starts
with "Login" are not printed, and passwords, tokens and MFA secrets are masked in the others.
"""
import json
from pathlib import Path
from scripts.sprint2.postman_sprint2 import ERROR_SHAPE, ROLES, folder, item, script

COLLECTION = Path('postman/Hasan-Sprint2-Services-1-2-3.postman_collection.json')
ENVIRONMENT = Path('postman/Hasan-Sprint2-Docker.postman_environment.json')
U, A, I = '{{identity_url}}', '{{assets_url}}', '{{incidents_url}}'

LOG_EXCHANGE = [
    'const mask = t => t.replace(/("(?:password|access_token|secret)"\\s*:\\s*")[^"]*/g, "$1********")',
    '                   .replace(/otpauth:[^"]*/g, "otpauth://********");',
    'if (!pm.info.requestName.startsWith("Login")) {',
    '  console.log("REQUEST  " + pm.request.method + " " + pm.variables.replaceIn(pm.request.url.toString()));',
    '  if (pm.request.headers.has("X-MFA-Code")) console.log("HEADER   X-MFA-Code: " + pm.variables.replaceIn(pm.request.headers.get("X-MFA-Code")));',
    '  if (pm.request.body && pm.request.body.raw) console.log("BODY     " + mask(pm.variables.replaceIn(pm.request.body.raw)).replace(/\\s+/g, " "));',
    '  console.log("RESPONSE " + pm.response.code + " " + pm.response.status);',
    '  ["Retry-After", "WWW-Authenticate"].forEach(h => { if (pm.response.headers.has(h)) console.log("HEADER   " + h + ": " + pm.response.headers.get(h)); });',
    '  console.log("BODY     " + mask(pm.response.text()).substring(0, 900));',
    '}',
]
# RFC 6238 code for the enrolled secret, computed as an authenticator app would (offset in 30 s steps).
TOTP = [
    'const cryptoLib = require("crypto-js");',
    'function totp(offset) {',
    '  const bits = [...pm.collectionVariables.get("mfa_secret")].map(c => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c).toString(2).padStart(5, "0")).join("");',
    '  let key = ""; for (let i = 0; i + 8 <= bits.length; i += 8) key += parseInt(bits.substr(i, 8), 2).toString(16).padStart(2, "0");',
    '  const step = (Math.floor(Date.now() / 30000) + offset).toString(16).padStart(16, "0");',
    '  const h = cryptoLib.HmacSHA1(cryptoLib.enc.Hex.parse(step), cryptoLib.enc.Hex.parse(key)).toString();',
    '  const o = parseInt(h.slice(-1), 16) * 2;',
    '  return String((parseInt(h.substr(o, 8), 16) & 0x7fffffff) % 1000000).padStart(6, "0");',
    '}',
]
# Start MFA sequences early in a 30 s window so the codes of one sequence stay valid throughout.
ALIGN = ['const used = Date.now() % 30000; if (used > 8000) setTimeout(() => {}, 30500 - used);']
# Generated per run: no password is written in the collection.
RANDOM = ['const n = Date.now().toString().slice(-8);',
          'pm.collectionVariables.set("suffix", n);',
          'pm.collectionVariables.set("demo_password", "Aa1!" + pm.variables.replaceIn("{{$guid}}"));']


def numeric(request):
    """Send stored identifiers as JSON numbers instead of strings."""
    body = request['request']['body']
    for name in ('incident_id', 'hidden_id'):
        body['raw'] = body['raw'].replace('"{{' + name + '}}"', '{{' + name + '}}')
    return request


def pre(request, lines):
    request['event'].append({'listen': 'prerequest', 'script': {'type': 'text/javascript', 'exec': list(lines)}})
    return request


def code(request, offset):
    """Set {{otp}} to the code of a time step before sending the request."""
    return pre(request, TOTP + [f'pm.collectionVariables.set("otp", totp({offset}));'])


def wrong_code(request):
    """A well-formed code that is not valid in any accepted step."""
    return pre(request, TOTP + ['const good = [-1, 0, 1].map(totp); let bad = 111111; while (good.includes(String(bad))) bad++;',
                                'pm.collectionVariables.set("otp", String(bad));'])


def keep(variable, expression='pm.response.json().id'):
    return f'pm.collectionVariables.set("{variable}", {expression});'


def account(username, role='employee', **changes):
    return {'full_name': 'Sprint Two Demo', 'username': username, 'email': username + '@example.test',
            'password': '{{demo_password}}', 'department': 'Security', 'role': role} | changes


def asset(**changes):
    return {'name': 'Sprint II demo server', 'asset_type': 'Server', 'ip_address': '192.0.2.50', 'department': 'Finance',
            'owner_id': 1, 'location': 'Data centre A', 'criticality': 'High'} | changes


def incident(**changes):
    # Seeded identifiers: 1 admin, 2 analyst, 3 employee, 4 auditor; asset 1 is "Lab server".
    return {'title': 'Suspicious sign-in', 'description': 'Sign-in from an unknown network', 'category': 'Unauthorized access',
            'severity': 'High', 'reporter_id': 3, 'asset_id': 1} | changes


def mfa_login(name, status, otp=None, tests=()):
    body = {'username': 'mfa.admin.{{suffix}}', 'password': '{{demo_password}}'}
    return item(name, 'POST', U + '/users/login', 'Service 1 login of the MFA demonstration administrator.', status,
                body=body | ({'otp': '{{otp}}'} if otp else {}), token=None, tests=tests)


def mfa_admin(enrolled=True):
    """A separate administrator, so the shared admin account never gets MFA. Silent requests."""
    items = [pre(item('Login setup: admin creates mfa.admin', 'POST', U + '/users/register', 'Separate MFA administrator.',
                      201, body=account('mfa.admin.{{suffix}}', 'admin')), RANDOM),
             mfa_login('Login setup: mfa.admin signs in with the password', 200,
                       tests=[keep('mfa_token', '"Bearer " + pm.response.json().access_token')])]
    if enrolled:
        items += [pre(item('Login setup: enroll mfa.admin', 'POST', U + '/users/mfa/enroll', 'New TOTP secret.', 200,
                           token='mfa', tests=[keep('mfa_secret', 'pm.response.json().secret')]), ALIGN),
                  code(item('Login setup: activate MFA', 'POST', U + '/users/mfa/activate', 'First code.', 200,
                            body={'code': '{{otp}}'}, token='mfa'), -1)]
    return items


def shared_incident():
    """An incident reported by the employee and assigned to the analyst, and one the analyst cannot see."""
    return [
        item('Login setup: remove old favorites', 'GET', I + '/favorites', 'Clean start for the demonstration.', 200,
             token='analyst', tests=['pm.response.json().forEach(f => pm.sendRequest({url: pm.variables.replaceIn("' + I +
                                     '/favorites/" + f.id), method: "DELETE", header: {Authorization: pm.environment.get("analyst_token")}}));']),
        item('Login setup: employee reports an incident', 'POST', I + '/incidents', 'Visible to the analyst.', 201,
             body=incident(), token='employee', tests=[keep('incident_id')]),
        item('Login setup: admin assigns it to the analyst', 'PUT', I + '/incidents/{{incident_id}}/assign', 'Assign.', 200,
             body={'analyst_id': 2}),
        item('Login setup: employee reports an unassigned incident', 'POST', I + '/incidents', 'Not visible to the analyst.',
             201, body=incident(title='Unassigned incident'), token='employee', tests=[keep('hidden_id')]),
    ]


def save(name='201 Analyst saves the incident', status=201):
    return numeric(item(name, 'POST', I + '/favorites', 'Saved investigations.', status, token='analyst',
                        body={'item_type': 'incident', 'item_id': '{{incident_id}}', 'note': 'Review on Monday'},
                        tests=[keep('favorite_id')] if status == 201 else ()))


def listing(name, tests=(), token='analyst'):
    return item(name, 'GET', I + '/favorites', 'Only the caller\'s own bookmarks.', 200, token=token, tests=tests)


def build():
    login = []
    for role in ROLES:
        login.append({'name': f'Login as {role}', 'request': {
            'method': 'POST', 'url': U + '/users/login', 'header': [{'key': 'Content-Type', 'value': 'application/json'}],
            'description': f'Authenticate {role}. Never screenshot this response: it contains the bearer token.',
            'body': {'mode': 'raw', 'raw': json.dumps({'username': role, 'password': '{{' + role + '_password}}'}),
                     'options': {'raw': {'language': 'json'}}}},
            'event': [script(['pm.test("login 200", () => pm.response.to.have.status(200));',
                              f'pm.environment.set("{role}_token", "Bearer " + pm.response.json().access_token);'])]})
    named = ['pm.test("names the fields", () => pm.expect(e.errors.length).to.be.above(0));']
    s1 = [
        pre(item('201 Register employee', 'POST', U + '/users/register', 'Public registration.', 201, token=None,
                 body=account('demo.{{suffix}}'), tests=[keep('user_id')]), RANDOM),
        item('200 Retrieve user', 'GET', U + '/users/employee', 'Existing account.', 200),
        item('400 Invalid registration', 'POST', U + '/users/register', 'Weak password and bad email: one entry per field.',
             400, token=None, body=account('x', email='not-an-email', password='weak'), tests=named),
        item('400 Malformed JSON body', 'POST', U + '/users/login', 'Truncated JSON document.', 400, token=None,
             raw='{"username": "admin", "password": '),
        item('401 Wrong password', 'POST', U + '/users/login', 'Credentials rejected without saying which part is wrong.',
             401, token=None, body={'username': 'employee', 'password': 'Not-The-Password-1'}),
        item('401 Missing bearer token', 'GET', U + '/users/session', 'No Authorization header.', 401, token=None),
        item('403 Employee lists users', 'GET', U + '/users', 'Administrators and auditors only.', 403, token='employee'),
        item('404 User does not exist', 'GET', U + '/users/no.such.user', 'Unknown username.', 404),
        pre(item('409 Duplicate username', 'POST', U + '/users/register', 'The username is taken.', 409, token=None,
                 body=account('employee')), RANDOM),
    ]
    s2 = [
        item('201 Create asset', 'POST', A + '/assets', 'Valid asset.', 201, body=asset(), tests=[keep('asset_id')]),
        item('200 Asset history', 'GET', A + '/assets/{{asset_id}}/history', 'The immutable first snapshot.', 200),
        item('400 Invalid IP address', 'POST', A + '/assets', 'Schema validation.', 400, body=asset(ip_address='999.1.1.1'),
             tests=named),
        item('401 Missing bearer token', 'GET', A + '/assets', 'No Authorization header.', 401, token=None),
        item('403 Analyst creates an asset', 'POST', A + '/assets', 'Administrators only.', 403, body=asset(), token='analyst'),
        item('404 Asset does not exist', 'GET', A + '/assets/999999', 'Unknown id.', 404),
        item('Login setup: incident on the asset', 'POST', I + '/incidents', 'Reference that blocks deletion.', 201,
             body=incident(), token='employee'),
        item('409 Delete an asset with incidents', 'DELETE', A + '/assets/1', 'A foreign key protects it.', 409),
    ]
    s3 = [
        item('201 Report incident', 'POST', I + '/incidents', 'Employee reports as themselves.', 201, body=incident(),
             token='employee', tests=[keep('incident_id')]),
        item('200 Retrieve incident', 'GET', I + '/incidents/{{incident_id}}', 'The reporter tracks it.', 200, token='employee'),
        item('400 Invalid severity', 'POST', I + '/incidents', 'Schema validation.', 400,
             body=incident(severity='Catastrophic'), token='employee', tests=named),
        item('401 Missing bearer token', 'GET', I + '/incidents', 'No Authorization header.', 401, token=None),
        item('403 Employee reports as someone else', 'POST', I + '/incidents', 'reporter_id is another user.', 403,
             body=incident(reporter_id=1), token='employee'),
        item('404 Incident does not exist', 'GET', I + '/incidents/999999', 'Unknown id.', 404),
        item('409 Skip a lifecycle step', 'PUT', I + '/incidents/{{incident_id}}/status', 'Open cannot jump to Resolved.', 409,
             body={'status': 'Resolved'}),
    ]
    enrollment = mfa_admin(False) + [
        pre(item('200 Enroll (secret masked)', 'POST', U + '/users/mfa/enroll', 'Secret and otpauth URI.', 200, token='mfa',
                 tests=[keep('mfa_secret', 'pm.response.json().secret')]), ALIGN),
        wrong_code(item('400 Activate with a wrong code', 'POST', U + '/users/mfa/activate', 'No proof of possession.', 400,
                        body={'code': '{{otp}}'}, token='mfa')),
        code(item('200 Activate with the right code', 'POST', U + '/users/mfa/activate', 'Proof of possession.', 200,
                  body={'code': '{{otp}}'}, token='mfa'), 0),
    ]
    logins = mfa_admin() + [
        mfa_login('401 Sign in without a code', 401),
        wrong_code(mfa_login('401 Sign in with a wrong code', 401, otp=True)),
        code(mfa_login('200 Sign in with the right code (token masked)', 200, otp=True), 0),
        mfa_login('401 Replay the same code', 401, otp=True),
    ]
    stepup = mfa_admin() + [
        item('Login setup: create a user to manage', 'POST', U + '/users/register', 'Target account.', 201, token='mfa',
             body=account('target.{{suffix}}'), tests=[keep('target_id')]),
        item('401 Change role without X-MFA-Code', 'PUT', U + '/users/{{target_id}}/role', 'Step-up required.', 401,
             body={'role': 'auditor'}, token='mfa'),
        code(item('200 Change role with X-MFA-Code', 'PUT', U + '/users/{{target_id}}/role', 'Fresh code.', 200,
                  body={'role': 'auditor'}, token='mfa', headers=[('X-MFA-Code', '{{otp}}')]), 0),
        item('401 Delete user without X-MFA-Code', 'DELETE', U + '/users/{{target_id}}', 'Step-up required.', 401, token='mfa'),
        code(item('200 Delete user with X-MFA-Code', 'DELETE', U + '/users/{{target_id}}', 'Fresh code.', 200, token='mfa',
                  headers=[('X-MFA-Code', '{{otp}}')]), 1),
    ]
    required = [
        item('200 MFA status (required for the role)', 'GET', U + '/users/mfa/status', 'Not enrolled, but required.', 200),
        item('403 Admin without MFA deletes a user', 'DELETE', U + '/users/4', 'Must enroll first.', 403),
        item('200 The user still exists', 'GET', U + '/users/auditor', 'Nothing was deleted.', 200),
    ]
    ready = [item(f'200 Service {n} ready', 'GET', f'{url}/ready', 'Every check passes.', 200, token=None,
                  tests=['pm.test("ready", () => pm.expect(pm.response.json().status).to.eql("ready"));'])
             for n, url in ((1, U), (2, A), (3, I))]
    degraded = shared_incident()[1:3] + [
        pre(item('200 Service 3 degraded', 'GET', I + '/ready', 'A pending notification is older than the limit.', 200,
                 token=None, tests=['pm.test("degraded, still 200", () => pm.expect(pm.response.json().status).to.eql("degraded"));']),
            ['setTimeout(() => {}, 12000);'])]
    favorites_save = shared_incident() + [
        save(), listing('200 List shows the saved incident'),
        item('Login setup: analyst starts the investigation', 'PUT', I + '/incidents/{{incident_id}}/status', 'Advance.', 200,
             body={'status': 'Under Investigation'}, token='analyst'),
        listing('200 List shows the live status',
                ['pm.test("live status", () => pm.expect(pm.response.json()[0].status).to.eql("Under Investigation"));'])]
    favorites_rules = shared_incident() + [
        save('Login setup: analyst saves the incident'), save('409 Save it again', 409),
        numeric(item('403 Save an incident the analyst cannot see', 'POST', I + '/favorites', 'Not assigned to the analyst.', 403,
                     body={'item_type': 'incident', 'item_id': '{{hidden_id}}'}, token='analyst')),
        item('404 Save an incident that does not exist', 'POST', I + '/favorites', 'Unknown id.', 404,
             body={'item_type': 'incident', 'item_id': 999999}, token='analyst')]
    favorites_owner = shared_incident() + [
        save('Login setup: analyst saves the incident'),
        listing('200 Employee does not see it', token='employee'),
        item('403 Employee deletes the favorite of the analyst', 'DELETE', I + '/favorites/{{favorite_id}}', 'Owner only.', 403,
             token='employee'),
        item('200 Analyst deletes it', 'DELETE', I + '/favorites/{{favorite_id}}', 'Owner.', 200, token='analyst'),
        listing('200 The list is empty', ['pm.test("empty", () => pm.expect(pm.response.json()).to.eql([]));'])]
    faults = [item(f'500 Service {n} unexpected error', 'GET', f'{url}/diagnostics/fault', 'Injected RuntimeError.', 500)
              for n, url in ((1, U), (2, A), (3, I))]
    retry = ['pm.test("Retry-After", () => pm.expect(Number(pm.response.headers.get("Retry-After"))).to.be.above(0));']
    locked = [
        pre(item('503 Service 1 registration while the database is locked', 'POST', U + '/users/register', 'Locked.', 503,
                 token=None, body=account('locked.{{suffix}}'), tests=retry), RANDOM),
        item('503 Service 2 create while the database is locked', 'POST', A + '/assets', 'Locked.', 503, body=asset(), tests=retry),
        item('503 Service 3 report while the database is locked', 'POST', I + '/incidents', 'Locked.', 503, body=incident(),
             token='employee', tests=retry),
    ]
    locked_ready = [item('503 Service 1 not ready', 'GET', U + '/ready', 'Readiness while the lock is held.', 503, token=None,
                         tests=retry),
                    item('200 Service 1 still alive (liveness)', 'GET', U + '/health', 'The process is up.', 200, token=None)]
    # The probe has its own body (per-check results), not the shared error body.
    checks = locked_ready[0]['event'][0]['script']
    checks['exec'] = [line for line in checks['exec'] if line not in ERROR_SHAPE]

    collection = {
        'info': {'name': 'Hasan Nasrallah - Sprint II - Services 1-3', 'description': __doc__,
                 'schema': 'https://schema.getpostman.com/json/collection/v2.1.0/collection.json'},
        'event': [script(LOG_EXCHANGE)],
        'variable': [{'key': k, 'value': ''} for k in ('suffix', 'demo_password', 'user_id', 'asset_id', 'incident_id', 'hidden_id',
                                                       'favorite_id', 'mfa_token', 'mfa_secret', 'otp', 'target_id')],
        'item': [
            folder('0 Authentication', 'Log in each role (Service 1).', login),
            folder('1 Service 1 status codes', 'Users and Identity: 201/200/400/401/403/404/409.', s1),
            folder('2 Service 2 status codes', 'Asset Management: 201/200/400/401/403/404/409.', s2),
            folder('3 Service 3 status codes', 'Incident Management: 201/200/400/401/403/404/409.', s3),
            folder('4a MFA enrollment', 'Enroll, wrong code, right code.', enrollment),
            folder('4b MFA login', 'No code, wrong code, right code, replay.', logins),
            folder('4c MFA step-up', 'X-MFA-Code on sensitive operations.', stepup),
            folder('4d MFA required role', 'Run with MFA_REQUIRED_ROLES=admin.', required),
            folder('5 Readiness', 'All checks pass.', ready),
            folder('5b Readiness degraded', 'Run with READINESS_OUTBOX_MAX_AGE_SECONDS=10 and no notification worker.', degraded),
            folder('6a Favorites save and list', 'Save, list, live status.', favorites_save),
            folder('6b Favorites rules', '409, 403 and 404.', favorites_rules),
            folder('6c Favorites ownership', 'Only the owner sees and removes.', favorites_owner),
            folder('7 Internal server errors', 'Run after starting the stack with ENABLE_FAULT_INJECTION=true.', faults),
            folder('8 Database unavailable', 'Run with run_postman --lock-database 40 --lock-container identity.', locked),
            folder('8b Not ready', 'Run with run_postman --lock-database 20 --lock-container identity.', locked_ready),
        ],
    }
    environment = {'name': 'Hasan Sprint II - Docker', 'values': [
        {'key': 'identity_url', 'value': 'http://127.0.0.1:18000/Hassan-Nasrallah', 'enabled': True},
        {'key': 'assets_url', 'value': 'http://127.0.0.1:18002/Hassan-Nasrallah', 'enabled': True},
        {'key': 'incidents_url', 'value': 'http://127.0.0.1:18003/Hassan-Nasrallah', 'enabled': True},
    ] + [{'key': f'{role}_password', 'value': '', 'type': 'secret', 'enabled': True} for role in ROLES]}
    COLLECTION.write_text(json.dumps(collection, indent=2), encoding='utf-8')
    ENVIRONMENT.write_text(json.dumps(environment, indent=2), encoding='utf-8')
    print(f'Wrote {COLLECTION} ({sum(len(f["item"]) for f in collection["item"])} requests) and {ENVIRONMENT}')


if __name__ == '__main__':
    build()
