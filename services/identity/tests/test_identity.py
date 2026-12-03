"""Sprint II Pytest suite for Service 1: Users and Identity Management (Hasan Nasrallah).

Unit tests cover the TOTP implementation (an RFC 6238 test vector, drift window, replay) and the
registration rules; API tests cover registration, login, sessions, roles, every Sprint II status
code, multi-factor authentication end to end and the readiness probe. Each test uses a throwaway
database (``database`` fixture) and never the demonstration data.
"""
import sqlite3
import pytest
from pydantic import ValidationError
from app import db, mfa, users
from app.auth import hash_password
from app.sprint123_models import PREFIX, Register
from services.testing_support import assert_error, bearer, query_plan

URL = PREFIX + '/users'
PASSWORD = 'CorrectPassword123!'
RFC6238_SECRET = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'  # base32 of ASCII "12345678901234567890"


@pytest.fixture
def api(make_client):
    return make_client(users.app)


@pytest.fixture
def account(database):
    """A real account with a PBKDF2 password so login can be exercised for real."""
    with db.connect() as conn:
        cursor = conn.execute('INSERT INTO users(full_name,username,password_hash,role) VALUES(?,?,?,?)',
                              ('Login Tester', 'login.tester', hash_password(PASSWORD), 'admin'))
        conn.execute('INSERT INTO user_profiles(user_id,email,department,created_at) VALUES(?,?,?,?)',
                     (cursor.lastrowid, 'login.tester@example.test', 'Security', '2026-12-01'))
    return {'id': cursor.lastrowid, 'username': 'login.tester'}


@pytest.fixture
def registration():
    def build(**changes):
        return {'full_name': 'New Employee', 'username': 'new.employee', 'email': 'New.Employee@Example.test',
                'password': PASSWORD, 'department': 'Finance', 'role': 'employee'} | changes
    return build


def login(api, username, otp=None, password=PASSWORD):
    body = {'username': username, 'password': password} | ({'otp': otp} if otp else {})
    return api.post(URL + '/login', json=body)


def enable_mfa(api, headers):
    secret = api.post(URL + '/mfa/enroll', headers=headers).json()['secret']
    activated = api.post(URL + '/mfa/activate', json={'code': mfa.code_at(secret, mfa.current_step())}, headers=headers)
    assert activated.status_code == 200, activated.text
    return secret


def next_code(secret, offset=1):
    return mfa.code_at(secret, mfa.current_step() + offset)


# ----------------------------------------------------------------------------- unit: TOTP and validation rules

def test_totp_matches_the_rfc6238_test_vector():
    # RFC 6238 Appendix B: T=59 s, SHA-1 -> 94287082 (8 digits); the 6-digit code is its last six.
    assert mfa.code_at(RFC6238_SECRET, 59 // 30) == '287082'


@pytest.mark.parametrize('offset, accepted', [(-2, False), (-1, True), (0, True), (1, True), (2, False)])
def test_codes_are_accepted_within_one_step_of_drift(offset, accepted):
    at = 1_800_000_000
    code = mfa.code_at(RFC6238_SECRET, mfa.current_step(at) + offset)
    assert (mfa.matching_step(RFC6238_SECRET, code, at=at) is not None) is accepted


@pytest.mark.parametrize('code', ['12345', '1234567', 'abcdef', '', None])
def test_malformed_codes_are_rejected(code):
    assert mfa.matching_step(RFC6238_SECRET, code) is None


def test_a_used_code_cannot_be_replayed():
    at = 1_800_000_000
    code = mfa.code_at(RFC6238_SECRET, mfa.current_step(at))
    step = mfa.matching_step(RFC6238_SECRET, code, at=at)
    assert mfa.matching_step(RFC6238_SECRET, code, at=at, last_used_step=step) is None


def test_provisioning_uri_carries_issuer_secret_and_period():
    uri = mfa.provisioning_uri('ABC234', 'analyst.one')
    assert uri.startswith('otpauth://totp/') and 'secret=ABC234' in uri and 'period=30' in uri and 'digits=6' in uri


@pytest.mark.parametrize('changes, message', [({'password': 'alllowercase1!'}, 'uppercase'),
                                              ({'password': 'Short1!'}, 'at least 12'),
                                              ({'username': 'no spaces'}, 'pattern'),
                                              ({'email': 'not-an-email'}, 'valid email'),
                                              ({'username': 'session'}, 'reserved')])
def test_registration_rules_raise(registration, changes, message):
    with pytest.raises(ValidationError, match=message):
        Register(**registration(**changes))


def test_registration_normalizes_email(registration):
    assert Register(**registration()).email == 'new.employee@example.test'


# ----------------------------------------------------------------------------- API: accounts and sessions

def test_public_registration_creates_an_employee(api, registration):
    response = api.post(URL + '/register', json=registration())
    assert response.status_code == 201 and response.json()['role'] == 'employee'
    assert 'password' not in response.text and 'password_hash' not in response.text


def test_public_registration_cannot_choose_a_privileged_role(api, registration):
    assert_error(api.post(URL + '/register', json=registration(role='admin')), 403, 'employee')


def test_duplicate_username_is_409(api, registration):
    api.post(URL + '/register', json=registration())
    assert_error(api.post(URL + '/register', json=registration(email='other@example.test')), 409, 'already exists')


def test_login_issues_a_one_hour_bearer_session(api, account):
    response = login(api, account['username'])
    assert response.status_code == 200
    token = response.json()['access_token']
    session = api.get(URL + '/session', headers={'Authorization': 'Bearer ' + token})
    assert session.json()['username'] == account['username'] and response.json()['expires_in'] == 3600


def test_wrong_password_and_inactive_accounts_get_401(api, account):
    assert_error(login(api, account['username'], password='WrongPassword123!'), 401, 'Invalid credentials')
    with db.connect() as conn:
        conn.execute("UPDATE users SET account_status='Suspended' WHERE id=?", (account['id'],))
    assert_error(login(api, account['username']), 401, 'Invalid credentials')


def test_role_change_revokes_existing_sessions(api, account):
    token = login(api, account['username']).json()['access_token']
    assert api.put(f'{URL}/{account["id"]}/role', json={'role': 'auditor'}, headers=bearer('admin')).status_code == 200
    assert_error(api.get(URL + '/session', headers={'Authorization': 'Bearer ' + token}), 401)


def test_the_final_active_administrator_is_protected(api):
    # The fixture database has exactly one administrator (id 1).
    assert_error(api.put(f'{URL}/1/account-status', json={'account_status': 'Inactive'}, headers=bearer('admin')),
                 409, 'final active administrator')


# ----------------------------------------------------------------------------- API: status codes

def test_400_for_invalid_registration_names_the_fields(api, registration):
    body = assert_error(api.post(URL + '/register', json=registration(password='weak', email='x')), 400, 'Invalid request')
    assert {'password', 'email'} <= {e['field'] for e in body['errors']}


def test_400_for_malformed_json(api):
    assert_error(api.post(URL + '/login', content=b'{"username":', headers={'Content-Type': 'application/json'}),
                 400, 'Malformed JSON')


def test_401_without_a_token(api):
    response = api.get(URL)
    assert_error(response, 401, 'Bearer token required')
    assert response.headers['WWW-Authenticate'] == 'Bearer'


@pytest.mark.parametrize('role, method, path', [('employee', 'get', ''), ('analyst', 'get', '/1/roles'),
                                                ('auditor', 'delete', '/3'), ('employee', 'get', '/admin')])
def test_403_when_role_is_not_permitted(api, role, method, path):
    assert_error(getattr(api, method)(URL + path, headers=bearer(role)), 403)


def test_404_for_unknown_user_and_route(api):
    assert_error(api.get(URL + '/nobody', headers=bearer('admin')), 404, 'User not found')
    assert_error(api.get(PREFIX + '/people', headers=bearer('admin')), 404, 'does not exist')


def test_500_hides_internal_details(api, monkeypatch):
    def broken(*args):
        raise RuntimeError('password_hash column and C:/secret/path')
    monkeypatch.setattr(users, 'user_record', broken)
    body = assert_error(api.get(URL + '/session', headers=bearer('admin')), 500, 'unexpected error')
    assert 'password_hash' not in str(body) and 'secret' not in str(body)


def test_503_when_the_database_is_locked(api, monkeypatch):
    def locked():
        raise sqlite3.OperationalError('database is locked')
    monkeypatch.setattr(users, 'connect', locked)
    response = api.get(URL, headers=bearer('admin'))
    assert_error(response, 503, 'temporarily unavailable')
    assert response.headers['Retry-After'] == '5'


# ----------------------------------------------------------------------------- Sprint II: multi-factor authentication

def test_enrollment_then_activation(api):
    enrolment = api.post(URL + '/mfa/enroll', headers=bearer('analyst')).json()
    assert enrolment['otpauth_uri'].startswith('otpauth://totp/') and len(enrolment['secret']) == 32
    assert api.get(URL + '/mfa/status', headers=bearer('analyst')).json()['enabled'] is False
    assert_error(api.post(URL + '/mfa/activate', json={'code': '000000'}, headers=bearer('analyst')), 400, 'Invalid or expired')
    code = mfa.code_at(enrolment['secret'], mfa.current_step())
    assert api.post(URL + '/mfa/activate', json={'code': code}, headers=bearer('analyst')).json()['enabled'] is True


def test_activation_requires_an_enrollment_and_happens_once(api):
    assert_error(api.post(URL + '/mfa/activate', json={'code': '123456'}, headers=bearer('auditor')), 404, 'enroll')
    enable_mfa(api, bearer('auditor'))
    assert_error(api.post(URL + '/mfa/enroll', headers=bearer('auditor')), 409, 'already enabled')


def test_login_requires_a_valid_second_factor(api, account):
    token = login(api, account['username']).json()['access_token']
    secret = enable_mfa(api, {'Authorization': 'Bearer ' + token})
    assert_error(login(api, account['username']), 401, 'MFA code required')
    assert_error(login(api, account['username'], otp='000000'), 401, 'Invalid or expired MFA code')
    assert login(api, account['username'], otp=next_code(secret)).status_code == 200


def test_a_login_code_cannot_be_replayed(api, account):
    token = login(api, account['username']).json()['access_token']
    secret = enable_mfa(api, {'Authorization': 'Bearer ' + token})
    code = next_code(secret)
    assert login(api, account['username'], otp=code).status_code == 200
    assert_error(login(api, account['username'], otp=code), 401, 'Invalid or expired')


def test_sensitive_operations_require_step_up(api):
    secret = enable_mfa(api, bearer('admin'))
    assert_error(api.delete(URL + '/3', headers=bearer('admin')), 401, 'X-MFA-Code')
    assert_error(api.delete(URL + '/3', headers=bearer('admin') | {'X-MFA-Code': '000000'}), 401, 'X-MFA-Code')
    assert api.delete(URL + '/3', headers=bearer('admin') | {'X-MFA-Code': next_code(secret)}).status_code == 200


def test_required_roles_must_enroll_before_sensitive_operations(api, monkeypatch):
    monkeypatch.setenv('MFA_REQUIRED_ROLES', 'admin')
    assert_error(api.put(URL + '/2/role', json={'role': 'auditor'}, headers=bearer('admin')), 403, 'Enable multi-factor')
    assert api.get(URL + '/mfa/status', headers=bearer('admin')).json()['required_for_role'] is True


def test_mfa_failures_are_audited(api, account):
    token = login(api, account['username']).json()['access_token']
    enable_mfa(api, {'Authorization': 'Bearer ' + token})
    login(api, account['username'], otp='000000')
    with db.connect() as conn:
        row = conn.execute("SELECT * FROM audit_logs WHERE action='Login failed' ORDER BY id DESC").fetchone()
    assert row['user_id'] == account['id'] and 'Second factor' in row['description']


# ----------------------------------------------------------------------------- Sprint II: readiness

def test_ready_reports_every_check(api):
    body = api.get(PREFIX + '/ready').json()
    assert body['status'] == 'ready' and set(body['checks']) == {'database', 'schema', 'writable'}
    assert all(check['status'] == 'pass' for check in body['checks'].values())


def test_not_ready_when_the_database_is_unavailable(api, monkeypatch, tmp_path):
    monkeypatch.setattr(db, 'DB_PATH', str(tmp_path))  # a directory cannot be opened as a database
    response = api.get(PREFIX + '/ready')
    assert response.status_code == 503 and response.json()['status'] == 'not_ready'
    assert response.headers['Retry-After'] == '10' and response.json()['checks']['database']['status'] == 'fail'


# ----------------------------------------------------------------------------- Sprint II optimization

@pytest.mark.parametrize('identifier', ['login.tester', 'login.tester@example.test', 'LOGIN.TESTER@EXAMPLE.TEST'])
def test_login_accepts_username_or_email_in_any_case(api, account, identifier):
    assert login(api, identifier).json()['user_id'] == account['id']


def test_login_lookup_never_scans_the_account_tables(database):
    executed = []
    with db.connect() as conn:
        conn.set_trace_callback(executed.append)
        assert users.find_login_account(conn, 'nobody') is None
        conn.set_trace_callback(None)
    lookups = [sql for sql in executed if sql.startswith('SELECT')]
    assert len(lookups) == 2
    for sql in lookups:
        assert 'SCAN' not in query_plan(sql), query_plan(sql)
