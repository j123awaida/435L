"""Sprint II Pytest suite for Service 8: Notification and Alert Management (Joseph Awaida).

Unit tests cover the provider rules (severity threshold, backoff, credential loading); API tests
cover notification creation with idempotency, ownership, read tracking, every Sprint II status
code and the third-party provider end to end. The provider is the real mock provider application
(app/mock_provider.py), reached through an in-process transport, so authentication, outages and
idempotency behave exactly as over HTTP.
"""
import sqlite3
from datetime import datetime, timedelta, timezone
import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from app import db, mock_provider, notifications, notify_provider
from app.common import PREFIX
from app.models import NotificationCreate
from services.testing_support import assert_error, bearer

URL = PREFIX + '/notifications'
KEY = 'test-provider-key'


class ProviderTransport(httpx.BaseTransport):
    """Serves the provider client's real HTTP requests from the mock provider app in this process."""

    def __init__(self, client):
        self.client = client

    def handle_request(self, request):
        response = self.client.request(request.method, request.url.raw_path.decode(), content=request.read(),
                                       headers={k: v for k, v in request.headers.items()
                                                if k.lower() not in ('host', 'content-length')})
        return httpx.Response(response.status_code, content=response.content, headers={'content-type': 'application/json'})


@pytest.fixture
def api(make_client):
    return make_client(notifications.app)


@pytest.fixture
def provider(monkeypatch):
    """The mock provider, configured with a known key, reachable at http://provider.test."""
    monkeypatch.setenv('MOCK_PROVIDER_API_KEY', KEY)
    monkeypatch.setenv('NOTIFY_PROVIDER_URL', 'http://provider.test')
    monkeypatch.setenv('NOTIFY_PROVIDER_API_KEY', KEY)
    mock_provider.MESSAGES.clear()
    mock_provider.STATE['mode'] = 'normal'
    client = TestClient(mock_provider.app)
    monkeypatch.setattr(notify_provider, 'http_client', lambda timeout: httpx.Client(transport=ProviderTransport(client)))
    return mock_provider


@pytest.fixture
def alert():
    def build(**changes):
        return {'user_id': 2, 'title': 'Critical vulnerability', 'message': 'Patch the web server today',
                'notification_type': 'Security Alert', 'severity': 'Critical'} | changes
    return build


def deliveries():
    with db.connect() as conn:
        return [dict(row) for row in conn.execute('SELECT * FROM notification_deliveries ORDER BY id')]


def dispatch(api):
    return api.post(URL + '/deliveries/dispatch', headers=bearer('admin'))


# ----------------------------------------------------------------------------- unit: provider rules

@pytest.mark.parametrize('severity, minimum, expected', [('Critical', 'High', True), ('High', 'High', True),
                                                         ('Medium', 'High', False), ('Low', 'Low', True),
                                                         ('Medium', 'nonsense', False)])
def test_severity_threshold(monkeypatch, severity, minimum, expected):
    monkeypatch.setenv('NOTIFY_PROVIDER_MIN_SEVERITY', minimum)
    assert notify_provider.needs_delivery(severity) is expected


@pytest.mark.parametrize('attempt, seconds', [(1, 30), (2, 60), (3, 120)])
def test_retry_backoff_doubles(attempt, seconds):
    assert notify_provider.backoff(attempt) == timedelta(seconds=seconds)


def test_api_key_can_come_from_a_secret_file(monkeypatch, tmp_path):
    secret = tmp_path / 'provider_key'
    secret.write_text('from-file-key\n')
    monkeypatch.delenv('NOTIFY_PROVIDER_API_KEY', raising=False)
    monkeypatch.setenv('NOTIFY_PROVIDER_API_KEY_FILE', str(secret))
    assert notify_provider.settings()['key'] == 'from-file-key'


def test_notification_model_rules(alert):
    with pytest.raises(ValidationError):
        NotificationCreate(**alert(notification_type='Gossip'))
    with pytest.raises(ValidationError):
        NotificationCreate(**alert(user_id=0))


# ----------------------------------------------------------------------------- API: notifications

def test_idempotency_key_prevents_duplicates(api, alert):
    first = api.post(URL, json=alert(), headers=bearer('admin') | {'Idempotency-Key': 'evt-1'}).json()
    again = api.post(URL, json=alert(), headers=bearer('admin') | {'Idempotency-Key': 'evt-1'}).json()
    assert first == again
    assert_error(api.post(URL, json=alert(title='Other'), headers=bearer('admin') | {'Idempotency-Key': 'evt-1'}), 409)


def test_owners_read_and_mark_their_notifications(api, alert):
    record = api.post(URL, json=alert(), headers=bearer('admin')).json()
    assert api.get(f'{URL}/user/2', headers=bearer('analyst')).json()[0]['id'] == record['id']
    read = api.put(f'{URL}/{record["id"]}/read', headers=bearer('analyst')).json()
    again = api.put(f'{URL}/{record["id"]}/read', headers=bearer('analyst')).json()
    assert read['status'] == 'Read' and again['read_date'] == read['read_date']
    assert_error(api.get(f'{URL}/{record["id"]}', headers=bearer('employee')), 403)


# ----------------------------------------------------------------------------- API: status codes

def test_400_401_404(api, alert):
    assert_error(api.post(URL, json=alert(severity='Extreme'), headers=bearer('admin')), 400, 'Invalid request')
    assert_error(api.get(URL + '/1'), 401)
    assert_error(api.get(URL + '/999', headers=bearer('admin')), 404, 'Notification not found')
    assert_error(api.post(URL, json=alert(user_id=999), headers=bearer('admin')), 404, 'User not found')


def test_403_for_auditors_marking_read_and_analysts_creating(api, alert):
    record = api.post(URL, json=alert(), headers=bearer('admin')).json()
    assert_error(api.put(f'{URL}/{record["id"]}/read', headers=bearer('auditor')), 403)
    assert_error(api.post(URL, json=alert(), headers=bearer('analyst')), 403)


def test_500_hides_internal_details(api, monkeypatch):
    def broken(*args):
        raise RuntimeError('payload_digest internals')
    monkeypatch.setattr(notifications, 'ownership', broken)
    assert 'internals' not in str(assert_error(api.get(URL + '/user/2', headers=bearer('admin')), 500))


def test_503_when_the_database_is_locked(api, alert, monkeypatch):
    def locked():
        raise sqlite3.OperationalError('database is locked')
    monkeypatch.setattr(notifications, 'connect', locked)
    assert_error(api.post(URL, json=alert(), headers=bearer('admin')), 503, 'temporarily unavailable')


# ----------------------------------------------------------------------------- Sprint II: third-party provider

def test_only_high_and_critical_alerts_are_queued(api, alert):
    api.post(URL, json=alert(severity='Critical'), headers=bearer('admin'))
    api.post(URL, json=alert(severity='Low'), headers=bearer('admin'))
    queued = deliveries()
    assert len(queued) == 1 and queued[0]['status'] == 'Pending' and queued[0]['channel'] == 'email'


def test_dispatch_delivers_through_the_provider(api, alert, provider):
    api.post(URL, json=alert(), headers=bearer('admin'))
    assert dispatch(api).json() == {'attempted': 1, 'delivered': 1, 'retrying': 0, 'failed': 0}
    delivery = deliveries()[0]
    assert delivery['status'] == 'Delivered' and delivery['provider_message_id'].startswith('msg_')
    assert provider.MESSAGES[0]['subject'] == '[Critical] Critical vulnerability'
    assert provider.MESSAGES[0]['idempotency_key'] == f'notification-{delivery["notification_id"]}'


def test_a_rejected_key_fails_immediately(api, alert, provider, monkeypatch):
    monkeypatch.setenv('NOTIFY_PROVIDER_API_KEY', 'wrong-key')
    api.post(URL, json=alert(), headers=bearer('admin'))
    assert dispatch(api).json()['failed'] == 1
    delivery = deliveries()[0]
    assert (delivery['status'], delivery['last_error'], delivery['attempts']) == ('Failed', 'HTTP 401', 1)


def test_an_outage_is_retried_with_backoff_then_fails(api, alert, provider):
    provider.STATE['mode'] = 'unavailable'
    api.post(URL, json=alert(), headers=bearer('admin'))
    assert dispatch(api).json()['retrying'] == 1
    first = deliveries()[0]
    assert first['status'] == 'Retrying' and first['last_error'] == 'HTTP 503' and first['next_attempt_at']
    assert dispatch(api).json()['attempted'] == 0, 'not due again until the backoff has passed'
    later = datetime.now(timezone.utc) + timedelta(hours=1)
    notify_provider.dispatch(at=later)          # attempt 2 -> Retrying
    notify_provider.dispatch(at=later + timedelta(hours=1))  # attempt 3 -> Failed (limit 3)
    final = deliveries()[0]
    assert (final['status'], final['attempts']) == ('Failed', 3)


def test_a_retry_succeeds_once_the_provider_recovers(api, alert, provider):
    provider.STATE['mode'] = 'unavailable'
    api.post(URL, json=alert(), headers=bearer('admin'))
    dispatch(api)
    provider.STATE['mode'] = 'normal'
    notify_provider.dispatch(at=datetime.now(timezone.utc) + timedelta(minutes=5))
    assert deliveries()[0]['status'] == 'Delivered' and len(provider.MESSAGES) == 1


def test_503_when_the_provider_is_not_configured(api, alert, monkeypatch):
    monkeypatch.delenv('NOTIFY_PROVIDER_URL', raising=False)
    monkeypatch.delenv('NOTIFY_PROVIDER_API_KEY', raising=False)
    response = dispatch(api)
    body = assert_error(response, 503, 'not configured')
    assert body['dependency'] == 'notification provider' and response.headers['Retry-After'] == '60'


def test_delivery_status_is_visible_without_secrets(api, alert, provider):
    record = api.post(URL, json=alert(), headers=bearer('admin')).json()
    dispatch(api)
    listed = api.get(URL + '/deliveries', headers=bearer('auditor'))
    own = api.get(f'{URL}/{record["id"]}/deliveries', headers=bearer('analyst'))
    assert listed.json()[0]['status'] == 'Delivered' and own.json()[0]['status'] == 'Delivered'
    assert KEY not in listed.text and KEY not in own.text
    assert_error(api.get(URL + '/deliveries', headers=bearer('employee')), 403)
    assert_error(api.get(f'{URL}/{record["id"]}/deliveries', headers=bearer('employee')), 403)


def test_notification_pages_preserve_owner_scope(api, alert):
    ids=[api.post(URL,json=alert(title=f'Notice {n}',severity='Low'),headers=bearer('admin')).json()['id'] for n in range(3)]
    api.post(URL,json=alert(user_id=3,severity='Low'),headers=bearer('admin'))
    for path in ('/user/2','/search'):
        a=api.get(URL+path+'?limit=1',headers=bearer('analyst')).json()
        b=api.get(URL+path+'?limit=1&offset=1',headers=bearer('analyst')).json()
        assert [r['id'] for r in a+b] == ids[:2]
        assert all(r['user_id']==2 for r in a+b)
    assert_error(api.get(URL+'/user/3?limit=1',headers=bearer('analyst')),403)
    assert api.get(URL+'/search?limit=1&offset=999',headers=bearer('analyst')).json()==[]


@pytest.mark.parametrize('path', ['/user/2','/search'])
@pytest.mark.parametrize('query', ['limit=0','limit=501','offset=-1'])
def test_notification_invalid_pagination(api,path,query):
    assert_error(api.get(URL+path+'?'+query,headers=bearer('admin')),400)
