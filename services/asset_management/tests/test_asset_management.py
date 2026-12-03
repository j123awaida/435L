"""Sprint II Pytest suite for Service 2: Asset Management (Hasan Nasrallah).

Unit tests cover the asset validation rules; API tests cover creation with immutable history,
search, relationship-scoped reads, updates, deletion rules, every Sprint II status code and the
readiness probe, all against a throwaway database.
"""
import sqlite3
import pytest
from pydantic import ValidationError
from app import assets, db
from app.sprint123_models import PREFIX, AssetCreate, AssetUpdate
from services.testing_support import assert_error, bearer, query_plan

URL = PREFIX + '/assets'


@pytest.fixture
def api(make_client):
    return make_client(assets.app)


@pytest.fixture
def asset():
    def build(**changes):
        return {'name': 'Payroll server', 'asset_type': 'Server', 'ip_address': '192.0.2.10', 'department': 'Finance',
                'owner_id': 3, 'location': 'Data centre A', 'criticality': 'High'} | changes
    return build


@pytest.fixture
def stored(api, asset):
    rows = [asset(), asset(name='Analyst laptop', asset_type='Workstation', ip_address='192.0.2.20', criticality='Low'),
            asset(name='Customer DB', asset_type='Database', ip_address='2001:db8::10', criticality='Critical')]
    return [api.post(URL, json=row, headers=bearer('admin')).json() for row in rows]


def link_incident(asset_id, analyst_id=2):
    """An incident on the asset assigned to the analyst: what makes the asset visible to them."""
    with db.connect() as conn:
        conn.execute('INSERT INTO incidents(title,description,category,severity,reporter_id,asset_id,assigned_analyst_id,'
                     'created_at) VALUES(?,?,?,?,?,?,?,?)', ('Alert', 'Investigate', 'Malware', 'High', 3, asset_id,
                                                              analyst_id, '2026-12-01'))


# ----------------------------------------------------------------------------- unit: validation rules

@pytest.mark.parametrize('raw, canonical', [('192.0.2.10', '192.0.2.10'), ('2001:DB8:0:0:0:0:0:10', '2001:db8::10')])
def test_ip_addresses_are_canonicalized(asset, raw, canonical):
    assert AssetCreate(**asset(ip_address=raw)).ip_address == canonical


@pytest.mark.parametrize('changes', [{'ip_address': '300.1.1.1'}, {'asset_type': 'Toaster'}, {'criticality': 'Extreme'},
                                     {'owner_id': 0}, {'name': '  '}, {'colour': 'red'}])
def test_invalid_asset_fields_raise(asset, changes):
    with pytest.raises(ValidationError):
        AssetCreate(**asset(**changes))


def test_update_requires_a_non_null_field():
    with pytest.raises(ValidationError, match='at least one non-null'):
        AssetUpdate()
    assert AssetUpdate(operating_system=None).model_fields_set == {'operating_system'}  # clearing the OS is allowed


# ----------------------------------------------------------------------------- API: behaviour

def test_create_records_an_initial_history_snapshot(api, asset):
    record = api.post(URL, json=asset(), headers=bearer('admin')).json()
    history = api.get(f'{URL}/{record["id"]}/history', headers=bearer('auditor')).json()
    assert [h['action'] for h in history] == ['Created'] and history[0]['snapshot']['ip_address'] == '192.0.2.10'


def test_update_keeps_before_and_after_snapshots(api, stored):
    target = stored[0]['id']
    api.put(f'{URL}/{target}', json={'criticality': 'Critical'}, headers=bearer('admin'))
    history = api.get(f'{URL}/{target}/history', headers=bearer('admin')).json()
    assert [h['action'] for h in history] == ['Created', 'Before update', 'Updated']
    assert history[1]['snapshot']['criticality'] == 'High' and history[2]['snapshot']['criticality'] == 'Critical'


@pytest.mark.parametrize('params, names', [({'name': 'SERVER'}, ['Payroll server']),
                                           ({'criticality': 'Critical'}, ['Customer DB']),
                                           ({'ip_address': '2001:DB8::10'}, ['Customer DB']),
                                           ({'asset_type': 'Server', 'department': 'HR'}, [])])
def test_search_filters(api, stored, params, names):
    assert [a['name'] for a in api.get(URL + '/search', params=params, headers=bearer('analyst')).json()] == names


def test_analysts_read_only_assets_linked_to_their_incidents(api, stored):
    link_incident(stored[0]['id'])
    related = api.get(f'{URL}/{stored[0]["id"]}', headers=bearer('analyst'))
    assert related.status_code == 200 and len(related.json()['incident_ids']) == 1
    assert_error(api.get(f'{URL}/{stored[1]["id"]}', headers=bearer('analyst')), 403, 'related to their assigned')


def test_deleted_asset_keeps_its_history(api, stored):
    target = stored[1]['id']
    assert api.delete(f'{URL}/{target}', headers=bearer('admin')).status_code == 200
    assert_error(api.get(f'{URL}/{target}', headers=bearer('admin')), 404, 'Asset not found')
    assert [h['action'] for h in api.get(f'{URL}/{target}/history', headers=bearer('admin')).json()][-1] == 'Deleted'


def test_new_assets_never_reuse_a_deleted_identifier(api, stored, asset):
    last = stored[-1]['id']
    api.delete(f'{URL}/{last}', headers=bearer('admin'))
    assert api.post(URL, json=asset(name='Replacement'), headers=bearer('admin')).json()['id'] == last + 1


@pytest.mark.parametrize('limit, status', [(1, 200), (500, 200), (0, 400), (501, 400)])
def test_pagination_limit_boundaries(api, limit, status):
    assert api.get(URL, params={'limit': limit}, headers=bearer('admin')).status_code == status


# ----------------------------------------------------------------------------- API: status codes

def test_400_names_invalid_fields(api, asset):
    body = assert_error(api.post(URL, json=asset(ip_address='300.1.1.1', criticality='Extreme'), headers=bearer('admin')),
                        400, 'Invalid request')
    assert 'criticality' in {e['field'] for e in body['errors']}


def test_400_for_an_inactive_owner_and_a_bad_search_ip(api, asset):
    with db.connect() as conn:
        conn.execute("UPDATE users SET account_status='Inactive' WHERE id=3")
    assert_error(api.post(URL, json=asset(), headers=bearer('admin')), 400, 'active account')
    assert_error(api.get(URL + '/search', params={'ip_address': 'not-an-ip'}, headers=bearer('admin')), 400, 'Invalid IP')


def test_401_without_a_token(api):
    assert_error(api.get(URL), 401, 'Bearer token required')


@pytest.mark.parametrize('role, method, path', [('employee', 'get', '/search'), ('analyst', 'get', ''),
                                                ('auditor', 'delete', '/1'), ('analyst', 'post', '')])
def test_403_for_roles_without_permission(api, asset, role, method, path):
    kwargs = {'json': asset()} if method == 'post' else {}
    assert_error(getattr(api, method)(URL + path, headers=bearer(role), **kwargs), 403)


def test_404_for_missing_asset_and_owner(api, asset):
    assert_error(api.get(URL + '/9999', headers=bearer('admin')), 404, 'Asset not found')
    assert_error(api.post(URL, json=asset(owner_id=999), headers=bearer('admin')), 404, 'User not found')


def test_409_when_deleting_an_asset_with_incidents(api, stored):
    link_incident(stored[0]['id'])
    assert_error(api.delete(f'{URL}/{stored[0]["id"]}', headers=bearer('admin')), 409, 'constraint conflict')


def test_500_hides_internal_details(api, monkeypatch):
    def broken(*args):
        raise RuntimeError('ASSET_SELECT internals')
    monkeypatch.setattr(assets, 'asset_record', broken)
    assert 'ASSET_SELECT' not in str(assert_error(api.get(URL + '/1', headers=bearer('admin')), 500))


def test_503_when_the_database_is_locked(api, asset, monkeypatch):
    def locked():
        raise sqlite3.OperationalError('database is locked')
    monkeypatch.setattr(assets, 'connect', locked)
    assert_error(api.post(URL, json=asset(), headers=bearer('admin')), 503, 'temporarily unavailable')


# ----------------------------------------------------------------------------- Sprint II: readiness

def test_ready_checks_the_asset_tables(api):
    body = api.get(PREFIX + '/ready').json()
    assert body['status'] == 'ready'
    assert body['checks']['schema'] | {'duration_ms': 0} == {'status': 'pass', 'detail': '5 tables present', 'duration_ms': 0}


def test_not_ready_while_another_writer_holds_the_lock(api, database, monkeypatch):
    from app import health
    monkeypatch.setattr(health, 'READY_TIMEOUT', 0.2)
    holder = sqlite3.connect(database, isolation_level=None)
    holder.execute('BEGIN EXCLUSIVE')
    try:
        response = api.get(PREFIX + '/ready')
    finally:
        holder.execute('ROLLBACK')
        holder.close()
    assert response.status_code == 503 and response.json()['checks']['writable']['status'] == 'fail'
    assert api.get(PREFIX + '/ready').status_code == 200, 'ready again once the lock is released'


# ----------------------------------------------------------------------------- Sprint II optimization

def test_next_identifier_and_history_use_the_index(api, stored):
    assert 'asset_history_by_asset' in query_plan(assets.NEXT_ASSET_ID)
    assert 'asset_history_by_asset' in query_plan('SELECT * FROM asset_history WHERE asset_id=? ORDER BY id', (1,))


def test_first_asset_of_an_empty_database_is_number_one(api, asset):
    assert api.post(URL, json=asset(), headers=bearer('admin')).json()['id'] == 1
