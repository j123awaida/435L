"""Sprint II Pytest suite for Service 3: Incident Management (Hasan Nasrallah).

Unit tests cover the incident request models; API tests cover reporting, scoped visibility,
the one-step lifecycle, assignment with its transactional notification, investigation notes,
every Sprint II status code, saved investigations (favorites) and the readiness probe with its
notification-outbox check, all against a throwaway database.
"""
import json
import sqlite3
from datetime import datetime, timedelta, timezone
import pytest
from pydantic import ValidationError
from app import db, incidents
from app.sprint123_models import PREFIX, FavoriteCreate, IncidentCreate, StatusChange
from services.testing_support import assert_error, bearer, query_plan

URL = PREFIX + '/incidents'
FAVORITES = PREFIX + '/favorites'


@pytest.fixture
def api(make_client):
    with db.connect() as conn:
        conn.execute("INSERT INTO assets(id,name,owner_id) VALUES(1,'Mail server',1)")
        conn.execute("INSERT INTO assets(id,name,owner_id) VALUES(2,'HR laptop',3)")
    return make_client(incidents.app)


@pytest.fixture
def report():
    def build(**changes):
        return {'title': 'Phishing email opened', 'description': 'User clicked a link', 'category': 'Phishing',
                'severity': 'High', 'reporter_id': 3, 'asset_id': 1} | changes
    return build


@pytest.fixture
def incident(api, report):
    """An incident reported by the employee and assigned to the analyst."""
    record = api.post(URL, json=report(), headers=bearer('employee')).json()
    api.put(f'{URL}/{record["id"]}/assign', json={'analyst_id': 2}, headers=bearer('admin'))
    return record


# ----------------------------------------------------------------------------- unit: request models

@pytest.mark.parametrize('changes', [{'severity': 'Extreme'}, {'reporter_id': 0}, {'asset_id': '1'},
                                     {'title': ' '}, {'priority': 'P1'}])
def test_invalid_incident_fields_raise(report, changes):
    with pytest.raises(ValidationError):
        IncidentCreate(**report(**changes))


def test_status_and_favorite_models_reject_unknown_values():
    with pytest.raises(ValidationError):
        StatusChange(status='Done')
    with pytest.raises(ValidationError):
        FavoriteCreate(item_type='playbook', item_id=1)
    with pytest.raises(ValidationError):
        FavoriteCreate(item_type='incident', item_id=-1)


# ----------------------------------------------------------------------------- API: behaviour

def test_employee_reports_as_themselves(api, report):
    created = api.post(URL, json=report(), headers=bearer('employee'))
    assert created.status_code == 201 and created.json()['status'] == 'Open'
    assert_error(api.post(URL, json=report(reporter_id=1), headers=bearer('employee')), 403, 'as themselves')


def test_assignment_queues_exactly_one_notification(api, incident):
    with db.connect() as conn:
        events = [json.loads(r['payload_json']) for r in conn.execute('SELECT * FROM notification_outbox')]
    assert len(events) == 1 and events[0]['user_id'] == 2 and events[0]['notification_type'] == 'Incident Assignment'


def test_lifecycle_advances_one_step_and_stamps_resolution(api, incident):
    path = f'{URL}/{incident["id"]}/status'
    assert_error(api.put(path, json={'status': 'Resolved'}, headers=bearer('analyst')), 409, 'one lifecycle step')
    for state in ('Under Investigation', 'Mitigated', 'Resolved'):
        record = api.put(path, json={'status': state}, headers=bearer('analyst')).json()
    assert record['status'] == 'Resolved' and record['resolution_date']


def test_visibility_is_scoped_by_role(api, incident, report):
    api.post(URL, json=report(reporter_id=1), headers=bearer('admin'))
    assert len(api.get(URL, headers=bearer('employee')).json()) == 1
    assert len(api.get(URL, headers=bearer('analyst')).json()) == 1
    assert len(api.get(URL, headers=bearer('auditor')).json()) == 2


def test_notes_are_private_to_security_staff(api, incident):
    api.post(f'{URL}/{incident["id"]}/notes', json={'content': 'Mail headers collected'}, headers=bearer('analyst'))
    assert len(api.get(f'{URL}/{incident["id"]}', headers=bearer('admin')).json()['investigation_notes']) == 1
    assert api.get(f'{URL}/{incident["id"]}', headers=bearer('employee')).json()['investigation_notes'] == []


# ----------------------------------------------------------------------------- API: status codes

def test_400_for_invalid_input_and_inactive_reporter(api, report):
    assert_error(api.post(URL, json=report(severity='Extreme'), headers=bearer('admin')), 400, 'Invalid request')
    with db.connect() as conn:
        conn.execute("UPDATE users SET account_status='Suspended' WHERE id=3")
    assert_error(api.post(URL, json=report(), headers=bearer('admin')), 400, 'active account')


def test_400_when_assigning_a_non_analyst(api, incident):
    assert_error(api.put(f'{URL}/{incident["id"]}/assign', json={'analyst_id': 3}, headers=bearer('admin')),
                 400, 'active security analyst')


def test_401_and_403(api, incident):
    assert_error(api.get(URL), 401, 'Bearer token required')
    assert_error(api.put(f'{URL}/{incident["id"]}/assign', json={'analyst_id': 2}, headers=bearer('analyst')), 403)
    assert_error(api.post(f'{URL}/{incident["id"]}/notes', json={'content': 'x'}, headers=bearer('employee')), 403)


def test_404_for_missing_incident_and_asset(api, report):
    assert_error(api.get(URL + '/999', headers=bearer('admin')), 404, 'Incident not found')
    assert_error(api.post(URL, json=report(asset_id=99), headers=bearer('admin')), 404, 'Asset not found')


def test_409_for_notes_on_a_closed_incident(api, incident):
    path = f'{URL}/{incident["id"]}/status'
    for state in ('Under Investigation', 'Mitigated', 'Resolved', 'Closed'):
        api.put(path, json={'status': state}, headers=bearer('admin'))
    assert_error(api.post(f'{URL}/{incident["id"]}/notes', json={'content': 'late'}, headers=bearer('admin')), 409, 'Closed')


def test_500_hides_internal_details(api, monkeypatch):
    def broken(*args):
        raise RuntimeError('visible() internals')
    monkeypatch.setattr(incidents, 'check_access', broken)
    assert 'internals' not in str(assert_error(api.get(URL + '/1', headers=bearer('admin')), 500))


def test_503_when_the_database_is_locked(api, report, monkeypatch):
    def locked():
        raise sqlite3.OperationalError('database is locked')
    monkeypatch.setattr(incidents, 'connect', locked)
    assert_error(api.post(URL, json=report(), headers=bearer('admin')), 503, 'temporarily unavailable')


# ----------------------------------------------------------------------------- Sprint II: saved investigations

def test_save_list_and_remove_an_incident(api, incident):
    saved = api.post(FAVORITES, json={'item_type': 'incident', 'item_id': incident['id'], 'note': 'Check headers'},
                     headers=bearer('analyst'))
    assert saved.status_code == 201
    listed = api.get(FAVORITES, headers=bearer('analyst')).json()
    assert [(f['title'], f['status'], f['note']) for f in listed] == [('Phishing email opened', 'Open', 'Check headers')]
    assert api.delete(f'{FAVORITES}/{saved.json()["id"]}', headers=bearer('analyst')).status_code == 200
    assert api.get(FAVORITES, headers=bearer('analyst')).json() == []


def test_saved_items_show_live_status(api, incident):
    api.post(FAVORITES, json={'item_type': 'incident', 'item_id': incident['id']}, headers=bearer('admin'))
    api.put(f'{URL}/{incident["id"]}/status', json={'status': 'Under Investigation'}, headers=bearer('admin'))
    assert api.get(FAVORITES, headers=bearer('admin')).json()[0]['status'] == 'Under Investigation'


def test_duplicate_save_is_409(api, incident):
    body = {'item_type': 'incident', 'item_id': incident['id']}
    api.post(FAVORITES, json=body, headers=bearer('employee'))
    assert_error(api.post(FAVORITES, json=body, headers=bearer('employee')), 409, 'already in your saved')


@pytest.mark.parametrize('role, item_type, item_id, status', [
    ('auditor', 'incident', 1, 201),     # auditors may read every incident
    ('analyst', 'asset', 1, 201),        # asset of an incident assigned to the analyst
    ('analyst', 'asset', 2, 403),        # unrelated asset
    ('employee', 'asset', 1, 403),       # employees cannot save assets
    ('admin', 'incident', 99, 404),
])
def test_saving_follows_visibility_rules(api, incident, role, item_type, item_id, status):
    response = api.post(FAVORITES, json={'item_type': item_type, 'item_id': item_id}, headers=bearer(role))
    assert response.status_code == status, response.text


def test_users_see_and_remove_only_their_own(api, incident):
    mine = api.post(FAVORITES, json={'item_type': 'incident', 'item_id': incident['id']}, headers=bearer('admin')).json()
    assert api.get(FAVORITES, headers=bearer('auditor')).json() == []
    assert_error(api.delete(f'{FAVORITES}/{mine["id"]}', headers=bearer('auditor')), 403, 'only remove your own')
    assert_error(api.delete(f'{FAVORITES}/999', headers=bearer('admin')), 404)


def test_invalid_item_type_is_400(api):
    assert_error(api.post(FAVORITES, json={'item_type': 'vulnerability', 'item_id': 1}, headers=bearer('admin')), 400)


# ----------------------------------------------------------------------------- Sprint II: readiness

def test_ready_includes_the_outbox_check(api):
    body = api.get(PREFIX + '/ready').json()
    assert body['status'] == 'ready' and body['checks']['notification_outbox']['status'] == 'pass'


def test_stuck_notifications_degrade_without_failing_readiness(api, incident):
    stale = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()
    with db.connect() as conn:
        conn.execute('UPDATE notification_outbox SET created_at=?', (stale,))
    response = api.get(PREFIX + '/ready')
    assert response.status_code == 200 and response.json()['status'] == 'degraded'
    assert '1 pending' in response.json()['checks']['notification_outbox']['detail']


# ----------------------------------------------------------------------------- Sprint II optimization

def test_incident_notes_are_read_through_the_index(api):
    plan = query_plan('SELECT * FROM investigation_notes WHERE incident_id=? ORDER BY id', (1,))
    assert 'investigation_notes_by_incident' in plan and 'TEMP B-TREE' not in plan
