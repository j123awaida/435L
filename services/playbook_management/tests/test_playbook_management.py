"""Sprint II Pytest suite for Service 9: Security Playbook and Response Automation (Joseph Awaida).

Unit tests cover the action models and the stalled-workflow scan with a controlled clock; API
tests cover playbooks, ordered response actions, the append-only execution history, every Sprint
II status code and incomplete workflow alerts (detection, notification, de-duplication,
visibility), all against a throwaway database.
"""
import json
import sqlite3
from datetime import datetime, timedelta, timezone
import pytest
from pydantic import ValidationError
from app import db, playbooks, workflow_alerts
from app.common import PREFIX
from app.models import ActionCreate, ActionUpdate
from services.testing_support import assert_error, bearer

URL = PREFIX + '/playbooks'
ALERTS = PREFIX + '/workflow-alerts'
LATER = datetime.now(timezone.utc) + timedelta(hours=3)


@pytest.fixture
def api(make_client):
    return make_client(playbooks.app)


@pytest.fixture
def playbook(api):
    record = api.post(URL, json={'name': 'Ransomware containment', 'description': 'Isolate and recover',
                                 'incident_category': 'Malware', 'severity': 'Critical'}, headers=bearer('admin')).json()
    steps = [api.post(f'{URL}/{record["id"]}/actions', json={'description': text, 'step_number': n, 'assigned_user_id': user},
                      headers=bearer('admin')).json()
             for n, text, user in [(1, 'Isolate host', 2), (2, 'Restore backups', None)]]
    return record | {'steps': steps}


def outbox():
    with db.connect() as conn:
        return [json.loads(row[0]) for row in conn.execute('SELECT payload_json FROM notification_outbox ORDER BY rowid')]


# ----------------------------------------------------------------------------- unit: models and scan

@pytest.mark.parametrize('step', [0, -1, '1', 1.5])
def test_step_numbers_must_be_positive_integers(step):
    with pytest.raises(ValidationError):
        ActionCreate(description='Isolate', step_number=step)


def test_action_status_is_a_closed_set():
    with pytest.raises(ValidationError):
        ActionUpdate(status='Done')


def test_scan_ignores_recent_and_finished_work(playbook):
    assert workflow_alerts.scan()['stalled'] == 0, 'nothing is stale right after creation'


def test_scan_alerts_after_the_threshold(playbook, monkeypatch):
    monkeypatch.setenv('WORKFLOW_STALE_MINUTES', '120')
    assert workflow_alerts.scan(at=LATER - timedelta(hours=2, minutes=30))['stalled'] == 0
    result = workflow_alerts.scan(at=LATER)
    assert result['stalled'] == 2 and result['alerted'] == 2


# ----------------------------------------------------------------------------- API: playbooks and actions

def test_steps_must_follow_the_order(api, playbook):
    second = playbook['steps'][1]['id']
    assert_error(api.put(f'{PREFIX}/actions/{second}/status', json={'status': 'In Progress', 'assigned_user_id': 1},
                         headers=bearer('admin')), 409, 'earlier response steps')


def test_starting_requires_an_assignee(api, playbook):
    second = playbook['steps'][1]['id']
    assert_error(api.put(f'{PREFIX}/actions/{second}/status', json={'status': 'In Progress'}, headers=bearer('admin')),
                 400, 'Assign an active analyst')


def test_history_is_append_only_and_survives_deletion(api, playbook):
    first = playbook['steps'][0]['id']
    api.put(f'{PREFIX}/actions/{first}/status', json={'status': 'In Progress'}, headers=bearer('analyst'))
    assert api.delete(f'{URL}/{playbook["id"]}', headers=bearer('admin')).status_code == 200
    with db.connect() as conn:
        assert conn.execute('SELECT COUNT(*) FROM action_history WHERE playbook_id=?', (playbook['id'],)).fetchone()[0] == 3
        with pytest.raises(sqlite3.IntegrityError, match='immutable'):
            conn.execute('DELETE FROM action_history')


# ----------------------------------------------------------------------------- API: status codes

def test_400_for_invalid_input_and_non_qualified_assignee(api, playbook):
    assert_error(api.post(URL, json={'name': 'x'}, headers=bearer('admin')), 400, 'Invalid request')
    assert_error(api.post(f'{URL}/{playbook["id"]}/actions', json={'description': 'Notify', 'step_number': 3,
                                                                   'assigned_user_id': 3}, headers=bearer('admin')),
                 400, 'active administrator or analyst')


def test_401_403_404_409(api, playbook):
    assert_error(api.get(URL), 401)
    assert_error(api.get(URL, headers=bearer('employee')), 403)
    assert_error(api.delete(f'{URL}/{playbook["id"]}', headers=bearer('analyst')), 403)
    assert_error(api.get(f'{URL}/999', headers=bearer('admin')), 404, 'Playbook not found')
    assert_error(api.post(f'{URL}/{playbook["id"]}/actions', json={'description': 'Dup', 'step_number': 1},
                          headers=bearer('admin')), 409)


def test_500_hides_internal_details(api, monkeypatch):
    def broken(*args):
        raise RuntimeError('workflow internals')
    monkeypatch.setattr(workflow_alerts, 'scan', broken)
    assert 'internals' not in str(assert_error(api.post(ALERTS + '/scan', headers=bearer('admin')), 500))


def test_503_when_the_database_is_locked(api, monkeypatch):
    def locked():
        raise sqlite3.OperationalError('database is locked')
    monkeypatch.setattr(playbooks, 'connect', locked)
    assert_error(api.get(URL, headers=bearer('admin')), 503, 'temporarily unavailable')


# ----------------------------------------------------------------------------- Sprint II: incomplete workflow alerts

def test_stalled_actions_notify_the_responsible_person(api, playbook, monkeypatch):
    monkeypatch.setenv('WORKFLOW_STALE_MINUTES', '0')
    result = api.post(ALERTS + '/scan', headers=bearer('admin')).json()
    assert result['alerted'] == 2
    notified = {(p['user_id'], p['notification_type']) for p in outbox()}
    # Step 1 is assigned to the analyst (2); step 2 is unassigned, so the playbook creator (1) is told.
    assert notified == {(2, 'System Notification'), (1, 'System Notification')}


def test_a_stall_is_alerted_only_once(api, playbook, monkeypatch):
    monkeypatch.setenv('WORKFLOW_STALE_MINUTES', '0')
    api.post(ALERTS + '/scan', headers=bearer('admin'))
    again = api.post(ALERTS + '/scan', headers=bearer('admin')).json()
    assert (again['alerted'], again['already_alerted']) == (0, 2) and len(outbox()) == 2


def test_a_new_stall_after_progress_is_alerted_again(api, playbook, monkeypatch):
    monkeypatch.setenv('WORKFLOW_STALE_MINUTES', '0')
    api.post(ALERTS + '/scan', headers=bearer('admin'))
    api.put(f'{PREFIX}/actions/{playbook["steps"][0]["id"]}/status', json={'status': 'In Progress'}, headers=bearer('analyst'))
    result = api.post(ALERTS + '/scan', headers=bearer('admin')).json()
    assert result['alerted'] == 1 and result['alerts'][0]['status'] == 'In Progress'
    assert outbox()[-1]['severity'] == 'High'


def test_completed_actions_are_never_alerted(api, playbook, monkeypatch):
    first = playbook['steps'][0]['id']
    for state in ('In Progress', 'Completed'):
        api.put(f'{PREFIX}/actions/{first}/status', json={'status': state}, headers=bearer('analyst'))
    monkeypatch.setenv('WORKFLOW_STALE_MINUTES', '0')
    assert [a['action_id'] for a in api.post(ALERTS + '/scan', headers=bearer('admin')).json()['alerts']] == \
        [playbook['steps'][1]['id']]


def test_alert_visibility_and_permissions(api, playbook, monkeypatch):
    monkeypatch.setenv('WORKFLOW_STALE_MINUTES', '0')
    api.post(ALERTS + '/scan', headers=bearer('admin'))
    assert len(api.get(ALERTS, headers=bearer('auditor')).json()) == 2
    assert [a['notified_user_id'] for a in api.get(ALERTS, headers=bearer('analyst')).json()] == [2]
    assert_error(api.post(ALERTS + '/scan', headers=bearer('analyst')), 403)
    assert_error(api.get(ALERTS, headers=bearer('employee')), 403)
