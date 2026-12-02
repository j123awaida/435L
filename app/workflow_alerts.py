"""Sprint II enhancement: incomplete workflow alerts for Service 9 (Joseph Awaida).

A response action that sits in Pending or In Progress for longer than WORKFLOW_STALE_MINUTES
(default 60) is stalled. A scan finds stalled actions and notifies the person responsible: the
assigned analyst/administrator, or the playbook's creator when nobody is assigned. Notifications
go through the existing notification outbox, so the notification worker delivers them to
Service 8 over HTTP with retries, exactly like vulnerability alerts.

Duplicate alerts are prevented by workflow_alerts' unique key (action, status, stalled since):
scanning again finds the same stall and skips it. If the action moves on and stalls again, the
new stall has a new "stalled since" time and is alerted once more.
"""
import json
import os
import uuid
from datetime import datetime, timedelta, timezone
from .auth import now
from .db import connect


def stale_minutes():
    return float(os.getenv('WORKFLOW_STALE_MINUTES', '60'))


def scan(at=None):
    moment = at or datetime.now(timezone.utc)
    cutoff = (moment - timedelta(minutes=stale_minutes())).isoformat()
    result = {'checked_at': moment.isoformat(), 'stale_after_minutes': stale_minutes(), 'stalled': 0,
              'alerted': 0, 'already_alerted': 0, 'alerts': []}
    with connect() as db:
        db.execute('BEGIN IMMEDIATE')
        stalled = db.execute('''
            SELECT a.id AS action_id, a.playbook_id, a.status, a.description, a.step_number,
                   COALESCE(a.assigned_user_id, p.created_by) AS notify_user_id, p.name AS playbook,
                   (SELECT MAX(h.recorded_at) FROM action_history h WHERE h.action_id = a.id) AS stalled_since
            FROM actions a JOIN playbooks p ON p.id = a.playbook_id
            WHERE a.status IN ('Pending', 'In Progress')''').fetchall()
        for row in stalled:
            if row['stalled_since'] is None or row['stalled_since'] > cutoff:
                continue
            result['stalled'] += 1
            inserted = db.execute('INSERT OR IGNORE INTO workflow_alerts(action_id,playbook_id,action_status,'
                                  'notified_user_id,stalled_since,alerted_at) VALUES(?,?,?,?,?,?)',
                                  (row['action_id'], row['playbook_id'], row['status'], row['notify_user_id'],
                                   row['stalled_since'], now()))
            if inserted.rowcount == 0:
                result['already_alerted'] += 1
                continue
            hours = (moment - datetime.fromisoformat(row['stalled_since'])).total_seconds() / 3600
            payload = {'user_id': row['notify_user_id'],
                       'title': f'Response step stalled: {row["playbook"]} step {row["step_number"]}'[:2000],
                       'message': (f'Action {row["action_id"]} "{row["description"]}" has been {row["status"]} for '
                                   f'{hours:.1f} hours. Update it or reassign it.')[:2000],
                       'notification_type': 'System Notification',
                       'severity': 'High' if row['status'] == 'In Progress' else 'Medium'}
            db.execute('INSERT INTO notification_outbox(event_id,payload_json,created_at) VALUES(?,?,?)',
                       (str(uuid.uuid4()), json.dumps(payload, sort_keys=True), now()))
            result['alerted'] += 1
            result['alerts'].append({'action_id': row['action_id'], 'playbook_id': row['playbook_id'],
                                     'status': row['status'], 'notified_user_id': row['notify_user_id'],
                                     'stalled_since': row['stalled_since'], 'stalled_hours': round(hours, 1)})
    return result
