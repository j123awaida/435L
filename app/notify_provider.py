"""Sprint II enhancement: third-party notification provider for Service 8 (Joseph Awaida).

Critical alerts must reach people outside the application, so every notification at or above
NOTIFY_PROVIDER_MIN_SEVERITY (default High) also gets an e-mail delivery through an external
provider's HTTP API. The provider here is a local mock (app/mock_provider.py) with the same
shape as real e-mail/SMS APIs: bearer API key, 202 Accepted with a message id, 401 for a bad key,
5xx when it is down.

* Credentials: NOTIFY_PROVIDER_URL and NOTIFY_PROVIDER_API_KEY come from the environment (or
  NOTIFY_PROVIDER_API_KEY_FILE, e.g. a Docker secret). They are never stored, logged or
  returned; rotating the key means changing the variable and restarting.
* Delivery status is tracked per notification: Pending -> Delivered, or Retrying with
  exponential backoff (30 s, 60 s, 120 s ...) -> Failed after NOTIFY_PROVIDER_MAX_ATTEMPTS.
* Only the error category is recorded (HTTP status or exception type), never response bodies.
"""
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
import httpx
from .auth import now
from .db import connect

SEVERITY_ORDER = ['Low', 'Medium', 'High', 'Critical']
DEFAULT_TIMEOUT = 5.0


class ProviderNotConfigured(Exception):
    pass


def settings():
    key = os.getenv('NOTIFY_PROVIDER_API_KEY')
    key_file = os.getenv('NOTIFY_PROVIDER_API_KEY_FILE')
    if not key and key_file and Path(key_file).exists():
        key = Path(key_file).read_text().strip()
    return {'url': os.getenv('NOTIFY_PROVIDER_URL'), 'key': key,
            'max_attempts': int(os.getenv('NOTIFY_PROVIDER_MAX_ATTEMPTS', '3')),
            'min_severity': os.getenv('NOTIFY_PROVIDER_MIN_SEVERITY', 'High'),
            'timeout': float(os.getenv('NOTIFY_PROVIDER_TIMEOUT', str(DEFAULT_TIMEOUT)))}


def needs_delivery(severity):
    minimum = settings()['min_severity']
    return SEVERITY_ORDER.index(severity) >= SEVERITY_ORDER.index(minimum if minimum in SEVERITY_ORDER else 'High')


def queue_delivery(db, record):
    """Called inside the notification's own transaction, so a delivery exists iff the notification does."""
    if not needs_delivery(record['severity']):
        return
    row = db.execute('SELECT p.email, u.username FROM users u LEFT JOIN user_profiles p ON p.user_id=u.id WHERE u.id=?',
                     (record['user_id'],)).fetchone()
    recipient = (row['email'] if row and row['email'] else f'{row["username"] if row else "user"}@security.local')
    stamp = now()
    db.execute('INSERT OR IGNORE INTO notification_deliveries(notification_id,channel,recipient,created_at,updated_at) '
               'VALUES(?,?,?,?,?)', (record['id'], 'email', recipient, stamp, stamp))


def backoff(attempts):
    return timedelta(seconds=30 * 2 ** (attempts - 1))


def http_client(timeout):
    """Overridden in tests to route the provider URL to an in-process mock."""
    return httpx.Client(timeout=timeout)


def dispatch(limit=50, at=None):
    """Send every due delivery once. Returns a summary; raises ProviderNotConfigured without credentials."""
    config = settings()
    if not config['url'] or not config['key']:
        raise ProviderNotConfigured('NOTIFY_PROVIDER_URL and NOTIFY_PROVIDER_API_KEY must be set')
    moment = at or datetime.now(timezone.utc)
    with connect() as db:
        due = [dict(row) for row in db.execute(
            "SELECT d.*, n.title, n.message, n.severity FROM notification_deliveries d "
            "JOIN notifications n ON n.id=d.notification_id "
            "WHERE d.status='Pending' OR (d.status='Retrying' AND d.next_attempt_at<=?) ORDER BY d.id LIMIT ?",
            (moment.isoformat(), limit))]
    summary = {'attempted': 0, 'delivered': 0, 'retrying': 0, 'failed': 0}
    client = http_client(config['timeout'])
    try:
        for delivery in due:
            summary['attempted'] += 1
            attempts = delivery['attempts'] + 1
            try:
                response = client.post(config['url'].rstrip('/') + '/v1/messages',
                                       headers={'Authorization': f'Bearer {config["key"]}',
                                                'Idempotency-Key': f'notification-{delivery["notification_id"]}'},
                                       json={'channel': delivery['channel'], 'to': delivery['recipient'],
                                             'subject': f'[{delivery["severity"]}] {delivery["title"]}',
                                             'body': delivery['message']})
                response.raise_for_status()
                message_id = response.json().get('message_id')
            except httpx.HTTPStatusError as error:
                outcome, reason = 'error', f'HTTP {error.response.status_code}'
            except (httpx.HTTPError, ValueError) as error:
                outcome, reason = 'error', type(error).__name__
            else:
                outcome, reason = 'ok', None
            with connect() as db:
                if outcome == 'ok':
                    db.execute("UPDATE notification_deliveries SET status='Delivered', attempts=?, provider_message_id=?, "
                               "last_error=NULL, next_attempt_at=NULL, updated_at=? WHERE id=?",
                               (attempts, message_id, now(), delivery['id']))
                    summary['delivered'] += 1
                elif attempts >= config['max_attempts'] or reason == 'HTTP 401':
                    # A rejected credential will not fix itself by retrying: fail fast and surface it.
                    db.execute("UPDATE notification_deliveries SET status='Failed', attempts=?, last_error=?, "
                               "next_attempt_at=NULL, updated_at=? WHERE id=?", (attempts, reason, now(), delivery['id']))
                    summary['failed'] += 1
                else:
                    db.execute("UPDATE notification_deliveries SET status='Retrying', attempts=?, last_error=?, "
                               "next_attempt_at=?, updated_at=? WHERE id=?",
                               (attempts, reason, (moment + backoff(attempts)).isoformat(), now(), delivery['id']))
                    summary['retrying'] += 1
    finally:
        client.close()
    return summary
