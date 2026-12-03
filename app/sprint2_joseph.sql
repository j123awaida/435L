-- Sprint II enhancements for Services 7-9 (Joseph Awaida). Loaded after the Sprint I schemas.
-- Every statement is idempotent.

-- Service 8 third-party notification provider: one delivery per critical notification.
-- status: Pending -> Delivered, or Retrying (with next_attempt_at) -> Failed after the limit.
CREATE TABLE IF NOT EXISTS notification_deliveries (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 notification_id INTEGER NOT NULL UNIQUE,
 channel TEXT NOT NULL,
 recipient TEXT NOT NULL,
 status TEXT NOT NULL DEFAULT 'Pending' CHECK(status IN ('Pending','Retrying','Delivered','Failed')),
 attempts INTEGER NOT NULL DEFAULT 0,
 provider_message_id TEXT,
 last_error TEXT,
 next_attempt_at TEXT,
 created_at TEXT NOT NULL,
 updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS notification_delivery_queue ON notification_deliveries(status, next_attempt_at);

-- Service 9 incomplete workflow alerts: one alert per action per stalled status, so repeated
-- scans never notify twice for the same stall.
CREATE TABLE IF NOT EXISTS workflow_alerts (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 action_id INTEGER NOT NULL,
 playbook_id INTEGER NOT NULL,
 action_status TEXT NOT NULL,
 notified_user_id INTEGER NOT NULL REFERENCES users(id),
 stalled_since TEXT NOT NULL,
 alerted_at TEXT NOT NULL,
 UNIQUE(action_id, action_status, stalled_since)
);

-- Profiling confirmed full scans for per-action MAX(recorded_at) and per-playbook history.
CREATE INDEX IF NOT EXISTS action_history_by_action ON action_history(action_id, recorded_at);
CREATE INDEX IF NOT EXISTS action_history_by_playbook ON action_history(playbook_id);
