-- Sprint II enhancements for Services 1-3 (Hasan Nasrallah). Loaded after the Sprint I schemas.
-- Every statement is idempotent.

-- Service 1 multi-factor authentication: one TOTP secret per account. enabled_at is NULL until
-- the user proves possession with a valid code. last_used_step blocks code replay.
CREATE TABLE IF NOT EXISTS user_mfa (
 user_id INTEGER PRIMARY KEY REFERENCES users(id),
 secret TEXT NOT NULL,
 created_at TEXT NOT NULL,
 enabled_at TEXT,
 last_used_step INTEGER
);

-- Service 3 saved investigations: each user's bookmarks of incidents and assets.
CREATE TABLE IF NOT EXISTS favorites (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 user_id INTEGER NOT NULL REFERENCES users(id),
 item_type TEXT NOT NULL CHECK(item_type IN ('incident','asset')),
 item_id INTEGER NOT NULL,
 note TEXT,
 created_at TEXT NOT NULL,
 UNIQUE(user_id, item_type, item_id)
);

-- Profiling-driven optimizations (requirement 4).
-- Service 2: the next-id lookup takes MAX(asset_id), and the history endpoint filters by asset_id.
CREATE INDEX IF NOT EXISTS asset_history_by_asset ON asset_history(asset_id);
-- Service 3: retrieving an incident reads only its own notes.
CREATE INDEX IF NOT EXISTS investigation_notes_by_incident ON investigation_notes(incident_id);
