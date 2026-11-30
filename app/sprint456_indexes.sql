-- Sprint II enhancement: database indexing for Services 4 and 5 (Mohammad Nasrallah).
-- Loaded after sprint456_schema.sql. Every statement is idempotent.
--
-- Sprint I already had two composite indexes:
--   threat_filters    ON threats(threat_type, severity, source)
--   audit_log_filters ON audit_logs(user_id, severity, related_service)
-- SQLite can only use a composite index through its leftmost column, so a search by severity
-- alone, by source alone, by related service alone or by date range scanned the whole table.
-- Each index below is justified by an EXPLAIN QUERY PLAN change and a timed benchmark in
-- docs/sprint2/MOHAMMAD-SPRINT2.md (scripts/sprint2/index_benchmark.py reproduces both).

-- Service 4: GET /threats/search?severity=Critical (analysts triaging the most severe
-- indicators) and the summary report's critical-threat count. Index entries are ordered by
-- (severity, rowid), so "WHERE severity=? ORDER BY id" needs no separate sort step.
CREATE INDEX IF NOT EXISTS threats_by_severity ON threats(severity);

-- Service 4: GET /threats/search?source=... (all indicators reported by one feed or sensor).
CREATE INDEX IF NOT EXISTS threats_by_source ON threats(source);

-- Service 4: exact indicator lookups without a type (is this IP/hash/domain already known?).
-- The UNIQUE(threat_type, threat_value) index only helps when the type is also supplied.
CREATE INDEX IF NOT EXISTS threats_by_value ON threats(threat_value);

-- Service 5: GET /logs/search?date_from=...&date_to=... (investigating a time window).
-- Requires the sargable range predicate in app/logs.py; substr(created_at,...) cannot use it.
CREATE INDEX IF NOT EXISTS audit_logs_by_created ON audit_logs(created_at);

-- Service 5: GET /logs/search?severity=Critical and ?related_service=... without a user id.
CREATE INDEX IF NOT EXISTS audit_logs_by_severity ON audit_logs(severity);
CREATE INDEX IF NOT EXISTS audit_logs_by_service ON audit_logs(related_service);

-- ANALYZE is deliberately not run here: statistics gathered at start-up on a nearly empty
-- table would later mislead the planner into full scans as the tables grow.
