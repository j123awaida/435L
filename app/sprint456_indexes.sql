-- Sprint II enhancement: database indexing for Services 4 and 5 (Mohamad Nasrallah).
-- Loaded after sprint456_schema.sql. Every statement is idempotent.
--
-- Sprint I already had two composite indexes:
--   threat_filters    ON threats(threat_type, severity, source)
--   audit_log_filters ON audit_logs(user_id, severity, related_service)
-- SQLite can only use a composite index through its leftmost column. Each candidate below was
-- measured on its own with scripts/sprint2/index_benchmark.py (50,000 indicators, 200,000 audit
-- records): EXPLAIN QUERY PLAN with and without it, and the median of 25 timed executions.
-- A candidate is adopted only when it makes its query at least 1.5x faster.

-- Service 4: exact indicator lookup without a type ("is this IP/hash/domain already known?").
-- UNIQUE(threat_type, threat_value) only helps when the type is supplied as well.
CREATE INDEX IF NOT EXISTS threats_by_value ON threats(threat_value);

-- Service 5: GET /logs/search?date_from=...&date_to=... (investigating a time window). Requires
-- the sargable range predicate in app/logs.py; substr(created_at,...) cannot use an index.
CREATE INDEX IF NOT EXISTS audit_logs_by_created ON audit_logs(created_at);

-- Service 5: severity inside a time window ("Critical events last night"). Equality column
-- first, then the range column, so both predicates are answered by the index.
CREATE INDEX IF NOT EXISTS audit_logs_by_severity_created ON audit_logs(severity, created_at);

-- Rejected after measurement: single-column indexes on threats(severity), threats(source),
-- audit_logs(severity) and audit_logs(related_service). Those columns have only 4-5 distinct
-- values, so a paginated query (LIMIT 100, ORDER BY id) fills its page almost immediately by
-- scanning in id order; the index gave about 1x (0.8x-1.2x across benchmark runs) and would only add write cost and space.
-- An earlier Sprint II revision created them, so they are removed here.
DROP INDEX IF EXISTS threats_by_severity;
DROP INDEX IF EXISTS threats_by_source;
DROP INDEX IF EXISTS audit_logs_by_severity;
DROP INDEX IF EXISTS audit_logs_by_service;

-- ANALYZE is deliberately not run here: statistics gathered at start-up on a nearly empty
-- table would later mislead the planner into full scans as the tables grow.
