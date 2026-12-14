-- 0010: partial indexes over active findings for the inbox. Forward-only.
--
-- sqlite_stat1 statistics keep only an average number of rows per key, so even after
-- ANALYZE / PRAGMA optimize the planner cannot tell that the active statuses are rare among
-- many resolved findings. These partial indexes hold only active findings, in the two inbox
-- orders; Findings::list_with uses them when the status filter is exactly the active set
-- (written as literals, which a partial index needs).
CREATE INDEX findings_active_by_updated ON findings (tenant_id, updated_at, finding_id)
    WHERE status IN ('open', 'acknowledged', 'investigating');
CREATE INDEX findings_active_by_rank ON findings (tenant_id, severity_rank, updated_at, finding_id)
    WHERE status IN ('open', 'acknowledged', 'investigating');
