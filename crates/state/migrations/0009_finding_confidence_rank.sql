-- 0009: finding confidence and severity-rank columns for filtering and severity ordering, and
-- indexes for the inbox's common views. Forward-only.

ALTER TABLE findings ADD COLUMN confidence_level TEXT
    CHECK (confidence_level IS NULL OR confidence_level IN ('low', 'medium', 'high'));
-- info 0 < low 1 < medium 2 < high 3 < critical 4.
ALTER TABLE findings ADD COLUMN severity_rank INTEGER
    CHECK (severity_rank IS NULL OR severity_rank BETWEEN 0 AND 4);

-- Eager backfill from the stored documents, inside this migration's transaction: every
-- finding document has `confidence.level` (a required contract field), and severity is
-- already a column. From here on every create and update writes both columns, and an older
-- binary cannot write findings without them because it refuses to open this schema.
UPDATE findings SET
    confidence_level = json_extract(doc, '$.confidence.level'),
    severity_rank = CASE severity
        WHEN 'info' THEN 0 WHEN 'low' THEN 1 WHEN 'medium' THEN 2 WHEN 'high' THEN 3
        WHEN 'critical' THEN 4 END;

-- Severity order: rank, then most recently updated, then id.
CREATE INDEX findings_by_rank ON findings (tenant_id, severity_rank, updated_at, finding_id);
-- Inbox by status (active statuses), newest updated first.
CREATE INDEX findings_by_status_updated ON findings (tenant_id, status, updated_at, finding_id);
CREATE INDEX findings_by_pack_updated ON findings (tenant_id, pack_id, updated_at, finding_id);
CREATE INDEX findings_by_severity_updated ON findings (tenant_id, severity, updated_at, finding_id);
CREATE INDEX findings_by_confidence_updated
    ON findings (tenant_id, confidence_level, updated_at, finding_id);
