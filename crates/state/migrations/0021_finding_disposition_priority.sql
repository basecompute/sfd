-- 0021: disposition state and priority of a finding as indexed virtual columns, for the
-- inbox filters. Forward-only.
ALTER TABLE findings ADD COLUMN disposition_state TEXT GENERATED ALWAYS AS (
    COALESCE(json_extract(doc, '$.disposition.state'), 'none')
) VIRTUAL;
ALTER TABLE findings ADD COLUMN priority TEXT GENERATED ALWAYS AS (
    COALESCE(json_extract(doc, '$.priority'), 'normal')
) VIRTUAL;
CREATE INDEX findings_by_disposition_updated
    ON findings (tenant_id, disposition_state, updated_at, finding_id);
CREATE INDEX findings_by_priority_updated
    ON findings (tenant_id, priority, updated_at, finding_id);
