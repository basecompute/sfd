-- 0008: homes for the investigation orchestrator's own state (replacing its KvState
-- stopgap): working state, operator requests, escalation extensions, metric counters, and a
-- backlog index. Forward-only.

-- The orchestrator's opaque run state (bounded JSON, never prompt or completion text).
ALTER TABLE investigations ADD COLUMN working_state TEXT
    CHECK (working_state IS NULL OR length(working_state) <= 131072);

-- Host bookkeeping per escalation that the contract does not carry (bounded JSON).
ALTER TABLE escalations ADD COLUMN extension TEXT
    CHECK (extension IS NULL OR length(extension) <= 16384);

-- Operator requests that arrive while an investigation is active ("request deeper analysis").
CREATE TABLE investigation_operator_requests (
    tenant_id        TEXT    NOT NULL,
    investigation_id TEXT    NOT NULL,
    seq              INTEGER NOT NULL CHECK (seq >= 1),
    kind             TEXT    NOT NULL,
    requested_by     TEXT    NOT NULL,
    requested_at     TEXT    NOT NULL,
    detail           TEXT    NOT NULL CHECK (length(detail) <= 4096),
    PRIMARY KEY (tenant_id, investigation_id, seq),
    FOREIGN KEY (tenant_id, investigation_id) REFERENCES investigations (tenant_id, investigation_id)
        ON DELETE CASCADE
) STRICT, WITHOUT ROWID;

-- Monotonic totals for dashboards, per fixed time bucket.
CREATE TABLE metric_counters (
    tenant_id    TEXT    NOT NULL,
    counter_key  TEXT    NOT NULL,
    bucket_start TEXT    NOT NULL,
    value        INTEGER NOT NULL CHECK (value >= 0),
    PRIMARY KEY (tenant_id, counter_key, bucket_start)
) STRICT, WITHOUT ROWID;

CREATE INDEX metric_counters_by_bucket ON metric_counters (tenant_id, bucket_start);

-- Backlog depth and age by priority, status and waiting reason (computed at read time).
CREATE INDEX investigations_backlog
    ON investigations (tenant_id, priority, status, waiting_reason, enqueued_at)
    WHERE status IN ('queued', 'running', 'waiting');
