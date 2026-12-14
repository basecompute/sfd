-- 0006: investigations and their work queue, escalations, windowed rate counters, and the
-- inference usage and budget ledgers. Forward-only: never edit once released.
--
-- Contract objects are stored as SFD canonical JSON plus the columns needed to query them.
-- No table has a column for prompt or completion text.

-- Investigations --------------------------------------------------------------

CREATE TABLE investigations (
    tenant_id              TEXT    NOT NULL,
    investigation_id       TEXT    NOT NULL,
    status                 TEXT    NOT NULL,
    trigger_kind           TEXT    NOT NULL,
    pack_id                TEXT,
    policy_id              TEXT    NOT NULL,
    config_revision        TEXT    NOT NULL,
    waiting_reason         TEXT,
    waiting_since          TEXT,
    wait_deadline          TEXT,
    -- The escalation an approval_required wait is waiting on.
    awaiting_escalation_id TEXT,
    -- Optimistic concurrency for checkpoints.
    version                INTEGER NOT NULL CHECK (version >= 1),
    created_at             TEXT    NOT NULL,
    updated_at             TEXT    NOT NULL,
    completed_at           TEXT,
    -- Work queue.
    priority               TEXT    NOT NULL CHECK (priority IN ('urgent', 'routine')),
    -- FIFO key within a priority class.
    enqueued_at            TEXT    NOT NULL,
    -- Not runnable before this time (release with backoff).
    not_before             TEXT,
    -- Runnable from this time while waiting (approval decided, retry time, cancel request).
    wake_at                TEXT,
    lease_owner            TEXT,
    leased_until           TEXT,
    -- Number of claims so far; a reclaim after a crash increments it.
    attempts               INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    cancel_requested_at    TEXT,
    cancel_requested_by    TEXT,
    -- Canonical JSON of the Investigation with step_records emptied (steps have their own table).
    doc                    TEXT    NOT NULL,
    PRIMARY KEY (tenant_id, investigation_id)
) STRICT;

CREATE INDEX investigations_by_created ON investigations (tenant_id, created_at, investigation_id);
CREATE INDEX investigations_by_status ON investigations (tenant_id, status, created_at);
CREATE INDEX investigations_runnable ON investigations (tenant_id, priority, enqueued_at, investigation_id)
    WHERE status IN ('queued', 'running', 'waiting');
CREATE INDEX investigations_by_completed ON investigations (tenant_id, completed_at)
    WHERE completed_at IS NOT NULL;
CREATE INDEX investigations_by_escalation ON investigations (tenant_id, awaiting_escalation_id)
    WHERE awaiting_escalation_id IS NOT NULL;

CREATE TABLE investigation_steps (
    tenant_id        TEXT    NOT NULL,
    investigation_id TEXT    NOT NULL,
    seq              INTEGER NOT NULL CHECK (seq >= 1),
    kind             TEXT    NOT NULL,
    outcome          TEXT    NOT NULL,
    started_at       TEXT    NOT NULL,
    finished_at      TEXT,
    provider_id      TEXT,
    model            TEXT,
    tool             TEXT,
    escalation_id    TEXT,
    attempt_id       TEXT,
    input_tokens     INTEGER,
    output_tokens    INTEGER,
    -- Canonical JSON of the StepRecord.
    record           TEXT    NOT NULL,
    PRIMARY KEY (tenant_id, investigation_id, seq),
    FOREIGN KEY (tenant_id, investigation_id) REFERENCES investigations (tenant_id, investigation_id)
        ON DELETE CASCADE
) STRICT, WITHOUT ROWID;

CREATE TABLE investigation_entities (
    tenant_id        TEXT NOT NULL,
    entity_type      TEXT NOT NULL,
    entity_id        TEXT NOT NULL,
    investigation_id TEXT NOT NULL,
    PRIMARY KEY (tenant_id, entity_type, entity_id, investigation_id),
    FOREIGN KEY (tenant_id, investigation_id) REFERENCES investigations (tenant_id, investigation_id)
        ON DELETE CASCADE
) STRICT, WITHOUT ROWID;

CREATE INDEX investigation_entities_by_investigation ON investigation_entities (tenant_id, investigation_id);

-- Findings an investigation produced (result_refs).
CREATE TABLE investigation_findings (
    tenant_id        TEXT NOT NULL,
    finding_id       TEXT NOT NULL,
    investigation_id TEXT NOT NULL,
    PRIMARY KEY (tenant_id, finding_id, investigation_id),
    FOREIGN KEY (tenant_id, investigation_id) REFERENCES investigations (tenant_id, investigation_id)
        ON DELETE CASCADE
) STRICT, WITHOUT ROWID;

CREATE INDEX investigation_findings_by_investigation ON investigation_findings (tenant_id, investigation_id);

-- Escalations ---------------------------------------------------------------

CREATE TABLE escalations (
    tenant_id             TEXT NOT NULL,
    escalation_id         TEXT NOT NULL,
    investigation_id      TEXT NOT NULL,
    idempotency_key       TEXT NOT NULL,
    from_stage            TEXT NOT NULL,
    requested_capability  TEXT NOT NULL,
    origin_kind           TEXT NOT NULL,
    pack_id               TEXT,
    created_at            TEXT NOT NULL,
    request_doc           TEXT NOT NULL,
    -- Decision (NULL until the policy gate decides).
    decision              TEXT,
    status                TEXT,
    decided_at            TEXT,
    -- Operator who approved or rejected an approval_required escalation.
    decided_by            TEXT,
    selected_provider     TEXT,
    selected_model        TEXT,
    trust_zone            TEXT,
    decision_doc          TEXT,
    updated_at            TEXT NOT NULL,
    PRIMARY KEY (tenant_id, escalation_id),
    UNIQUE (tenant_id, idempotency_key),
    FOREIGN KEY (tenant_id, investigation_id) REFERENCES investigations (tenant_id, investigation_id)
        ON DELETE CASCADE
) STRICT;

CREATE INDEX escalations_by_investigation ON escalations (tenant_id, investigation_id, created_at);
CREATE INDEX escalations_by_created ON escalations (tenant_id, created_at);
CREATE INDEX escalations_pending_approval ON escalations (tenant_id, created_at, escalation_id)
    WHERE decision = 'approval_required';

CREATE TABLE escalation_attempts (
    tenant_id     TEXT    NOT NULL,
    attempt_id    TEXT    NOT NULL,
    escalation_id TEXT    NOT NULL,
    provider_id   TEXT    NOT NULL,
    model         TEXT    NOT NULL,
    trust_zone    TEXT    NOT NULL,
    started_at    TEXT    NOT NULL,
    finished_at   TEXT,
    outcome       TEXT    NOT NULL,
    input_tokens  INTEGER,
    output_tokens INTEGER,
    -- Canonical JSON of the EscalationAttempt.
    doc           TEXT    NOT NULL,
    PRIMARY KEY (tenant_id, attempt_id),
    FOREIGN KEY (tenant_id, escalation_id) REFERENCES escalations (tenant_id, escalation_id)
        ON DELETE CASCADE
) STRICT;

CREATE INDEX escalation_attempts_by_escalation ON escalation_attempts (tenant_id, escalation_id, started_at);

-- Windowed rate counters --------------------------------

CREATE TABLE rate_counters (
    tenant_id    TEXT    NOT NULL,
    counter_key  TEXT    NOT NULL,
    window_start TEXT    NOT NULL,
    window_end   TEXT    NOT NULL,
    count        INTEGER NOT NULL CHECK (count >= 0),
    updated_at   TEXT    NOT NULL,
    PRIMARY KEY (tenant_id, counter_key, window_start)
) STRICT, WITHOUT ROWID;

CREATE INDEX rate_counters_by_end ON rate_counters (tenant_id, window_end);

-- Inference usage ledger -----------------------------------------------------------

CREATE TABLE inference_usage (
    tenant_id       TEXT    NOT NULL,
    attempt_id      TEXT    NOT NULL,
    at              TEXT    NOT NULL,
    provider_id     TEXT    NOT NULL,
    model           TEXT    NOT NULL,
    trust_zone      TEXT    NOT NULL,
    role            TEXT    NOT NULL,
    call_kind       TEXT    NOT NULL,
    pack_id         TEXT,
    priority        TEXT    NOT NULL,
    outcome         TEXT    NOT NULL,
    error_kind      TEXT,
    input_tokens    INTEGER,
    output_tokens   INTEGER,
    -- Micro-USD.
    estimated_cost  INTEGER,
    latency_ms      INTEGER,
    queue_ms        INTEGER NOT NULL,
    config_revision TEXT    NOT NULL,
    -- Budget scope, typically the investigation id.
    scope           TEXT,
    -- The full usage record as JSON (bounded size; no prompt or completion text).
    record          TEXT    NOT NULL CHECK (length(record) <= 16384),
    PRIMARY KEY (tenant_id, attempt_id)
) STRICT;

CREATE INDEX inference_usage_by_time ON inference_usage (tenant_id, at, attempt_id);
CREATE INDEX inference_usage_by_provider ON inference_usage (tenant_id, provider_id, at);
CREATE INDEX inference_usage_by_role ON inference_usage (tenant_id, role, at);
CREATE INDEX inference_usage_by_scope ON inference_usage (tenant_id, scope, at) WHERE scope IS NOT NULL;

-- Inference budget ledger ----------------------------------------------------------

CREATE TABLE inference_budget_reservations (
    tenant_id         TEXT    NOT NULL,
    reservation_id    TEXT    NOT NULL,
    scope             TEXT,
    -- UTC day (YYYY-MM-DD) of the store clock when reserved.
    day               TEXT    NOT NULL,
    provider_id       TEXT    NOT NULL,
    model             TEXT    NOT NULL,
    trust_zone        TEXT    NOT NULL,
    hosted            INTEGER NOT NULL CHECK (hosted IN (0, 1)),
    max_input_tokens  INTEGER NOT NULL,
    max_output_tokens INTEGER NOT NULL,
    -- Micro-USD.
    reserved          INTEGER NOT NULL CHECK (reserved >= 0),
    charged           INTEGER CHECK (charged IS NULL OR charged >= 0),
    state             TEXT    NOT NULL
        CHECK (state IN ('held', 'dispatched', 'reconciled', 'kept_unknown', 'released')),
    created_at        TEXT    NOT NULL,
    updated_at        TEXT    NOT NULL,
    PRIMARY KEY (tenant_id, reservation_id)
) STRICT;

CREATE INDEX inference_budget_outstanding ON inference_budget_reservations (tenant_id, created_at)
    WHERE state IN ('held', 'dispatched');
CREATE INDEX inference_budget_settled ON inference_budget_reservations (tenant_id, updated_at)
    WHERE state IN ('reconciled', 'kept_unknown', 'released');

-- Running totals, maintained in the same transaction as every reservation change.
-- kind 'day' (all spend) and 'day_hosted' are keyed by UTC day; 'scope' by scope id.
CREATE TABLE inference_budget_totals (
    tenant_id TEXT    NOT NULL,
    kind      TEXT    NOT NULL CHECK (kind IN ('day', 'day_hosted', 'scope')),
    total_key TEXT    NOT NULL,
    committed INTEGER NOT NULL DEFAULT 0 CHECK (committed >= 0),
    held      INTEGER NOT NULL DEFAULT 0 CHECK (held >= 0),
    PRIMARY KEY (tenant_id, kind, total_key)
) STRICT, WITHOUT ROWID;
