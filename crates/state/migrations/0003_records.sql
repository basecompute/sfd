-- 0003: observations, evidence, entities, findings and the delivery outbox.
-- Forward-only: never edit once released.
--
-- Each contract object is stored as its SFD canonical JSON document (`doc`) plus the columns
-- needed to query it. The document is authoritative; the columns are derived from it on write.
-- Timestamps use the fixed-width text form of sfd_state::time::encode.
-- Child/index tables reference their parent with ON DELETE CASCADE so retention deletes
-- stay one statement per parent row.

-- Observations --------------------------------------------------------------------

CREATE TABLE observations (
    tenant_id      TEXT NOT NULL,
    observation_id TEXT NOT NULL,
    detector_id    TEXT NOT NULL,
    signal_type    TEXT NOT NULL,
    window_start   TEXT NOT NULL,
    window_end     TEXT NOT NULL,
    dedupe_key     TEXT NOT NULL,
    created_at     TEXT NOT NULL,
    doc            TEXT NOT NULL,
    PRIMARY KEY (tenant_id, observation_id)
) STRICT;

-- Window overlap queries look back from "now": window_end >= query start is the selective bound.
CREATE INDEX observations_by_window_end ON observations (tenant_id, window_end);
-- API listing and pagination: window_start, then id.
CREATE INDEX observations_by_window_start ON observations (tenant_id, window_start, observation_id);

CREATE TABLE observation_entities (
    tenant_id      TEXT NOT NULL,
    entity_type    TEXT NOT NULL,
    entity_id      TEXT NOT NULL,
    observation_id TEXT NOT NULL,
    window_start   TEXT NOT NULL,
    window_end     TEXT NOT NULL,
    PRIMARY KEY (tenant_id, entity_type, entity_id, observation_id),
    FOREIGN KEY (tenant_id, observation_id) REFERENCES observations (tenant_id, observation_id)
        ON DELETE CASCADE
) STRICT, WITHOUT ROWID;

CREATE INDEX observation_entities_by_entity_window
    ON observation_entities (tenant_id, entity_type, entity_id, window_end);
CREATE INDEX observation_entities_by_type_window
    ON observation_entities (tenant_id, entity_type, window_end);
CREATE INDEX observation_entities_by_observation ON observation_entities (tenant_id, observation_id);

-- Evidence ------------------------------------------------------------------------

CREATE TABLE evidence (
    tenant_id         TEXT    NOT NULL,
    evidence_id       TEXT    NOT NULL,
    source_id         TEXT    NOT NULL,
    retrieved_at      TEXT    NOT NULL,
    source_expires_at TEXT,
    availability      TEXT    NOT NULL,
    -- Bytes of the excerpt's canonical JSON while it is stored; 0 once removed. Quota input.
    excerpt_bytes     INTEGER NOT NULL CHECK (excerpt_bytes >= 0),
    -- Set when the expiry sweep removed the excerpt or marked the source expired.
    expired_at        TEXT,
    doc               TEXT    NOT NULL,
    PRIMARY KEY (tenant_id, evidence_id)
) STRICT;

CREATE INDEX evidence_by_retrieved ON evidence (tenant_id, retrieved_at) WHERE expired_at IS NULL;
CREATE INDEX evidence_by_source_expiry ON evidence (tenant_id, source_expires_at)
    WHERE expired_at IS NULL AND source_expires_at IS NOT NULL;
CREATE INDEX evidence_by_expired ON evidence (tenant_id, expired_at) WHERE expired_at IS NOT NULL;

-- Entities ------------------------------------------------------------------------

CREATE TABLE entities (
    tenant_id   TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    entity_id   TEXT NOT NULL,
    first_seen  TEXT NOT NULL,
    last_seen   TEXT NOT NULL,
    doc         TEXT NOT NULL,
    PRIMARY KEY (tenant_id, entity_type, entity_id)
) STRICT;

CREATE INDEX entities_by_last_seen ON entities (tenant_id, last_seen);

-- Alias index. One row per (alias, entity, source): never merged across entities.
CREATE TABLE entity_aliases (
    tenant_id   TEXT NOT NULL,
    alias_type  TEXT NOT NULL,
    alias_value TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    entity_id   TEXT NOT NULL,
    source_id   TEXT NOT NULL,
    first_seen  TEXT NOT NULL,
    last_seen   TEXT NOT NULL,
    PRIMARY KEY (tenant_id, alias_type, alias_value, entity_type, entity_id, source_id),
    FOREIGN KEY (tenant_id, entity_type, entity_id) REFERENCES entities (tenant_id, entity_type, entity_id)
        ON DELETE CASCADE
) STRICT, WITHOUT ROWID;

CREATE INDEX entity_aliases_by_entity ON entity_aliases (tenant_id, entity_type, entity_id);

-- Relationship index (edges are owned by the source entity's document). source_id '' = none.
CREATE TABLE entity_relationships (
    tenant_id  TEXT NOT NULL,
    from_type  TEXT NOT NULL,
    from_id    TEXT NOT NULL,
    kind       TEXT NOT NULL,
    to_type    TEXT NOT NULL,
    to_id      TEXT NOT NULL,
    source_id  TEXT NOT NULL,
    confidence REAL,
    first_seen TEXT NOT NULL,
    last_seen  TEXT NOT NULL,
    PRIMARY KEY (tenant_id, from_type, from_id, kind, to_type, to_id, source_id),
    FOREIGN KEY (tenant_id, from_type, from_id) REFERENCES entities (tenant_id, entity_type, entity_id)
        ON DELETE CASCADE
) STRICT, WITHOUT ROWID;

CREATE INDEX entity_relationships_by_target ON entity_relationships (tenant_id, to_type, to_id);

-- Findings ------------------------------------------------------------------------

CREATE TABLE findings (
    tenant_id         TEXT    NOT NULL,
    finding_id        TEXT    NOT NULL,
    revision          INTEGER NOT NULL CHECK (revision >= 1),
    pack_id           TEXT    NOT NULL,
    finding_type      TEXT    NOT NULL,
    title             TEXT    NOT NULL,
    summary           TEXT    NOT NULL,
    severity          TEXT    NOT NULL,
    status            TEXT    NOT NULL,
    analysis_state    TEXT    NOT NULL,
    dedupe_key        TEXT    NOT NULL,
    first_observed_at TEXT    NOT NULL,
    last_observed_at  TEXT    NOT NULL,
    created_at        TEXT    NOT NULL,
    -- updated_at of the document, or created_at on revision 1.
    updated_at        TEXT    NOT NULL,
    closed_at         TEXT,
    -- Document with external_refs emptied: those live in finding_external_refs.
    doc               TEXT    NOT NULL,
    PRIMARY KEY (tenant_id, finding_id)
) STRICT;

-- At most one non-closed finding per (tenant, dedupe_key), enforced by the schema.
CREATE UNIQUE INDEX findings_one_active_per_dedupe_key ON findings (tenant_id, dedupe_key)
    WHERE status IN ('open', 'acknowledged', 'investigating');
CREATE INDEX findings_by_dedupe_closed ON findings (tenant_id, dedupe_key, closed_at)
    WHERE closed_at IS NOT NULL;
CREATE INDEX findings_by_created ON findings (tenant_id, created_at, finding_id);
CREATE INDEX findings_by_updated ON findings (tenant_id, updated_at, finding_id);
CREATE INDEX findings_by_status ON findings (tenant_id, status, severity);
CREATE INDEX findings_by_closed ON findings (tenant_id, closed_at) WHERE closed_at IS NOT NULL;

CREATE TABLE finding_revisions (
    tenant_id  TEXT    NOT NULL,
    finding_id TEXT    NOT NULL,
    revision   INTEGER NOT NULL CHECK (revision >= 1),
    revised_at TEXT    NOT NULL,
    -- Canonical JSON of the FindingRevision.
    record     TEXT    NOT NULL,
    -- Finding document as of this revision, when known (the last revision of each update).
    snapshot   TEXT,
    PRIMARY KEY (tenant_id, finding_id, revision),
    FOREIGN KEY (tenant_id, finding_id) REFERENCES findings (tenant_id, finding_id) ON DELETE CASCADE
) STRICT, WITHOUT ROWID;

CREATE TABLE finding_entities (
    tenant_id   TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    entity_id   TEXT NOT NULL,
    finding_id  TEXT NOT NULL,
    PRIMARY KEY (tenant_id, entity_type, entity_id, finding_id),
    FOREIGN KEY (tenant_id, finding_id) REFERENCES findings (tenant_id, finding_id) ON DELETE CASCADE
) STRICT, WITHOUT ROWID;

CREATE INDEX finding_entities_by_finding ON finding_entities (tenant_id, finding_id);

CREATE TABLE finding_external_refs (
    tenant_id          TEXT    NOT NULL,
    sink_id            TEXT    NOT NULL,
    external_id        TEXT    NOT NULL,
    finding_id         TEXT    NOT NULL,
    url                TEXT,
    delivered_revision INTEGER NOT NULL,
    delivered_at       TEXT,
    PRIMARY KEY (tenant_id, sink_id, external_id),
    FOREIGN KEY (tenant_id, finding_id) REFERENCES findings (tenant_id, finding_id) ON DELETE CASCADE
) STRICT, WITHOUT ROWID;

CREATE INDEX finding_external_refs_by_finding ON finding_external_refs (tenant_id, finding_id);

-- Delivery outbox -----------------------------------------------------------------

CREATE TABLE outbox (
    tenant_id       TEXT    NOT NULL,
    event_id        TEXT    NOT NULL,
    -- Enqueue order within the tenant.
    seq             INTEGER NOT NULL,
    sink_id         TEXT    NOT NULL,
    finding_id      TEXT    NOT NULL,
    revision        INTEGER NOT NULL CHECK (revision >= 1),
    event_type      TEXT    NOT NULL,
    idempotency_key TEXT    NOT NULL,
    payload         TEXT    NOT NULL,
    state           TEXT    NOT NULL CHECK (state IN ('pending', 'leased', 'delivered', 'dead')),
    attempts        INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    next_attempt_at TEXT    NOT NULL,
    lease_owner     TEXT,
    leased_until    TEXT,
    last_error      TEXT,
    dead_reason     TEXT,
    external_id     TEXT,
    external_url    TEXT,
    receipt_detail  TEXT,
    created_at      TEXT    NOT NULL,
    updated_at      TEXT    NOT NULL,
    delivered_at    TEXT,
    PRIMARY KEY (tenant_id, event_id),
    UNIQUE (tenant_id, sink_id, finding_id, revision, event_type)
) STRICT;

CREATE UNIQUE INDEX outbox_by_seq ON outbox (tenant_id, seq);
CREATE INDEX outbox_due ON outbox (tenant_id, state, next_attempt_at)
    WHERE state IN ('pending', 'leased');
CREATE INDEX outbox_by_sink_finding ON outbox (tenant_id, sink_id, finding_id, revision);
CREATE INDEX outbox_by_finding ON outbox (tenant_id, finding_id);
CREATE INDEX outbox_by_state_updated ON outbox (tenant_id, state, updated_at);
