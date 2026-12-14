-- 0012: retention and deletion by data class, storage accounting, the raw-event buffer and
-- explicit evidence expiry. Forward-only: never edit once
-- released.

-- Raw-event buffer ------------------------------------
--
-- Raw events kept so that evidence citing an event (EvidenceReference::Event) can still be
-- read after the stream has dropped the message (a work-queue stream deletes it on ack).
-- Bounded by `expires_at` (set by the writer from its buffer TTL, and copied into the
-- evidence's `source_expires_at`) and by the storage quota: at the hard limit new rows are
-- refused before anything else (sfd_state::storage).
CREATE TABLE raw_event_buffer (
    tenant_id      TEXT NOT NULL,
    event_id       TEXT NOT NULL,
    source_id      TEXT NOT NULL,
    event_time     TEXT NOT NULL,
    buffered_at    TEXT NOT NULL,
    expires_at     TEXT NOT NULL,
    classification TEXT NOT NULL,
    content_hash   TEXT NOT NULL CHECK (length(content_hash) = 64),
    -- Canonical JSON.
    payload        TEXT NOT NULL,
    PRIMARY KEY (tenant_id, event_id)
) STRICT;

CREATE INDEX raw_event_buffer_by_expiry ON raw_event_buffer (tenant_id, expires_at);

-- Which evidence each finding cites -----------------------------------------------------------
--
-- Maintained from findings.doc by triggers, so every write path keeps it exact. Retention
-- never deletes an evidence record cited by a finding that is still retained.
CREATE TABLE finding_evidence (
    tenant_id   TEXT NOT NULL,
    evidence_id TEXT NOT NULL,
    finding_id  TEXT NOT NULL,
    PRIMARY KEY (tenant_id, evidence_id, finding_id),
    FOREIGN KEY (tenant_id, finding_id) REFERENCES findings (tenant_id, finding_id) ON DELETE CASCADE
) STRICT, WITHOUT ROWID;

CREATE INDEX finding_evidence_by_finding ON finding_evidence (tenant_id, finding_id);

INSERT OR IGNORE INTO finding_evidence (tenant_id, evidence_id, finding_id)
SELECT f.tenant_id, j.value, f.finding_id
FROM findings f, json_each(f.doc, '$.evidence_refs') j
WHERE j.type = 'text';

CREATE TRIGGER finding_evidence_on_insert AFTER INSERT ON findings
BEGIN
    INSERT OR IGNORE INTO finding_evidence (tenant_id, evidence_id, finding_id)
    SELECT NEW.tenant_id, value, NEW.finding_id FROM json_each(NEW.doc, '$.evidence_refs')
    WHERE type = 'text';
END;

CREATE TRIGGER finding_evidence_on_update AFTER UPDATE OF doc ON findings
WHEN json_extract(OLD.doc, '$.evidence_refs') IS NOT json_extract(NEW.doc, '$.evidence_refs')
BEGIN
    DELETE FROM finding_evidence WHERE tenant_id = NEW.tenant_id AND finding_id = NEW.finding_id;
    INSERT OR IGNORE INTO finding_evidence (tenant_id, evidence_id, finding_id)
    SELECT NEW.tenant_id, value, NEW.finding_id FROM json_each(NEW.doc, '$.evidence_refs')
    WHERE type = 'text';
END;

-- Evidence tombstones -------------------------------------------------------------------------
--
-- Written in the same transaction that deletes an evidence record, so a reader resolving a
-- reference gets "expired at T under policy P" instead of a dangling id.
-- Removed if the same evidence id is stored again.
CREATE TABLE evidence_tombstones (
    tenant_id    TEXT NOT NULL,
    evidence_id  TEXT NOT NULL,
    source_id    TEXT NOT NULL,
    content_hash TEXT,
    retrieved_at TEXT NOT NULL,
    -- When the record was marked expired (excerpt removed or source gone), if it was.
    expired_at   TEXT,
    deleted_at   TEXT NOT NULL,
    policy       TEXT NOT NULL,
    reason       TEXT NOT NULL,
    PRIMARY KEY (tenant_id, evidence_id)
) STRICT, WITHOUT ROWID;

CREATE INDEX evidence_tombstones_by_deleted ON evidence_tombstones (tenant_id, deleted_at);

CREATE TRIGGER evidence_tombstone_cleared AFTER INSERT ON evidence
BEGIN
    DELETE FROM evidence_tombstones
    WHERE tenant_id = NEW.tenant_id AND evidence_id = NEW.evidence_id;
END;

-- Audit retention anchors ---------------------------------------------------------------------
--
-- Records with seq <= anchor_seq may be deleted (and only those: the delete trigger below);
-- verification starts from (anchor_seq, anchor_hash) instead of the genesis hash. An anchor
-- only moves forward and is never deleted, so a truncated chain stays verifiable from it.
CREATE TABLE audit_anchors (
    tenant_id    TEXT    NOT NULL PRIMARY KEY,
    anchor_seq   INTEGER NOT NULL CHECK (anchor_seq >= 1),
    anchor_hash  TEXT    NOT NULL CHECK (length(anchor_hash) = 64),
    -- recorded_at of the anchor record itself.
    anchor_recorded_at TEXT NOT NULL,
    updated_at   TEXT    NOT NULL,
    policy       TEXT    NOT NULL,
    pruned_total INTEGER NOT NULL CHECK (pruned_total >= 0)
) STRICT;

CREATE TRIGGER audit_anchors_forward_only BEFORE UPDATE ON audit_anchors
WHEN NEW.anchor_seq < OLD.anchor_seq OR NEW.tenant_id IS NOT OLD.tenant_id
BEGIN
    SELECT RAISE(ABORT, 'audit anchors only move forward');
END;

CREATE TRIGGER audit_anchors_no_delete BEFORE DELETE ON audit_anchors
BEGIN
    SELECT RAISE(ABORT, 'audit anchors are permanent');
END;

DROP TRIGGER audit_log_no_delete;

CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log
WHEN NOT EXISTS (
    SELECT 1 FROM audit_anchors a WHERE a.tenant_id = OLD.tenant_id AND OLD.seq <= a.anchor_seq
)
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;

-- Retention status and purges -----------------------------------------------------------------

-- Last retention run per tenant and data class (sfd_state::retention).
CREATE TABLE retention_status (
    tenant_id        TEXT    NOT NULL,
    class            TEXT    NOT NULL,
    last_run_at      TEXT    NOT NULL,
    last_run_deleted INTEGER NOT NULL CHECK (last_run_deleted >= 0),
    last_run_complete INTEGER NOT NULL CHECK (last_run_complete IN (0, 1)),
    total_deleted    INTEGER NOT NULL CHECK (total_deleted >= 0),
    -- Earliest value of the class's retention column among retained rows.
    oldest_retained  TEXT,
    -- Rows eligible but not yet deleted when the run ended (counted up to a cap).
    backlog          INTEGER NOT NULL CHECK (backlog >= 0),
    backlog_capped   INTEGER NOT NULL CHECK (backlog_capped IN (0, 1)),
    -- Canonical JSON of the class policy used.
    policy           TEXT    NOT NULL,
    PRIMARY KEY (tenant_id, class)
) STRICT, WITHOUT ROWID;

-- Deletion on request. Kept after the purge: it is the record that the purge happened. The
-- purged subject is stored only as a digest (entity purges), never in clear.
CREATE TABLE data_purges (
    purge_id      TEXT NOT NULL PRIMARY KEY,
    tenant_id     TEXT NOT NULL,
    kind          TEXT NOT NULL CHECK (kind IN ('tenant', 'entity')),
    target_digest TEXT NOT NULL,
    requested_by  TEXT NOT NULL,
    reason        TEXT NOT NULL,
    started_at    TEXT NOT NULL,
    completed_at  TEXT,
    -- Canonical JSON: rows deleted per table so far.
    deleted       TEXT NOT NULL
) STRICT;

CREATE INDEX data_purges_by_tenant ON data_purges (tenant_id, started_at);

-- Storage accounting --------------------------------------------------------------------------
--
-- Logical bytes (stored text and blob payloads, plus small fixed allowances) and rows per
-- tenant and data class, maintained by the triggers below in the same transaction as every
-- write, so reading a tenant's usage is one indexed lookup. Physical size (pages, indexes,
-- free pages) is measured separately (PRAGMA page_count, dbstat).
CREATE TABLE storage_usage (
    tenant_id TEXT    NOT NULL,
    class     TEXT    NOT NULL,
    rows      INTEGER NOT NULL,
    bytes     INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, class)
) STRICT, WITHOUT ROWID;

-- raw_event_buffer -> raw_events
INSERT INTO storage_usage (tenant_id, class, rows, bytes)
SELECT s.tenant_id, 'raw_events', COUNT(*), COALESCE(SUM(octet_length(s.payload)), 0) FROM raw_event_buffer s WHERE true GROUP BY s.tenant_id
ON CONFLICT (tenant_id, class) DO UPDATE
SET rows = rows + excluded.rows, bytes = bytes + excluded.bytes;

CREATE TRIGGER storage_usage_raw_event_buffer_insert AFTER INSERT ON raw_event_buffer
BEGIN
    INSERT OR IGNORE INTO storage_usage (tenant_id, class, rows, bytes)
    VALUES (NEW.tenant_id, 'raw_events', 0, 0);
    UPDATE storage_usage SET rows = rows + 1, bytes = bytes + (octet_length(NEW.payload))
    WHERE tenant_id = NEW.tenant_id AND class = 'raw_events';
END;

CREATE TRIGGER storage_usage_raw_event_buffer_delete AFTER DELETE ON raw_event_buffer
BEGIN
    UPDATE storage_usage SET rows = rows - 1, bytes = bytes - (octet_length(OLD.payload))
    WHERE tenant_id = OLD.tenant_id AND class = 'raw_events';
END;

CREATE TRIGGER storage_usage_raw_event_buffer_update AFTER UPDATE OF payload ON raw_event_buffer
BEGIN
    UPDATE storage_usage SET bytes = bytes + (octet_length(NEW.payload)) - (octet_length(OLD.payload))
    WHERE tenant_id = NEW.tenant_id AND class = 'raw_events';
END;

-- observations -> observations
INSERT INTO storage_usage (tenant_id, class, rows, bytes)
SELECT s.tenant_id, 'observations', COUNT(*), COALESCE(SUM(octet_length(s.doc)), 0) FROM observations s WHERE true GROUP BY s.tenant_id
ON CONFLICT (tenant_id, class) DO UPDATE
SET rows = rows + excluded.rows, bytes = bytes + excluded.bytes;

CREATE TRIGGER storage_usage_observations_insert AFTER INSERT ON observations
BEGIN
    INSERT OR IGNORE INTO storage_usage (tenant_id, class, rows, bytes)
    VALUES (NEW.tenant_id, 'observations', 0, 0);
    UPDATE storage_usage SET rows = rows + 1, bytes = bytes + (octet_length(NEW.doc))
    WHERE tenant_id = NEW.tenant_id AND class = 'observations';
END;

CREATE TRIGGER storage_usage_observations_delete AFTER DELETE ON observations
BEGIN
    UPDATE storage_usage SET rows = rows - 1, bytes = bytes - (octet_length(OLD.doc))
    WHERE tenant_id = OLD.tenant_id AND class = 'observations';
END;

CREATE TRIGGER storage_usage_observations_update AFTER UPDATE OF doc ON observations
BEGIN
    UPDATE storage_usage SET bytes = bytes + (octet_length(NEW.doc)) - (octet_length(OLD.doc))
    WHERE tenant_id = NEW.tenant_id AND class = 'observations';
END;

-- evidence -> evidence
INSERT INTO storage_usage (tenant_id, class, rows, bytes)
SELECT s.tenant_id, 'evidence', COUNT(*), COALESCE(SUM(octet_length(s.doc)), 0) FROM evidence s WHERE true GROUP BY s.tenant_id
ON CONFLICT (tenant_id, class) DO UPDATE
SET rows = rows + excluded.rows, bytes = bytes + excluded.bytes;

CREATE TRIGGER storage_usage_evidence_insert AFTER INSERT ON evidence
BEGIN
    INSERT OR IGNORE INTO storage_usage (tenant_id, class, rows, bytes)
    VALUES (NEW.tenant_id, 'evidence', 0, 0);
    UPDATE storage_usage SET rows = rows + 1, bytes = bytes + (octet_length(NEW.doc))
    WHERE tenant_id = NEW.tenant_id AND class = 'evidence';
END;

CREATE TRIGGER storage_usage_evidence_delete AFTER DELETE ON evidence
BEGIN
    UPDATE storage_usage SET rows = rows - 1, bytes = bytes - (octet_length(OLD.doc))
    WHERE tenant_id = OLD.tenant_id AND class = 'evidence';
END;

CREATE TRIGGER storage_usage_evidence_update AFTER UPDATE OF doc ON evidence
BEGIN
    UPDATE storage_usage SET bytes = bytes + (octet_length(NEW.doc)) - (octet_length(OLD.doc))
    WHERE tenant_id = NEW.tenant_id AND class = 'evidence';
END;

-- entities -> entities
INSERT INTO storage_usage (tenant_id, class, rows, bytes)
SELECT s.tenant_id, 'entities', COUNT(*), COALESCE(SUM(octet_length(s.doc)), 0) FROM entities s WHERE true GROUP BY s.tenant_id
ON CONFLICT (tenant_id, class) DO UPDATE
SET rows = rows + excluded.rows, bytes = bytes + excluded.bytes;

CREATE TRIGGER storage_usage_entities_insert AFTER INSERT ON entities
BEGIN
    INSERT OR IGNORE INTO storage_usage (tenant_id, class, rows, bytes)
    VALUES (NEW.tenant_id, 'entities', 0, 0);
    UPDATE storage_usage SET rows = rows + 1, bytes = bytes + (octet_length(NEW.doc))
    WHERE tenant_id = NEW.tenant_id AND class = 'entities';
END;

CREATE TRIGGER storage_usage_entities_delete AFTER DELETE ON entities
BEGIN
    UPDATE storage_usage SET rows = rows - 1, bytes = bytes - (octet_length(OLD.doc))
    WHERE tenant_id = OLD.tenant_id AND class = 'entities';
END;

CREATE TRIGGER storage_usage_entities_update AFTER UPDATE OF doc ON entities
BEGIN
    UPDATE storage_usage SET bytes = bytes + (octet_length(NEW.doc)) - (octet_length(OLD.doc))
    WHERE tenant_id = NEW.tenant_id AND class = 'entities';
END;

-- entity_aliases -> entities
INSERT INTO storage_usage (tenant_id, class, rows, bytes)
SELECT s.tenant_id, 'entities', COUNT(*), COALESCE(SUM(octet_length(s.alias_type) + octet_length(s.alias_value) + octet_length(s.entity_id) + octet_length(s.source_id)), 0) FROM entity_aliases s WHERE true GROUP BY s.tenant_id
ON CONFLICT (tenant_id, class) DO UPDATE
SET rows = rows + excluded.rows, bytes = bytes + excluded.bytes;

CREATE TRIGGER storage_usage_entity_aliases_insert AFTER INSERT ON entity_aliases
BEGIN
    INSERT OR IGNORE INTO storage_usage (tenant_id, class, rows, bytes)
    VALUES (NEW.tenant_id, 'entities', 0, 0);
    UPDATE storage_usage SET rows = rows + 1, bytes = bytes + (octet_length(NEW.alias_type) + octet_length(NEW.alias_value) + octet_length(NEW.entity_id) + octet_length(NEW.source_id))
    WHERE tenant_id = NEW.tenant_id AND class = 'entities';
END;

CREATE TRIGGER storage_usage_entity_aliases_delete AFTER DELETE ON entity_aliases
BEGIN
    UPDATE storage_usage SET rows = rows - 1, bytes = bytes - (octet_length(OLD.alias_type) + octet_length(OLD.alias_value) + octet_length(OLD.entity_id) + octet_length(OLD.source_id))
    WHERE tenant_id = OLD.tenant_id AND class = 'entities';
END;

-- entity_relationships -> entities
INSERT INTO storage_usage (tenant_id, class, rows, bytes)
SELECT s.tenant_id, 'entities', COUNT(*), COALESCE(SUM(octet_length(s.from_id) + octet_length(s.kind) + octet_length(s.to_id) + octet_length(s.source_id)), 0) FROM entity_relationships s WHERE true GROUP BY s.tenant_id
ON CONFLICT (tenant_id, class) DO UPDATE
SET rows = rows + excluded.rows, bytes = bytes + excluded.bytes;

CREATE TRIGGER storage_usage_entity_relationships_insert AFTER INSERT ON entity_relationships
BEGIN
    INSERT OR IGNORE INTO storage_usage (tenant_id, class, rows, bytes)
    VALUES (NEW.tenant_id, 'entities', 0, 0);
    UPDATE storage_usage SET rows = rows + 1, bytes = bytes + (octet_length(NEW.from_id) + octet_length(NEW.kind) + octet_length(NEW.to_id) + octet_length(NEW.source_id))
    WHERE tenant_id = NEW.tenant_id AND class = 'entities';
END;

CREATE TRIGGER storage_usage_entity_relationships_delete AFTER DELETE ON entity_relationships
BEGIN
    UPDATE storage_usage SET rows = rows - 1, bytes = bytes - (octet_length(OLD.from_id) + octet_length(OLD.kind) + octet_length(OLD.to_id) + octet_length(OLD.source_id))
    WHERE tenant_id = OLD.tenant_id AND class = 'entities';
END;

-- findings -> findings
INSERT INTO storage_usage (tenant_id, class, rows, bytes)
SELECT s.tenant_id, 'findings', COUNT(*), COALESCE(SUM(octet_length(s.doc)), 0) FROM findings s WHERE true GROUP BY s.tenant_id
ON CONFLICT (tenant_id, class) DO UPDATE
SET rows = rows + excluded.rows, bytes = bytes + excluded.bytes;

CREATE TRIGGER storage_usage_findings_insert AFTER INSERT ON findings
BEGIN
    INSERT OR IGNORE INTO storage_usage (tenant_id, class, rows, bytes)
    VALUES (NEW.tenant_id, 'findings', 0, 0);
    UPDATE storage_usage SET rows = rows + 1, bytes = bytes + (octet_length(NEW.doc))
    WHERE tenant_id = NEW.tenant_id AND class = 'findings';
END;

CREATE TRIGGER storage_usage_findings_delete AFTER DELETE ON findings
BEGIN
    UPDATE storage_usage SET rows = rows - 1, bytes = bytes - (octet_length(OLD.doc))
    WHERE tenant_id = OLD.tenant_id AND class = 'findings';
END;

CREATE TRIGGER storage_usage_findings_update AFTER UPDATE OF doc ON findings
BEGIN
    UPDATE storage_usage SET bytes = bytes + (octet_length(NEW.doc)) - (octet_length(OLD.doc))
    WHERE tenant_id = NEW.tenant_id AND class = 'findings';
END;

-- finding_revisions -> findings
INSERT INTO storage_usage (tenant_id, class, rows, bytes)
SELECT s.tenant_id, 'findings', COUNT(*), COALESCE(SUM(octet_length(s.record) + coalesce(octet_length(s.snapshot), 0)), 0) FROM finding_revisions s WHERE true GROUP BY s.tenant_id
ON CONFLICT (tenant_id, class) DO UPDATE
SET rows = rows + excluded.rows, bytes = bytes + excluded.bytes;

CREATE TRIGGER storage_usage_finding_revisions_insert AFTER INSERT ON finding_revisions
BEGIN
    INSERT OR IGNORE INTO storage_usage (tenant_id, class, rows, bytes)
    VALUES (NEW.tenant_id, 'findings', 0, 0);
    UPDATE storage_usage SET rows = rows + 1, bytes = bytes + (octet_length(NEW.record) + coalesce(octet_length(NEW.snapshot), 0))
    WHERE tenant_id = NEW.tenant_id AND class = 'findings';
END;

CREATE TRIGGER storage_usage_finding_revisions_delete AFTER DELETE ON finding_revisions
BEGIN
    UPDATE storage_usage SET rows = rows - 1, bytes = bytes - (octet_length(OLD.record) + coalesce(octet_length(OLD.snapshot), 0))
    WHERE tenant_id = OLD.tenant_id AND class = 'findings';
END;

CREATE TRIGGER storage_usage_finding_revisions_update AFTER UPDATE OF record, snapshot ON finding_revisions
BEGIN
    UPDATE storage_usage SET bytes = bytes + (octet_length(NEW.record) + coalesce(octet_length(NEW.snapshot), 0)) - (octet_length(OLD.record) + coalesce(octet_length(OLD.snapshot), 0))
    WHERE tenant_id = NEW.tenant_id AND class = 'findings';
END;

-- investigations -> investigations
INSERT INTO storage_usage (tenant_id, class, rows, bytes)
SELECT s.tenant_id, 'investigations', COUNT(*), COALESCE(SUM(octet_length(s.doc) + coalesce(octet_length(s.working_state), 0)), 0) FROM investigations s WHERE true GROUP BY s.tenant_id
ON CONFLICT (tenant_id, class) DO UPDATE
SET rows = rows + excluded.rows, bytes = bytes + excluded.bytes;

CREATE TRIGGER storage_usage_investigations_insert AFTER INSERT ON investigations
BEGIN
    INSERT OR IGNORE INTO storage_usage (tenant_id, class, rows, bytes)
    VALUES (NEW.tenant_id, 'investigations', 0, 0);
    UPDATE storage_usage SET rows = rows + 1, bytes = bytes + (octet_length(NEW.doc) + coalesce(octet_length(NEW.working_state), 0))
    WHERE tenant_id = NEW.tenant_id AND class = 'investigations';
END;

CREATE TRIGGER storage_usage_investigations_delete AFTER DELETE ON investigations
BEGIN
    UPDATE storage_usage SET rows = rows - 1, bytes = bytes - (octet_length(OLD.doc) + coalesce(octet_length(OLD.working_state), 0))
    WHERE tenant_id = OLD.tenant_id AND class = 'investigations';
END;

CREATE TRIGGER storage_usage_investigations_update AFTER UPDATE OF doc, working_state ON investigations
BEGIN
    UPDATE storage_usage SET bytes = bytes + (octet_length(NEW.doc) + coalesce(octet_length(NEW.working_state), 0)) - (octet_length(OLD.doc) + coalesce(octet_length(OLD.working_state), 0))
    WHERE tenant_id = NEW.tenant_id AND class = 'investigations';
END;

-- investigation_steps -> investigations
INSERT INTO storage_usage (tenant_id, class, rows, bytes)
SELECT s.tenant_id, 'investigations', COUNT(*), COALESCE(SUM(octet_length(s.record)), 0) FROM investigation_steps s WHERE true GROUP BY s.tenant_id
ON CONFLICT (tenant_id, class) DO UPDATE
SET rows = rows + excluded.rows, bytes = bytes + excluded.bytes;

CREATE TRIGGER storage_usage_investigation_steps_insert AFTER INSERT ON investigation_steps
BEGIN
    INSERT OR IGNORE INTO storage_usage (tenant_id, class, rows, bytes)
    VALUES (NEW.tenant_id, 'investigations', 0, 0);
    UPDATE storage_usage SET rows = rows + 1, bytes = bytes + (octet_length(NEW.record))
    WHERE tenant_id = NEW.tenant_id AND class = 'investigations';
END;

CREATE TRIGGER storage_usage_investigation_steps_delete AFTER DELETE ON investigation_steps
BEGIN
    UPDATE storage_usage SET rows = rows - 1, bytes = bytes - (octet_length(OLD.record))
    WHERE tenant_id = OLD.tenant_id AND class = 'investigations';
END;

CREATE TRIGGER storage_usage_investigation_steps_update AFTER UPDATE OF record ON investigation_steps
BEGIN
    UPDATE storage_usage SET bytes = bytes + (octet_length(NEW.record)) - (octet_length(OLD.record))
    WHERE tenant_id = NEW.tenant_id AND class = 'investigations';
END;

-- escalations -> investigations
INSERT INTO storage_usage (tenant_id, class, rows, bytes)
SELECT s.tenant_id, 'investigations', COUNT(*), COALESCE(SUM(octet_length(s.request_doc) + coalesce(octet_length(s.decision_doc), 0) + coalesce(octet_length(s.extension), 0)), 0) FROM escalations s WHERE true GROUP BY s.tenant_id
ON CONFLICT (tenant_id, class) DO UPDATE
SET rows = rows + excluded.rows, bytes = bytes + excluded.bytes;

CREATE TRIGGER storage_usage_escalations_insert AFTER INSERT ON escalations
BEGIN
    INSERT OR IGNORE INTO storage_usage (tenant_id, class, rows, bytes)
    VALUES (NEW.tenant_id, 'investigations', 0, 0);
    UPDATE storage_usage SET rows = rows + 1, bytes = bytes + (octet_length(NEW.request_doc) + coalesce(octet_length(NEW.decision_doc), 0) + coalesce(octet_length(NEW.extension), 0))
    WHERE tenant_id = NEW.tenant_id AND class = 'investigations';
END;

CREATE TRIGGER storage_usage_escalations_delete AFTER DELETE ON escalations
BEGIN
    UPDATE storage_usage SET rows = rows - 1, bytes = bytes - (octet_length(OLD.request_doc) + coalesce(octet_length(OLD.decision_doc), 0) + coalesce(octet_length(OLD.extension), 0))
    WHERE tenant_id = OLD.tenant_id AND class = 'investigations';
END;

CREATE TRIGGER storage_usage_escalations_update AFTER UPDATE OF request_doc, decision_doc, extension ON escalations
BEGIN
    UPDATE storage_usage SET bytes = bytes + (octet_length(NEW.request_doc) + coalesce(octet_length(NEW.decision_doc), 0) + coalesce(octet_length(NEW.extension), 0)) - (octet_length(OLD.request_doc) + coalesce(octet_length(OLD.decision_doc), 0) + coalesce(octet_length(OLD.extension), 0))
    WHERE tenant_id = NEW.tenant_id AND class = 'investigations';
END;

-- escalation_attempts -> investigations
INSERT INTO storage_usage (tenant_id, class, rows, bytes)
SELECT s.tenant_id, 'investigations', COUNT(*), COALESCE(SUM(octet_length(s.doc)), 0) FROM escalation_attempts s WHERE true GROUP BY s.tenant_id
ON CONFLICT (tenant_id, class) DO UPDATE
SET rows = rows + excluded.rows, bytes = bytes + excluded.bytes;

CREATE TRIGGER storage_usage_escalation_attempts_insert AFTER INSERT ON escalation_attempts
BEGIN
    INSERT OR IGNORE INTO storage_usage (tenant_id, class, rows, bytes)
    VALUES (NEW.tenant_id, 'investigations', 0, 0);
    UPDATE storage_usage SET rows = rows + 1, bytes = bytes + (octet_length(NEW.doc))
    WHERE tenant_id = NEW.tenant_id AND class = 'investigations';
END;

CREATE TRIGGER storage_usage_escalation_attempts_delete AFTER DELETE ON escalation_attempts
BEGIN
    UPDATE storage_usage SET rows = rows - 1, bytes = bytes - (octet_length(OLD.doc))
    WHERE tenant_id = OLD.tenant_id AND class = 'investigations';
END;

CREATE TRIGGER storage_usage_escalation_attempts_update AFTER UPDATE OF doc ON escalation_attempts
BEGIN
    UPDATE storage_usage SET bytes = bytes + (octet_length(NEW.doc)) - (octet_length(OLD.doc))
    WHERE tenant_id = NEW.tenant_id AND class = 'investigations';
END;

-- outbox -> deliveries
INSERT INTO storage_usage (tenant_id, class, rows, bytes)
SELECT s.tenant_id, 'deliveries', COUNT(*), COALESCE(SUM(octet_length(s.payload) + coalesce(octet_length(s.receipt_detail), 0) + coalesce(octet_length(s.last_error), 0)), 0) FROM outbox s WHERE true GROUP BY s.tenant_id
ON CONFLICT (tenant_id, class) DO UPDATE
SET rows = rows + excluded.rows, bytes = bytes + excluded.bytes;

CREATE TRIGGER storage_usage_outbox_insert AFTER INSERT ON outbox
BEGIN
    INSERT OR IGNORE INTO storage_usage (tenant_id, class, rows, bytes)
    VALUES (NEW.tenant_id, 'deliveries', 0, 0);
    UPDATE storage_usage SET rows = rows + 1, bytes = bytes + (octet_length(NEW.payload) + coalesce(octet_length(NEW.receipt_detail), 0) + coalesce(octet_length(NEW.last_error), 0))
    WHERE tenant_id = NEW.tenant_id AND class = 'deliveries';
END;

CREATE TRIGGER storage_usage_outbox_delete AFTER DELETE ON outbox
BEGIN
    UPDATE storage_usage SET rows = rows - 1, bytes = bytes - (octet_length(OLD.payload) + coalesce(octet_length(OLD.receipt_detail), 0) + coalesce(octet_length(OLD.last_error), 0))
    WHERE tenant_id = OLD.tenant_id AND class = 'deliveries';
END;

CREATE TRIGGER storage_usage_outbox_update AFTER UPDATE OF payload, receipt_detail, last_error ON outbox
BEGIN
    UPDATE storage_usage SET bytes = bytes + (octet_length(NEW.payload) + coalesce(octet_length(NEW.receipt_detail), 0) + coalesce(octet_length(NEW.last_error), 0)) - (octet_length(OLD.payload) + coalesce(octet_length(OLD.receipt_detail), 0) + coalesce(octet_length(OLD.last_error), 0))
    WHERE tenant_id = NEW.tenant_id AND class = 'deliveries';
END;

-- change_feed -> change_feed
INSERT INTO storage_usage (tenant_id, class, rows, bytes)
SELECT s.tenant_id, 'change_feed', COUNT(*), COALESCE(SUM(octet_length(s.entities) + octet_length(s.detail)), 0) FROM change_feed s WHERE true GROUP BY s.tenant_id
ON CONFLICT (tenant_id, class) DO UPDATE
SET rows = rows + excluded.rows, bytes = bytes + excluded.bytes;

CREATE TRIGGER storage_usage_change_feed_insert AFTER INSERT ON change_feed
BEGIN
    INSERT OR IGNORE INTO storage_usage (tenant_id, class, rows, bytes)
    VALUES (NEW.tenant_id, 'change_feed', 0, 0);
    UPDATE storage_usage SET rows = rows + 1, bytes = bytes + (octet_length(NEW.entities) + octet_length(NEW.detail))
    WHERE tenant_id = NEW.tenant_id AND class = 'change_feed';
END;

CREATE TRIGGER storage_usage_change_feed_delete AFTER DELETE ON change_feed
BEGIN
    UPDATE storage_usage SET rows = rows - 1, bytes = bytes - (octet_length(OLD.entities) + octet_length(OLD.detail))
    WHERE tenant_id = OLD.tenant_id AND class = 'change_feed';
END;

-- inference_usage -> usage
INSERT INTO storage_usage (tenant_id, class, rows, bytes)
SELECT s.tenant_id, 'usage', COUNT(*), COALESCE(SUM(octet_length(s.record)), 0) FROM inference_usage s WHERE true GROUP BY s.tenant_id
ON CONFLICT (tenant_id, class) DO UPDATE
SET rows = rows + excluded.rows, bytes = bytes + excluded.bytes;

CREATE TRIGGER storage_usage_inference_usage_insert AFTER INSERT ON inference_usage
BEGIN
    INSERT OR IGNORE INTO storage_usage (tenant_id, class, rows, bytes)
    VALUES (NEW.tenant_id, 'usage', 0, 0);
    UPDATE storage_usage SET rows = rows + 1, bytes = bytes + (octet_length(NEW.record))
    WHERE tenant_id = NEW.tenant_id AND class = 'usage';
END;

CREATE TRIGGER storage_usage_inference_usage_delete AFTER DELETE ON inference_usage
BEGIN
    UPDATE storage_usage SET rows = rows - 1, bytes = bytes - (octet_length(OLD.record))
    WHERE tenant_id = OLD.tenant_id AND class = 'usage';
END;

-- inference_budget_reservations -> usage
INSERT INTO storage_usage (tenant_id, class, rows, bytes)
SELECT s.tenant_id, 'usage', COUNT(*), COALESCE(SUM(octet_length(s.reservation_id) + octet_length(s.model) + 64), 0) FROM inference_budget_reservations s WHERE true GROUP BY s.tenant_id
ON CONFLICT (tenant_id, class) DO UPDATE
SET rows = rows + excluded.rows, bytes = bytes + excluded.bytes;

CREATE TRIGGER storage_usage_inference_budget_reservations_insert AFTER INSERT ON inference_budget_reservations
BEGIN
    INSERT OR IGNORE INTO storage_usage (tenant_id, class, rows, bytes)
    VALUES (NEW.tenant_id, 'usage', 0, 0);
    UPDATE storage_usage SET rows = rows + 1, bytes = bytes + (octet_length(NEW.reservation_id) + octet_length(NEW.model) + 64)
    WHERE tenant_id = NEW.tenant_id AND class = 'usage';
END;

CREATE TRIGGER storage_usage_inference_budget_reservations_delete AFTER DELETE ON inference_budget_reservations
BEGIN
    UPDATE storage_usage SET rows = rows - 1, bytes = bytes - (octet_length(OLD.reservation_id) + octet_length(OLD.model) + 64)
    WHERE tenant_id = OLD.tenant_id AND class = 'usage';
END;

-- audit_log -> audit
INSERT INTO storage_usage (tenant_id, class, rows, bytes)
SELECT s.tenant_id, 'audit', COUNT(*), COALESCE(SUM(octet_length(s.actor) + octet_length(s.action) + octet_length(s.target) + octet_length(s.detail) + 128), 0) FROM audit_log s WHERE true GROUP BY s.tenant_id
ON CONFLICT (tenant_id, class) DO UPDATE
SET rows = rows + excluded.rows, bytes = bytes + excluded.bytes;

CREATE TRIGGER storage_usage_audit_log_insert AFTER INSERT ON audit_log
BEGIN
    INSERT OR IGNORE INTO storage_usage (tenant_id, class, rows, bytes)
    VALUES (NEW.tenant_id, 'audit', 0, 0);
    UPDATE storage_usage SET rows = rows + 1, bytes = bytes + (octet_length(NEW.actor) + octet_length(NEW.action) + octet_length(NEW.target) + octet_length(NEW.detail) + 128)
    WHERE tenant_id = NEW.tenant_id AND class = 'audit';
END;

CREATE TRIGGER storage_usage_audit_log_delete AFTER DELETE ON audit_log
BEGIN
    UPDATE storage_usage SET rows = rows - 1, bytes = bytes - (octet_length(OLD.actor) + octet_length(OLD.action) + octet_length(OLD.target) + octet_length(OLD.detail) + 128)
    WHERE tenant_id = OLD.tenant_id AND class = 'audit';
END;

-- processed_ids -> processed_ids
INSERT INTO storage_usage (tenant_id, class, rows, bytes)
SELECT s.tenant_id, 'processed_ids', COUNT(*), COALESCE(SUM(octet_length(s.scope) + octet_length(s.id) + octet_length(s.first_seen_at) + octet_length(s.expires_at)), 0) FROM processed_ids s WHERE true GROUP BY s.tenant_id
ON CONFLICT (tenant_id, class) DO UPDATE
SET rows = rows + excluded.rows, bytes = bytes + excluded.bytes;

CREATE TRIGGER storage_usage_processed_ids_insert AFTER INSERT ON processed_ids
BEGIN
    INSERT OR IGNORE INTO storage_usage (tenant_id, class, rows, bytes)
    VALUES (NEW.tenant_id, 'processed_ids', 0, 0);
    UPDATE storage_usage SET rows = rows + 1, bytes = bytes + (octet_length(NEW.scope) + octet_length(NEW.id) + octet_length(NEW.first_seen_at) + octet_length(NEW.expires_at))
    WHERE tenant_id = NEW.tenant_id AND class = 'processed_ids';
END;

CREATE TRIGGER storage_usage_processed_ids_delete AFTER DELETE ON processed_ids
BEGIN
    UPDATE storage_usage SET rows = rows - 1, bytes = bytes - (octet_length(OLD.scope) + octet_length(OLD.id) + octet_length(OLD.first_seen_at) + octet_length(OLD.expires_at))
    WHERE tenant_id = OLD.tenant_id AND class = 'processed_ids';
END;

-- kv_state -> kv
INSERT INTO storage_usage (tenant_id, class, rows, bytes)
SELECT s.tenant_id, 'kv', COUNT(*), COALESCE(SUM(length(s.key) + length(s.value)), 0) FROM kv_state s WHERE true GROUP BY s.tenant_id
ON CONFLICT (tenant_id, class) DO UPDATE
SET rows = rows + excluded.rows, bytes = bytes + excluded.bytes;

CREATE TRIGGER storage_usage_kv_state_insert AFTER INSERT ON kv_state
BEGIN
    INSERT OR IGNORE INTO storage_usage (tenant_id, class, rows, bytes)
    VALUES (NEW.tenant_id, 'kv', 0, 0);
    UPDATE storage_usage SET rows = rows + 1, bytes = bytes + (length(NEW.key) + length(NEW.value))
    WHERE tenant_id = NEW.tenant_id AND class = 'kv';
END;

CREATE TRIGGER storage_usage_kv_state_delete AFTER DELETE ON kv_state
BEGIN
    UPDATE storage_usage SET rows = rows - 1, bytes = bytes - (length(OLD.key) + length(OLD.value))
    WHERE tenant_id = OLD.tenant_id AND class = 'kv';
END;

CREATE TRIGGER storage_usage_kv_state_update AFTER UPDATE OF value ON kv_state
BEGIN
    UPDATE storage_usage SET bytes = bytes + (length(NEW.key) + length(NEW.value)) - (length(OLD.key) + length(OLD.value))
    WHERE tenant_id = NEW.tenant_id AND class = 'kv';
END;
