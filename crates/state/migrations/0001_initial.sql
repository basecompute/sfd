-- 0001: initial operational state schema.
--
-- Conventions (see src/lib.rs):
--   * Every table carries tenant_id and every primary key starts with it.
--   * Timestamps are TEXT in the fixed-width form produced by sfd_state::time::encode
--     (RFC 3339, UTC, 9 fractional digits, 'Z'), so lexicographic order is chronological.
--     They come from the injected Clock, never from CURRENT_TIMESTAMP.
--   * Hashes are lowercase hex SHA-256 (64 chars).
--   * Tables are STRICT so a wrong column type is an error instead of a silent coercion.
--   * Migrations are forward-only: never edit this file once released, add a new one.

-- Configuration revisions: append-only history of one JSON document per tenant.
-- The current revision is the highest revision number for the tenant.
CREATE TABLE config_revisions (
    tenant_id       TEXT    NOT NULL,
    revision        INTEGER NOT NULL CHECK (revision >= 1),
    -- Revision that was current when this one was proposed (NULL for the first revision).
    based_on        INTEGER,
    -- For rollbacks: the earlier revision whose content this revision restores.
    restored_from   INTEGER,
    -- Canonical JSON text of the document (src/canonical.rs). content_hash is over these bytes.
    document        TEXT    NOT NULL,
    content_hash    TEXT    NOT NULL CHECK (length(content_hash) = 64),
    author          TEXT    NOT NULL,
    comment         TEXT    NOT NULL,
    created_at      TEXT    NOT NULL,
    PRIMARY KEY (tenant_id, revision),
    FOREIGN KEY (tenant_id, based_on) REFERENCES config_revisions (tenant_id, revision),
    FOREIGN KEY (tenant_id, restored_from) REFERENCES config_revisions (tenant_id, revision),
    CHECK (based_on IS NULL OR based_on < revision),
    CHECK (restored_from IS NULL OR restored_from < revision)
) STRICT;

CREATE TRIGGER config_revisions_no_update BEFORE UPDATE ON config_revisions
BEGIN
    SELECT RAISE(ABORT, 'config_revisions is append-only');
END;

CREATE TRIGGER config_revisions_no_delete BEFORE DELETE ON config_revisions
BEGIN
    SELECT RAISE(ABORT, 'config_revisions is append-only');
END;

-- Hash-chained audit log, one chain per tenant.
CREATE TABLE audit_log (
    tenant_id   TEXT    NOT NULL,
    seq         INTEGER NOT NULL CHECK (seq >= 1),
    recorded_at TEXT    NOT NULL,
    actor       TEXT    NOT NULL,
    action      TEXT    NOT NULL,
    target      TEXT    NOT NULL,
    -- Canonical JSON text; hashed exactly as stored.
    detail      TEXT    NOT NULL,
    prev_hash   TEXT    NOT NULL CHECK (length(prev_hash) = 64),
    hash        TEXT    NOT NULL CHECK (length(hash) = 64),
    PRIMARY KEY (tenant_id, seq)
) STRICT;

CREATE TRIGGER audit_log_no_update BEFORE UPDATE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;

CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only');
END;

-- Latest (seq, hash) of each tenant's chain, written in the same transaction as the record.
-- Lets verification detect deletion of records at the tail of the chain.
CREATE TABLE audit_heads (
    tenant_id TEXT    NOT NULL PRIMARY KEY,
    last_seq  INTEGER NOT NULL CHECK (last_seq >= 1),
    last_hash TEXT    NOT NULL CHECK (length(last_hash) = 64)
) STRICT;

-- Durable consumer/source positions.
CREATE TABLE checkpoints (
    tenant_id  TEXT NOT NULL,
    consumer   TEXT NOT NULL,
    partition  TEXT NOT NULL,
    position   BLOB NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (tenant_id, consumer, partition)
) STRICT;

-- Processed-ID dedupe window for idempotent at-least-once processing.
CREATE TABLE processed_ids (
    tenant_id     TEXT NOT NULL,
    scope         TEXT NOT NULL,
    id            TEXT NOT NULL,
    first_seen_at TEXT NOT NULL,
    expires_at    TEXT NOT NULL,
    PRIMARY KEY (tenant_id, scope, id)
) STRICT;

CREATE INDEX processed_ids_by_expiry ON processed_ids (tenant_id, expires_at);
