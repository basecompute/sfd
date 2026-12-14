-- 0018: operational context. Change records (deployments, maintenance windows, scheduled
-- jobs) that a source trusted for context reported as `ops.change` events, and an index of
-- what each one affects. Forward-only: never edit once released.
--
-- Data class: `observations` (storage accounting below; retention deletes a record once its
-- window ended longer ago than the observations retention). Rows per tenant are bounded by
-- the writer (`ChangeRecords::upsert`).

CREATE TABLE change_records (
    tenant_id   TEXT NOT NULL,
    change_id   TEXT NOT NULL,
    kind        TEXT NOT NULL,
    starts_at   TEXT NOT NULL,
    ends_at     TEXT NOT NULL,
    source_id   TEXT NOT NULL,
    -- Store clock at the last write.
    recorded_at TEXT NOT NULL,
    doc         TEXT NOT NULL,
    -- Rank of the record's classification (as in migration 0016): public 0, internal 1,
    -- confidential 2, restricted/unknown/missing 3.
    classification_rank INTEGER GENERATED ALWAYS AS (
        CASE json_extract(doc, '$.classification')
            WHEN 'public' THEN 0 WHEN 'internal' THEN 1 WHEN 'confidential' THEN 2 ELSE 3 END
    ) VIRTUAL,
    PRIMARY KEY (tenant_id, change_id)
) STRICT;

CREATE INDEX change_records_by_end ON change_records (tenant_id, ends_at, change_id);
CREATE INDEX change_records_by_start ON change_records (tenant_id, starts_at, change_id);

-- What a record affects: an exact entity (`match_kind = 'exact'`, `value` the entity id) or
-- every entity of the type whose id starts with `value` (`match_kind = 'prefix'`).
CREATE TABLE change_record_targets (
    tenant_id   TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    match_kind  TEXT NOT NULL CHECK (match_kind IN ('exact', 'prefix')),
    value       TEXT NOT NULL,
    change_id   TEXT NOT NULL,
    starts_at   TEXT NOT NULL,
    ends_at     TEXT NOT NULL,
    PRIMARY KEY (tenant_id, entity_type, match_kind, value, change_id),
    FOREIGN KEY (tenant_id, change_id) REFERENCES change_records (tenant_id, change_id)
        ON DELETE CASCADE
) STRICT, WITHOUT ROWID;

CREATE INDEX change_record_targets_by_type_end
    ON change_record_targets (tenant_id, entity_type, ends_at);
CREATE INDEX change_record_targets_by_change ON change_record_targets (tenant_id, change_id);

-- change_records -> observations (storage accounting, as in migrations 0012 and 0014).
CREATE TRIGGER storage_usage_change_records_insert AFTER INSERT ON change_records
BEGIN
    INSERT INTO storage_usage (tenant_id, class, rows, bytes)
    VALUES (NEW.tenant_id, 'observations', 1, octet_length(NEW.doc))
    ON CONFLICT (tenant_id, class) DO UPDATE
    SET rows = rows + 1, bytes = bytes + excluded.bytes;
END;

CREATE TRIGGER storage_usage_change_records_delete AFTER DELETE ON change_records
BEGIN
    UPDATE storage_usage SET rows = rows - 1, bytes = bytes - octet_length(OLD.doc)
    WHERE tenant_id = OLD.tenant_id AND class = 'observations';
END;

CREATE TRIGGER storage_usage_change_records_update AFTER UPDATE OF doc ON change_records
BEGIN
    UPDATE storage_usage SET bytes = bytes + octet_length(NEW.doc) - octet_length(OLD.doc)
    WHERE tenant_id = NEW.tenant_id AND class = 'observations';
END;
