-- 0016: classification ranks for clearance filtering in SQL, and a
-- write-time column on observations and entities so retention can age them by when they
-- were stored rather than by event time. Forward-only: never edit once released.

-- Rank of the record's classification: public 0, internal 1, confidential 2, and
-- restricted, unknown, missing or unrecognised 3 (unknown is handled as restricted). Virtual
-- generated columns: computed from the stored document, so every write path keeps them
-- exact and nothing is backfilled. Queries compare them with a reader's clearance.
ALTER TABLE findings ADD COLUMN classification_rank INTEGER GENERATED ALWAYS AS (
    CASE json_extract(doc, '$.classification')
        WHEN 'public' THEN 0 WHEN 'internal' THEN 1 WHEN 'confidential' THEN 2 ELSE 3 END
) VIRTUAL;
ALTER TABLE observations ADD COLUMN classification_rank INTEGER GENERATED ALWAYS AS (
    CASE json_extract(doc, '$.classification')
        WHEN 'public' THEN 0 WHEN 'internal' THEN 1 WHEN 'confidential' THEN 2 ELSE 3 END
) VIRTUAL;
ALTER TABLE investigations ADD COLUMN classification_rank INTEGER GENERATED ALWAYS AS (
    CASE json_extract(doc, '$.classification')
        WHEN 'public' THEN 0 WHEN 'internal' THEN 1 WHEN 'confidential' THEN 2 ELSE 3 END
) VIRTUAL;
ALTER TABLE entities ADD COLUMN classification_rank INTEGER GENERATED ALWAYS AS (
    CASE json_extract(doc, '$.classification')
        WHEN 'public' THEN 0 WHEN 'internal' THEN 1 WHEN 'confidential' THEN 2 ELSE 3 END
) VIRTUAL;

-- Write time (store clock) of the row: set on every insert (observations) and every upsert
-- (entities). Backfill rule for rows stored before this migration: the observation's
-- created_at, the entity's last_seen (the best available approximations).
ALTER TABLE observations ADD COLUMN stored_at TEXT;
UPDATE observations SET stored_at = created_at;
CREATE INDEX observations_by_stored ON observations (tenant_id, stored_at);

ALTER TABLE entities ADD COLUMN stored_at TEXT;
UPDATE entities SET stored_at = last_seen;
CREATE INDEX entities_by_stored ON entities (tenant_id, stored_at);
