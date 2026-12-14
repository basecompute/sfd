-- 0017: classification on evidence tombstones, and a classification rank on escalations, so
-- the API can clear both. Forward-only: never edit once released.

-- The classification of the deleted evidence record, copied when the tombstone is written.
-- Tombstones written before this migration: 'unknown' (handled as restricted).
ALTER TABLE evidence_tombstones ADD COLUMN classification TEXT NOT NULL DEFAULT 'unknown'
    CHECK (classification IN ('public', 'internal', 'confidential', 'restricted', 'unknown'));

-- Rank of the escalation request's classification (as in migration 0016).
ALTER TABLE escalations ADD COLUMN classification_rank INTEGER GENERATED ALWAYS AS (
    CASE json_extract(request_doc, '$.classification')
        WHEN 'public' THEN 0 WHEN 'internal' THEN 1 WHEN 'confidential' THEN 2 ELSE 3 END
) VIRTUAL;
