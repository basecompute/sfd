-- 0015: classification on change-feed entries, so the API can withhold
-- entries (and the entity ids they carry) from readers without clearance. Set at write time
-- from the record that changed. Rows written before this migration read as 'unknown', which
-- every policy handles as restricted. Forward-only: never edit once released.
ALTER TABLE change_feed ADD COLUMN classification TEXT NOT NULL DEFAULT 'unknown'
    CHECK (classification IN ('public', 'internal', 'confidential', 'restricted', 'unknown'));
