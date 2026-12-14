-- 0013: security hardening.
-- Forward-only: never edit once released.

-- L10: keyed audit chain. `mac` = HMAC-SHA256 under the key `key_id` (held outside the
-- database) over the record's hash; NULL for records written without a key.
ALTER TABLE audit_log ADD COLUMN mac TEXT CHECK (mac IS NULL OR length(mac) = 64);
ALTER TABLE audit_log ADD COLUMN key_id TEXT;
-- The MAC of the anchor record, kept when retention deletes it.
ALTER TABLE audit_anchors ADD COLUMN anchor_mac TEXT;
ALTER TABLE audit_anchors ADD COLUMN anchor_key_id TEXT;

-- M8: ingest tokens bound to source ids. `source_ids` is a JSON array of source ids, or NULL
-- for an unbound token. Tokens that existed before this migration with the ingest scope are
-- flagged `legacy_unbound` until an administrator binds them.
ALTER TABLE service_tokens ADD COLUMN source_ids TEXT;
ALTER TABLE service_tokens ADD COLUMN legacy_unbound INTEGER NOT NULL DEFAULT 0
    CHECK (legacy_unbound IN (0, 1));
UPDATE service_tokens SET legacy_unbound = 1
WHERE EXISTS (SELECT 1 FROM json_each(service_tokens.scopes) WHERE value = 'ingest');

-- L2: why a token was revoked (by an operator, or with its creator's authority).
ALTER TABLE service_tokens ADD COLUMN revoked_reason TEXT;
CREATE INDEX service_tokens_by_creator ON service_tokens (tenant_id, created_by);

-- L9: bounding key-value namespaces by age and count (least recently updated first).
CREATE INDEX kv_state_by_updated ON kv_state (tenant_id, namespace, updated_at);
