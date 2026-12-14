-- 0002: namespaced key-value state.
-- Forward-only: never edit once released.

CREATE TABLE kv_state (
    tenant_id  TEXT    NOT NULL,
    namespace  TEXT    NOT NULL,
    -- UTF-8 bytes of the key. BLOB, so ordering and prefix ranges are plain byte comparisons
    -- and a prefix's upper bound need not be valid UTF-8.
    key        BLOB    NOT NULL,
    value      BLOB    NOT NULL,
    -- Drawn from kv_namespaces.last_version: strictly increases on every write of the row and
    -- is never reused for a key, even after delete and re-create.
    version    INTEGER NOT NULL CHECK (version >= 1),
    updated_at TEXT    NOT NULL,
    PRIMARY KEY (tenant_id, namespace, key)
) STRICT, WITHOUT ROWID;

-- Per-namespace version sequence.
CREATE TABLE kv_namespaces (
    tenant_id    TEXT    NOT NULL,
    namespace    TEXT    NOT NULL,
    last_version INTEGER NOT NULL CHECK (last_version >= 1),
    PRIMARY KEY (tenant_id, namespace)
) STRICT;
