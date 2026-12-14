-- 0019: knowledge sources (data class `knowledge`) and case memory (data class `cases`).
-- Forward-only: never edit once released.

CREATE TABLE knowledge_sources (
    tenant_id       TEXT NOT NULL,
    source_id       TEXT NOT NULL,
    kind            TEXT NOT NULL,
    loaded_at       TEXT,
    records         INTEGER NOT NULL DEFAULT 0,
    generation      INTEGER NOT NULL DEFAULT 0,
    content_hash    TEXT,
    origin          TEXT,
    last_attempt_at TEXT,
    last_error      TEXT,
    PRIMARY KEY (tenant_id, source_id)
) STRICT;

CREATE TABLE knowledge_records (
    tenant_id   TEXT NOT NULL,
    source_id   TEXT NOT NULL,
    record_kind TEXT NOT NULL,
    record_key  TEXT NOT NULL,
    loaded_at   TEXT NOT NULL,
    generation  INTEGER NOT NULL,
    doc         TEXT NOT NULL,
    classification_rank INTEGER GENERATED ALWAYS AS (
        CASE json_extract(doc, '$.classification')
            WHEN 'public' THEN 0 WHEN 'internal' THEN 1 WHEN 'confidential' THEN 2 ELSE 3 END
    ) VIRTUAL,
    PRIMARY KEY (tenant_id, source_id, record_kind, record_key)
) STRICT;

CREATE TABLE knowledge_index (
    tenant_id   TEXT NOT NULL,
    record_kind TEXT NOT NULL,
    lookup_key  TEXT NOT NULL,
    source_id   TEXT NOT NULL,
    record_key  TEXT NOT NULL,
    generation  INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, record_kind, lookup_key, source_id, record_key)
) STRICT, WITHOUT ROWID;

CREATE INDEX knowledge_index_by_source ON knowledge_index (tenant_id, source_id, generation);
CREATE INDEX knowledge_records_by_generation
    ON knowledge_records (tenant_id, source_id, generation);

CREATE TABLE knowledge_cache (
    tenant_id     TEXT NOT NULL,
    source_id     TEXT NOT NULL,
    indicator_key TEXT NOT NULL,
    outcome       TEXT NOT NULL CHECK (outcome IN ('hit', 'miss')),
    fetched_at    TEXT NOT NULL,
    expires_at    TEXT NOT NULL,
    doc           TEXT NOT NULL,
    classification_rank INTEGER GENERATED ALWAYS AS (
        CASE json_extract(doc, '$.classification')
            WHEN 'public' THEN 0 WHEN 'internal' THEN 1 WHEN 'confidential' THEN 2 ELSE 3 END
    ) VIRTUAL,
    PRIMARY KEY (tenant_id, source_id, indicator_key)
) STRICT;

CREATE INDEX knowledge_cache_by_expiry ON knowledge_cache (tenant_id, expires_at);

CREATE TABLE environment_facts (
    tenant_id   TEXT NOT NULL,
    fact_id     TEXT NOT NULL,
    status      TEXT NOT NULL CHECK (status IN ('proposed', 'confirmed', 'rejected')),
    entity_type TEXT NOT NULL,
    match_kind  TEXT NOT NULL CHECK (match_kind IN ('exact', 'prefix')),
    value       TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    expires_at  TEXT,
    doc         TEXT NOT NULL,
    classification_rank INTEGER GENERATED ALWAYS AS (
        CASE json_extract(doc, '$.classification')
            WHEN 'public' THEN 0 WHEN 'internal' THEN 1 WHEN 'confidential' THEN 2 ELSE 3 END
    ) VIRTUAL,
    PRIMARY KEY (tenant_id, fact_id)
) STRICT;

CREATE INDEX environment_facts_by_scope
    ON environment_facts (tenant_id, status, entity_type, match_kind, value);
CREATE INDEX environment_facts_by_status
    ON environment_facts (tenant_id, status, created_at, fact_id);
CREATE INDEX environment_facts_by_created ON environment_facts (tenant_id, created_at, fact_id);

CREATE TABLE cases (
    tenant_id    TEXT NOT NULL,
    case_id      TEXT NOT NULL,
    finding_id   TEXT NOT NULL,
    pack_id      TEXT NOT NULL,
    finding_type TEXT NOT NULL,
    verdict      TEXT,
    created_at   TEXT NOT NULL,
    updated_at   TEXT NOT NULL,
    doc          TEXT NOT NULL,
    classification_rank INTEGER GENERATED ALWAYS AS (
        CASE json_extract(doc, '$.classification')
            WHEN 'public' THEN 0 WHEN 'internal' THEN 1 WHEN 'confidential' THEN 2 ELSE 3 END
    ) VIRTUAL,
    PRIMARY KEY (tenant_id, case_id)
) STRICT;

CREATE UNIQUE INDEX cases_by_finding ON cases (tenant_id, finding_id);
CREATE INDEX cases_by_updated ON cases (tenant_id, updated_at, case_id);

CREATE TABLE case_keys (
    tenant_id  TEXT NOT NULL,
    key_kind   TEXT NOT NULL CHECK (key_kind IN ('type', 'pack', 'signal', 'entity', 'indicator')),
    key        TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    case_id    TEXT NOT NULL,
    pack_id    TEXT NOT NULL,
    classification_rank INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, key_kind, key, case_id),
    FOREIGN KEY (tenant_id, case_id) REFERENCES cases (tenant_id, case_id) ON DELETE CASCADE
) STRICT, WITHOUT ROWID;

CREATE INDEX case_keys_recent
    ON case_keys (tenant_id, key_kind, key, updated_at DESC, case_id, classification_rank, pack_id);
CREATE INDEX case_keys_by_case ON case_keys (tenant_id, case_id);

CREATE TABLE case_settings (
    tenant_id TEXT NOT NULL PRIMARY KEY,
    enabled   INTEGER NOT NULL,
    max_rows  INTEGER NOT NULL
) STRICT;

CREATE TRIGGER storage_usage_knowledge_records_insert AFTER INSERT ON knowledge_records
BEGIN
    INSERT INTO storage_usage (tenant_id, class, rows, bytes)
    VALUES (NEW.tenant_id, 'knowledge', 1, octet_length(NEW.doc))
    ON CONFLICT (tenant_id, class) DO UPDATE
    SET rows = rows + 1, bytes = bytes + excluded.bytes;
END;
CREATE TRIGGER storage_usage_knowledge_records_delete AFTER DELETE ON knowledge_records
BEGIN
    UPDATE storage_usage SET rows = rows - 1, bytes = bytes - octet_length(OLD.doc)
    WHERE tenant_id = OLD.tenant_id AND class = 'knowledge';
END;
CREATE TRIGGER storage_usage_knowledge_records_update AFTER UPDATE OF doc ON knowledge_records
BEGIN
    UPDATE storage_usage SET bytes = bytes + octet_length(NEW.doc) - octet_length(OLD.doc)
    WHERE tenant_id = NEW.tenant_id AND class = 'knowledge';
END;

CREATE TRIGGER storage_usage_knowledge_cache_insert AFTER INSERT ON knowledge_cache
BEGIN
    INSERT INTO storage_usage (tenant_id, class, rows, bytes)
    VALUES (NEW.tenant_id, 'knowledge', 1, octet_length(NEW.doc))
    ON CONFLICT (tenant_id, class) DO UPDATE
    SET rows = rows + 1, bytes = bytes + excluded.bytes;
END;
CREATE TRIGGER storage_usage_knowledge_cache_delete AFTER DELETE ON knowledge_cache
BEGIN
    UPDATE storage_usage SET rows = rows - 1, bytes = bytes - octet_length(OLD.doc)
    WHERE tenant_id = OLD.tenant_id AND class = 'knowledge';
END;
CREATE TRIGGER storage_usage_knowledge_cache_update AFTER UPDATE OF doc ON knowledge_cache
BEGIN
    UPDATE storage_usage SET bytes = bytes + octet_length(NEW.doc) - octet_length(OLD.doc)
    WHERE tenant_id = NEW.tenant_id AND class = 'knowledge';
END;

CREATE TRIGGER storage_usage_cases_insert AFTER INSERT ON cases
BEGIN
    INSERT INTO storage_usage (tenant_id, class, rows, bytes)
    VALUES (NEW.tenant_id, 'cases', 1, octet_length(NEW.doc))
    ON CONFLICT (tenant_id, class) DO UPDATE
    SET rows = rows + 1, bytes = bytes + excluded.bytes;
END;
CREATE TRIGGER storage_usage_cases_delete AFTER DELETE ON cases
BEGIN
    UPDATE storage_usage SET rows = rows - 1, bytes = bytes - octet_length(OLD.doc)
    WHERE tenant_id = OLD.tenant_id AND class = 'cases';
END;
CREATE TRIGGER storage_usage_cases_update AFTER UPDATE OF doc ON cases
BEGIN
    UPDATE storage_usage SET bytes = bytes + octet_length(NEW.doc) - octet_length(OLD.doc)
    WHERE tenant_id = NEW.tenant_id AND class = 'cases';
END;

CREATE TRIGGER storage_usage_environment_facts_insert AFTER INSERT ON environment_facts
BEGIN
    INSERT INTO storage_usage (tenant_id, class, rows, bytes)
    VALUES (NEW.tenant_id, 'cases', 1, octet_length(NEW.doc))
    ON CONFLICT (tenant_id, class) DO UPDATE
    SET rows = rows + 1, bytes = bytes + excluded.bytes;
END;
CREATE TRIGGER storage_usage_environment_facts_delete AFTER DELETE ON environment_facts
BEGIN
    UPDATE storage_usage SET rows = rows - 1, bytes = bytes - octet_length(OLD.doc)
    WHERE tenant_id = OLD.tenant_id AND class = 'cases';
END;
CREATE TRIGGER storage_usage_environment_facts_update AFTER UPDATE OF doc ON environment_facts
BEGIN
    UPDATE storage_usage SET bytes = bytes + octet_length(NEW.doc) - octet_length(OLD.doc)
    WHERE tenant_id = NEW.tenant_id AND class = 'cases';
END;
