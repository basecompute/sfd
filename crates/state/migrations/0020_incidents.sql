-- 0020: incidents (deterministic links between related open findings; data class `findings`).
-- Forward-only: never edit once released.

CREATE TABLE incident_settings (
    tenant_id      TEXT PRIMARY KEY,
    enabled        INTEGER NOT NULL,
    window_seconds INTEGER NOT NULL,
    max_members    INTEGER NOT NULL
) STRICT;

CREATE TABLE incidents (
    tenant_id      TEXT NOT NULL,
    incident_id    TEXT NOT NULL,
    first_activity TEXT NOT NULL,
    last_activity  TEXT NOT NULL,
    updated_at     TEXT NOT NULL,
    doc            TEXT NOT NULL,
    classification_rank INTEGER GENERATED ALWAYS AS (
        CASE json_extract(doc, '$.classification')
            WHEN 'public' THEN 0 WHEN 'internal' THEN 1 WHEN 'confidential' THEN 2 ELSE 3 END
    ) VIRTUAL,
    PRIMARY KEY (tenant_id, incident_id)
) STRICT;

CREATE INDEX incidents_by_activity ON incidents (tenant_id, last_activity, incident_id);

CREATE TABLE incident_members (
    tenant_id   TEXT NOT NULL,
    incident_id TEXT NOT NULL,
    finding_id  TEXT NOT NULL,
    joined_at   TEXT NOT NULL,
    doc         TEXT NOT NULL,
    PRIMARY KEY (tenant_id, incident_id, finding_id),
    FOREIGN KEY (tenant_id, incident_id) REFERENCES incidents (tenant_id, incident_id)
        ON DELETE CASCADE,
    FOREIGN KEY (tenant_id, finding_id) REFERENCES findings (tenant_id, finding_id)
        ON DELETE CASCADE
) STRICT, WITHOUT ROWID;

CREATE UNIQUE INDEX incident_members_by_finding ON incident_members (tenant_id, finding_id);

-- An incident whose last member is deleted (retention, purge) goes with it.
CREATE TRIGGER incident_members_after_delete AFTER DELETE ON incident_members
BEGIN
    DELETE FROM incidents
     WHERE tenant_id = OLD.tenant_id AND incident_id = OLD.incident_id
       AND NOT EXISTS (SELECT 1 FROM incident_members m
                        WHERE m.tenant_id = OLD.tenant_id AND m.incident_id = OLD.incident_id);
END;

CREATE TABLE incident_keys (
    tenant_id      TEXT NOT NULL,
    key_kind       TEXT NOT NULL CHECK (key_kind IN ('entity', 'indicator')),
    key            TEXT NOT NULL,
    finding_id     TEXT NOT NULL,
    first_activity TEXT NOT NULL,
    last_activity  TEXT NOT NULL,
    open           INTEGER NOT NULL,
    PRIMARY KEY (tenant_id, key_kind, key, finding_id),
    FOREIGN KEY (tenant_id, finding_id) REFERENCES findings (tenant_id, finding_id)
        ON DELETE CASCADE
) STRICT, WITHOUT ROWID;

CREATE INDEX incident_keys_recent
    ON incident_keys (tenant_id, key_kind, key, open, last_activity DESC, finding_id, first_activity);
CREATE INDEX incident_keys_by_finding ON incident_keys (tenant_id, finding_id);
