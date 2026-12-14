-- 0004: local users, sessions, service tokens, the change feed, finding feedback, and
-- observation ordering indexes. Forward-only: never edit once released.
--
-- Secrets are never stored: passwords as an opaque PHC hash string, session and service
-- tokens as a hash computed by the API. Timestamps use sfd_state::time::encode.

-- Users ---------------------------------------------------------------------------------------

CREATE TABLE users (
    tenant_id           TEXT    NOT NULL,
    user_id             TEXT    NOT NULL,
    -- As entered (display form).
    username            TEXT    NOT NULL,
    -- ASCII-lowercased username: case-insensitive uniqueness.
    username_key        TEXT    NOT NULL,
    password_hash       TEXT    NOT NULL,
    role                TEXT    NOT NULL CHECK (role IN ('viewer', 'operator', 'administrator')),
    disabled            INTEGER NOT NULL DEFAULT 0 CHECK (disabled IN (0, 1)),
    -- Optimistic concurrency for administrative updates.
    version             INTEGER NOT NULL CHECK (version >= 1),
    created_at          TEXT    NOT NULL,
    updated_at          TEXT    NOT NULL,
    password_changed_at TEXT    NOT NULL,
    last_login_at       TEXT,
    failed_logins       INTEGER NOT NULL DEFAULT 0 CHECK (failed_logins >= 0),
    locked_until        TEXT,
    PRIMARY KEY (tenant_id, user_id),
    UNIQUE (tenant_id, username_key)
) STRICT;

CREATE INDEX users_enabled_admins ON users (tenant_id) WHERE role = 'administrator' AND disabled = 0;

-- Sessions ------------------------------------------------------------------------------------

CREATE TABLE sessions (
    tenant_id          TEXT    NOT NULL,
    -- Hash of the session token, computed by the API. The token itself is never stored.
    token_hash         BLOB    NOT NULL,
    user_id            TEXT    NOT NULL,
    created_at         TEXT    NOT NULL,
    -- Absolute expiry.
    expires_at         TEXT    NOT NULL,
    -- Idle expiry: refreshed to last_seen_at + idle_timeout_secs on touch. NULL = none.
    idle_timeout_secs  INTEGER CHECK (idle_timeout_secs IS NULL OR idle_timeout_secs > 0),
    idle_expires_at    TEXT,
    last_seen_at       TEXT    NOT NULL,
    revoked_at         TEXT,
    -- Opaque CSRF secret (or its hash) supplied by the API.
    csrf_secret        BLOB    NOT NULL,
    user_agent         TEXT,
    client_ip          TEXT,
    PRIMARY KEY (tenant_id, token_hash),
    FOREIGN KEY (tenant_id, user_id) REFERENCES users (tenant_id, user_id) ON DELETE CASCADE
) STRICT;

CREATE INDEX sessions_by_user ON sessions (tenant_id, user_id);
CREATE INDEX sessions_by_expiry ON sessions (tenant_id, expires_at);

-- Service tokens --------------------------------------------------------------------

CREATE TABLE service_tokens (
    tenant_id    TEXT NOT NULL,
    token_id     TEXT NOT NULL,
    name         TEXT NOT NULL,
    token_hash   BLOB NOT NULL,
    -- Canonical JSON array of scope names, sorted.
    scopes       TEXT NOT NULL,
    created_by   TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    expires_at   TEXT,
    revoked_at   TEXT,
    last_used_at TEXT,
    PRIMARY KEY (tenant_id, token_id),
    UNIQUE (tenant_id, token_hash)
) STRICT;

CREATE INDEX service_tokens_by_created ON service_tokens (tenant_id, created_at, token_id);

-- Change feed -------------------------------------------------

CREATE TABLE change_feed (
    tenant_id    TEXT    NOT NULL,
    seq          INTEGER NOT NULL CHECK (seq >= 1),
    recorded_at  TEXT    NOT NULL,
    -- e.g. finding.created, finding.updated, finding.resolved, delivery.dead_lettered.
    kind         TEXT    NOT NULL,
    subject_type TEXT    NOT NULL,
    subject_id   TEXT    NOT NULL,
    revision     INTEGER,
    -- Authorisation and filtering inputs, so the API need not load the subject.
    pack_id      TEXT,
    severity     TEXT,
    status       TEXT,
    min_role     TEXT    NOT NULL CHECK (min_role IN ('viewer', 'operator', 'administrator')),
    -- Canonical JSON array of entity references.
    entities     TEXT    NOT NULL,
    detail       TEXT    NOT NULL,
    PRIMARY KEY (tenant_id, seq)
) STRICT;

CREATE INDEX change_feed_by_time ON change_feed (tenant_id, recorded_at);

-- Highest sequence ever assigned per tenant, so sequences are never reused after pruning.
CREATE TABLE change_feed_heads (
    tenant_id TEXT    NOT NULL PRIMARY KEY,
    last_seq  INTEGER NOT NULL CHECK (last_seq >= 1)
) STRICT;

-- Finding feedback ----------------------------------

CREATE TABLE finding_feedback (
    tenant_id    TEXT    NOT NULL,
    feedback_id  TEXT    NOT NULL,
    finding_id   TEXT    NOT NULL,
    revision     INTEGER NOT NULL CHECK (revision >= 1),
    verdict      TEXT    NOT NULL
        CHECK (verdict IN ('true_positive', 'false_positive', 'benign_true_positive', 'unsure')),
    note         TEXT,
    actor        TEXT    NOT NULL,
    recorded_at  TEXT    NOT NULL,
    -- Copied from the finding when recorded, for aggregation.
    finding_type TEXT    NOT NULL,
    pack_id      TEXT    NOT NULL,
    PRIMARY KEY (tenant_id, feedback_id),
    FOREIGN KEY (tenant_id, finding_id) REFERENCES findings (tenant_id, finding_id) ON DELETE CASCADE
) STRICT;

CREATE INDEX finding_feedback_by_finding ON finding_feedback (tenant_id, finding_id, recorded_at);
CREATE INDEX finding_feedback_by_type ON finding_feedback (tenant_id, finding_type);
CREATE INDEX finding_feedback_by_pack ON finding_feedback (tenant_id, pack_id);

-- Detectors a feedback record is attributed to (findings do not reference detectors).
CREATE TABLE finding_feedback_detectors (
    tenant_id   TEXT NOT NULL,
    feedback_id TEXT NOT NULL,
    detector_id TEXT NOT NULL,
    PRIMARY KEY (tenant_id, feedback_id, detector_id),
    FOREIGN KEY (tenant_id, feedback_id) REFERENCES finding_feedback (tenant_id, feedback_id)
        ON DELETE CASCADE
) STRICT, WITHOUT ROWID;

CREATE INDEX finding_feedback_detectors_by_detector
    ON finding_feedback_detectors (tenant_id, detector_id);

-- Observation ordering (window_start, window_end, observation_id) ----------------------------

CREATE INDEX observations_by_window_order
    ON observations (tenant_id, window_start, window_end, observation_id);
CREATE INDEX observation_entities_by_entity_order
    ON observation_entities (tenant_id, entity_type, entity_id, window_start, window_end, observation_id);
