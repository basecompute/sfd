-- 0007: audit log filter indexes and optional expiry for key-value rows. Forward-only.

-- AuditLog::list_desc filters: each index ends with seq so a filtered page is read in order.
CREATE INDEX audit_log_by_actor ON audit_log (tenant_id, actor, seq);
CREATE INDEX audit_log_by_action ON audit_log (tenant_id, action, seq);
CREATE INDEX audit_log_by_target ON audit_log (tenant_id, target, seq);
CREATE INDEX audit_log_by_time ON audit_log (tenant_id, recorded_at);

-- Optional expiry (store clock). NULL: never expires. Expired rows read as absent and are
-- removed by KvState::prune_expired.
ALTER TABLE kv_state ADD COLUMN expires_at TEXT;

CREATE INDEX kv_state_by_expiry ON kv_state (tenant_id, namespace, expires_at)
    WHERE expires_at IS NOT NULL;
