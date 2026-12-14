-- 0014: cheaper storage-accounting insert triggers (one UPSERT instead of an INSERT OR
-- IGNORE plus an UPDATE; measured on the processed-id insert path). Same arithmetic as 0012.
-- Forward-only: never edit once released.

DROP TRIGGER storage_usage_raw_event_buffer_insert;
CREATE TRIGGER storage_usage_raw_event_buffer_insert AFTER INSERT ON raw_event_buffer
BEGIN
    INSERT INTO storage_usage (tenant_id, class, rows, bytes)
    VALUES (NEW.tenant_id, 'raw_events', 1, octet_length(NEW.payload))
    ON CONFLICT (tenant_id, class) DO UPDATE
    SET rows = rows + 1, bytes = bytes + excluded.bytes;
END;

DROP TRIGGER storage_usage_observations_insert;
CREATE TRIGGER storage_usage_observations_insert AFTER INSERT ON observations
BEGIN
    INSERT INTO storage_usage (tenant_id, class, rows, bytes)
    VALUES (NEW.tenant_id, 'observations', 1, octet_length(NEW.doc))
    ON CONFLICT (tenant_id, class) DO UPDATE
    SET rows = rows + 1, bytes = bytes + excluded.bytes;
END;

DROP TRIGGER storage_usage_evidence_insert;
CREATE TRIGGER storage_usage_evidence_insert AFTER INSERT ON evidence
BEGIN
    INSERT INTO storage_usage (tenant_id, class, rows, bytes)
    VALUES (NEW.tenant_id, 'evidence', 1, octet_length(NEW.doc))
    ON CONFLICT (tenant_id, class) DO UPDATE
    SET rows = rows + 1, bytes = bytes + excluded.bytes;
END;

DROP TRIGGER storage_usage_entities_insert;
CREATE TRIGGER storage_usage_entities_insert AFTER INSERT ON entities
BEGIN
    INSERT INTO storage_usage (tenant_id, class, rows, bytes)
    VALUES (NEW.tenant_id, 'entities', 1, octet_length(NEW.doc))
    ON CONFLICT (tenant_id, class) DO UPDATE
    SET rows = rows + 1, bytes = bytes + excluded.bytes;
END;

DROP TRIGGER storage_usage_entity_aliases_insert;
CREATE TRIGGER storage_usage_entity_aliases_insert AFTER INSERT ON entity_aliases
BEGIN
    INSERT INTO storage_usage (tenant_id, class, rows, bytes)
    VALUES (NEW.tenant_id, 'entities', 1, octet_length(NEW.alias_type) + octet_length(NEW.alias_value) + octet_length(NEW.entity_id) + octet_length(NEW.source_id))
    ON CONFLICT (tenant_id, class) DO UPDATE
    SET rows = rows + 1, bytes = bytes + excluded.bytes;
END;

DROP TRIGGER storage_usage_entity_relationships_insert;
CREATE TRIGGER storage_usage_entity_relationships_insert AFTER INSERT ON entity_relationships
BEGIN
    INSERT INTO storage_usage (tenant_id, class, rows, bytes)
    VALUES (NEW.tenant_id, 'entities', 1, octet_length(NEW.from_id) + octet_length(NEW.kind) + octet_length(NEW.to_id) + octet_length(NEW.source_id))
    ON CONFLICT (tenant_id, class) DO UPDATE
    SET rows = rows + 1, bytes = bytes + excluded.bytes;
END;

DROP TRIGGER storage_usage_findings_insert;
CREATE TRIGGER storage_usage_findings_insert AFTER INSERT ON findings
BEGIN
    INSERT INTO storage_usage (tenant_id, class, rows, bytes)
    VALUES (NEW.tenant_id, 'findings', 1, octet_length(NEW.doc))
    ON CONFLICT (tenant_id, class) DO UPDATE
    SET rows = rows + 1, bytes = bytes + excluded.bytes;
END;

DROP TRIGGER storage_usage_finding_revisions_insert;
CREATE TRIGGER storage_usage_finding_revisions_insert AFTER INSERT ON finding_revisions
BEGIN
    INSERT INTO storage_usage (tenant_id, class, rows, bytes)
    VALUES (NEW.tenant_id, 'findings', 1, octet_length(NEW.record) + coalesce(octet_length(NEW.snapshot), 0))
    ON CONFLICT (tenant_id, class) DO UPDATE
    SET rows = rows + 1, bytes = bytes + excluded.bytes;
END;

DROP TRIGGER storage_usage_investigations_insert;
CREATE TRIGGER storage_usage_investigations_insert AFTER INSERT ON investigations
BEGIN
    INSERT INTO storage_usage (tenant_id, class, rows, bytes)
    VALUES (NEW.tenant_id, 'investigations', 1, octet_length(NEW.doc) + coalesce(octet_length(NEW.working_state), 0))
    ON CONFLICT (tenant_id, class) DO UPDATE
    SET rows = rows + 1, bytes = bytes + excluded.bytes;
END;

DROP TRIGGER storage_usage_investigation_steps_insert;
CREATE TRIGGER storage_usage_investigation_steps_insert AFTER INSERT ON investigation_steps
BEGIN
    INSERT INTO storage_usage (tenant_id, class, rows, bytes)
    VALUES (NEW.tenant_id, 'investigations', 1, octet_length(NEW.record))
    ON CONFLICT (tenant_id, class) DO UPDATE
    SET rows = rows + 1, bytes = bytes + excluded.bytes;
END;

DROP TRIGGER storage_usage_escalations_insert;
CREATE TRIGGER storage_usage_escalations_insert AFTER INSERT ON escalations
BEGIN
    INSERT INTO storage_usage (tenant_id, class, rows, bytes)
    VALUES (NEW.tenant_id, 'investigations', 1, octet_length(NEW.request_doc) + coalesce(octet_length(NEW.decision_doc), 0) + coalesce(octet_length(NEW.extension), 0))
    ON CONFLICT (tenant_id, class) DO UPDATE
    SET rows = rows + 1, bytes = bytes + excluded.bytes;
END;

DROP TRIGGER storage_usage_escalation_attempts_insert;
CREATE TRIGGER storage_usage_escalation_attempts_insert AFTER INSERT ON escalation_attempts
BEGIN
    INSERT INTO storage_usage (tenant_id, class, rows, bytes)
    VALUES (NEW.tenant_id, 'investigations', 1, octet_length(NEW.doc))
    ON CONFLICT (tenant_id, class) DO UPDATE
    SET rows = rows + 1, bytes = bytes + excluded.bytes;
END;

DROP TRIGGER storage_usage_outbox_insert;
CREATE TRIGGER storage_usage_outbox_insert AFTER INSERT ON outbox
BEGIN
    INSERT INTO storage_usage (tenant_id, class, rows, bytes)
    VALUES (NEW.tenant_id, 'deliveries', 1, octet_length(NEW.payload) + coalesce(octet_length(NEW.receipt_detail), 0) + coalesce(octet_length(NEW.last_error), 0))
    ON CONFLICT (tenant_id, class) DO UPDATE
    SET rows = rows + 1, bytes = bytes + excluded.bytes;
END;

DROP TRIGGER storage_usage_change_feed_insert;
CREATE TRIGGER storage_usage_change_feed_insert AFTER INSERT ON change_feed
BEGIN
    INSERT INTO storage_usage (tenant_id, class, rows, bytes)
    VALUES (NEW.tenant_id, 'change_feed', 1, octet_length(NEW.entities) + octet_length(NEW.detail))
    ON CONFLICT (tenant_id, class) DO UPDATE
    SET rows = rows + 1, bytes = bytes + excluded.bytes;
END;

DROP TRIGGER storage_usage_inference_usage_insert;
CREATE TRIGGER storage_usage_inference_usage_insert AFTER INSERT ON inference_usage
BEGIN
    INSERT INTO storage_usage (tenant_id, class, rows, bytes)
    VALUES (NEW.tenant_id, 'usage', 1, octet_length(NEW.record))
    ON CONFLICT (tenant_id, class) DO UPDATE
    SET rows = rows + 1, bytes = bytes + excluded.bytes;
END;

DROP TRIGGER storage_usage_inference_budget_reservations_insert;
CREATE TRIGGER storage_usage_inference_budget_reservations_insert AFTER INSERT ON inference_budget_reservations
BEGIN
    INSERT INTO storage_usage (tenant_id, class, rows, bytes)
    VALUES (NEW.tenant_id, 'usage', 1, octet_length(NEW.reservation_id) + octet_length(NEW.model) + 64)
    ON CONFLICT (tenant_id, class) DO UPDATE
    SET rows = rows + 1, bytes = bytes + excluded.bytes;
END;

DROP TRIGGER storage_usage_audit_log_insert;
CREATE TRIGGER storage_usage_audit_log_insert AFTER INSERT ON audit_log
BEGIN
    INSERT INTO storage_usage (tenant_id, class, rows, bytes)
    VALUES (NEW.tenant_id, 'audit', 1, octet_length(NEW.actor) + octet_length(NEW.action) + octet_length(NEW.target) + octet_length(NEW.detail) + 128)
    ON CONFLICT (tenant_id, class) DO UPDATE
    SET rows = rows + 1, bytes = bytes + excluded.bytes;
END;

DROP TRIGGER storage_usage_processed_ids_insert;
CREATE TRIGGER storage_usage_processed_ids_insert AFTER INSERT ON processed_ids
BEGIN
    INSERT INTO storage_usage (tenant_id, class, rows, bytes)
    VALUES (NEW.tenant_id, 'processed_ids', 1, octet_length(NEW.scope) + octet_length(NEW.id) + octet_length(NEW.first_seen_at) + octet_length(NEW.expires_at))
    ON CONFLICT (tenant_id, class) DO UPDATE
    SET rows = rows + 1, bytes = bytes + excluded.bytes;
END;

DROP TRIGGER storage_usage_kv_state_insert;
CREATE TRIGGER storage_usage_kv_state_insert AFTER INSERT ON kv_state
BEGIN
    INSERT INTO storage_usage (tenant_id, class, rows, bytes)
    VALUES (NEW.tenant_id, 'kv', 1, length(NEW.key) + length(NEW.value))
    ON CONFLICT (tenant_id, class) DO UPDATE
    SET rows = rows + 1, bytes = bytes + excluded.bytes;
END;
