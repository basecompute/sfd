-- 0011: additional budget scopes per inference reservation. Forward-only.
--
-- A reservation counts once against the tenant's day totals and against its main scope
-- (inference_budget_reservations.scope) and every additional scope listed here; reserve,
-- dispatch, settle and recover treat it as one unit.
CREATE TABLE inference_budget_reservation_scopes (
    tenant_id      TEXT NOT NULL,
    reservation_id TEXT NOT NULL,
    scope          TEXT NOT NULL,
    PRIMARY KEY (tenant_id, reservation_id, scope),
    FOREIGN KEY (tenant_id, reservation_id)
        REFERENCES inference_budget_reservations (tenant_id, reservation_id) ON DELETE CASCADE
) STRICT, WITHOUT ROWID;

CREATE INDEX inference_budget_reservation_scopes_by_scope
    ON inference_budget_reservation_scopes (tenant_id, scope);
