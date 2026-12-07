-- Ingress provisioning receipts are append-only audit facts and have no soft-delete lifecycle.
-- The same operation key stays unique across tenant, caller credential rotations and desired revisions.
CREATE UNIQUE INDEX uq_rbac3_ingress_authorization_operation
    ON public.rbac3_audit_log (request_id, target_id)
    WHERE event_type = 'TENANT_INGRESS_AUTHORIZATION_PROVISIONED';

CREATE INDEX idx_rbac3_ingress_authorization_origin
    ON public.rbac3_audit_log (tenant_id, (after_snapshot ->> 'originChangeId'))
    WHERE event_type = 'TENANT_INGRESS_AUTHORIZATION_PROVISIONED';
