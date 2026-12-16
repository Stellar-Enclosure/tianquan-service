-- V13: Add department/org data-scope ownership columns to Tianquan audit & announcement tables
-- Compatible with both PostgreSQL and H2 (PostgreSQL mode)

ALTER TABLE tq_login_log ADD COLUMN IF NOT EXISTS dept_id BIGINT;
ALTER TABLE tq_operation_log ADD COLUMN IF NOT EXISTS dept_id BIGINT;
ALTER TABLE tq_announcement ADD COLUMN IF NOT EXISTS org_id BIGINT;
ALTER TABLE tq_announcement ADD COLUMN IF NOT EXISTS dept_id BIGINT;

CREATE INDEX IF NOT EXISTS idx_tq_login_log_tenant_org_dept ON tq_login_log (tenant_id, org_id, dept_id);
CREATE INDEX IF NOT EXISTS idx_tq_oplog_tenant_org_dept ON tq_operation_log (tenant_id, org_id, dept_id);
CREATE INDEX IF NOT EXISTS idx_tq_announcement_tenant_org_dept ON tq_announcement (tenant_id, org_id, dept_id);

UPDATE tq_login_log l
SET dept_id = (SELECT s.dept_id FROM tq_staff s WHERE s.id = l.staff_id)
WHERE l.dept_id IS NULL AND l.staff_id IS NOT NULL;

UPDATE tq_operation_log l
SET dept_id = (SELECT s.dept_id FROM tq_staff s WHERE s.id = l.staff_id)
WHERE l.dept_id IS NULL AND l.staff_id IS NOT NULL;
