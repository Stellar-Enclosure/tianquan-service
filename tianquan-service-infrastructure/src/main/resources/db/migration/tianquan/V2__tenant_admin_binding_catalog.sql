-- V2: 增量补齐「租户管理 — 绑定租户管理员」按钮资源、字段资源及内置应用管理员授权（对新库与存量库幂等）
INSERT INTO tq_resource_action (id, menu_id, code, name) VALUES
(1014, 101, 'tenant:admins', '绑定租户管理员')
ON CONFLICT DO NOTHING;

INSERT INTO tq_resource_field (id, menu_id, field_key, name, sensitive, default_access) VALUES
(10108, 101, 'tenant.adminUsers', '租户管理员', FALSE, 'WRITABLE')
ON CONFLICT DO NOTHING;

INSERT INTO tq_role_action_grant (role_id, action_id, data_scope, scope_targets) VALUES
(3, 1014, 'FOLLOW_PAGE', '[]')
ON CONFLICT DO NOTHING;
