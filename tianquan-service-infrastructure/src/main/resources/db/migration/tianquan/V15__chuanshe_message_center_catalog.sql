-- V15: 紫微技术域「传舍 (chuanshe)」统一消息与通知中心应用目录、RBAC3 角色权限与 OAuth2 M2M 授权

-- 1. 注册「传舍」应用（归属 ziwei 紫微技术域）
INSERT INTO tq_app (app_code, app_name, domain_name, default_path, status, sort_order) VALUES
('chuanshe', '传舍 · 统一消息与通知中心', 'ziwei', '/overview', 'ACTIVE', 75)
ON CONFLICT DO NOTHING;

-- 2. 为内置租户（control / test1 / test2）开通「传舍」以便 Portal 顶栏收件箱与控制台可用
INSERT INTO tq_tenant_app_subscription (tenant_id, app_code, effective_from, effective_to, create_time, update_time)
SELECT t.id, 'chuanshe', CURRENT_TIMESTAMP - INTERVAL '1' DAY, NULL, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP
FROM tq_tenant t
WHERE t.id IN (1, 2, 3) AND t.deleted = FALSE
  AND NOT EXISTS (SELECT 1 FROM tq_tenant_app_subscription s WHERE s.tenant_id = t.id AND s.app_code = 'chuanshe');

UPDATE tq_tenant
SET subscribed_apps = '["tianquan","tianshu","yuheng","yaoguang","tianji","tianxuan","chuanshe","zongren","bodu","liesi"]'
WHERE id = 1
  AND REPLACE(CAST(subscribed_apps AS VARCHAR), '\"', '"') NOT LIKE '%"chuanshe"%';

-- 3. 传舍消息中心页面菜单资源目录
INSERT INTO tq_resource_menu (id, app_code, group_name, code, name, route, super_only, sort_order) VALUES
(2401, 'chuanshe', '消息监控', 'chuanshe.page.overview',   '消息概览',   '/overview',   FALSE, 10),
(2402, 'chuanshe', '消息配置', 'chuanshe.page.templates',  '模板管理',   '/templates',  FALSE, 20),
(2403, 'chuanshe', '投递运营', 'chuanshe.page.dispatches', '任务与日志', '/dispatches', FALSE, 30),
(2404, 'chuanshe', '调试沙箱', 'chuanshe.page.sandbox',    '消息沙箱',   '/sandbox',    FALSE, 40)
ON CONFLICT DO NOTHING;

-- 4. 传舍细粒度动作资源
INSERT INTO tq_resource_action (id, menu_id, code, name) VALUES
(24021, 2402, 'chuanshe:template:write', '创建 / 编辑 / 删除消息模板'),
(24031, 2403, 'chuanshe:dispatch:write', '手工发送通知与测试邮件')
ON CONFLICT DO NOTHING;

-- 5. 系统预置角色与 RBAC3 角色继承
INSERT INTO tq_role (id, tenant_id, group_id, app_code, code, name, is_platform_admin, status, note) VALUES
(24, 0, 2, 'chuanshe', 'CHUANSHE_ADMIN', '传舍消息管理员', FALSE, 'ACTIVE', '统一消息模板、全管道投递日志与沙箱治理')
ON CONFLICT DO NOTHING;

INSERT INTO tq_role_inheritance (role_id, parent_role_id) VALUES
(1, 24), (2, 24), (24, 13)
ON CONFLICT DO NOTHING;

INSERT INTO tq_role_menu_grant (role_id, menu_id, data_scope, scope_targets) VALUES
(24, 2401, 'ALL', '[]'),
(24, 2402, 'ALL', '[]'),
(24, 2403, 'ALL', '[]'),
(24, 2404, 'ALL', '[]')
ON CONFLICT DO NOTHING;

INSERT INTO tq_role_action_grant (role_id, action_id, data_scope, scope_targets) VALUES
(24, 24021, 'FOLLOW_PAGE', '[]'),
(24, 24031, 'FOLLOW_PAGE', '[]')
ON CONFLICT DO NOTHING;

-- 6. OAuth2 资源服务器、前端客户端及 M2M 服务间发信授权
INSERT INTO tq_oauth_resource_server (id, code, name, audience, scopes, status, note) VALUES
(24, 'chuanshe', '传舍 · 统一消息与通知 API', 'https://control.stellar.k8s.internal.egon.top/chuanshe/api', 'chuanshe:read, chuanshe:write, chuanshe:send', 'ACTIVE', '紫微技术域统一消息中心服务')
ON CONFLICT DO NOTHING;

INSERT INTO tq_oauth_client (id, tenant_id, client_id, name, client_type, secret_hash, secret_version, grant_types, redirect_uris, scopes, access_token_ttl, status) VALUES
(27, 0, 'chuanshe-web', '传舍消息中心前端', 'PUBLIC_PKCE', '', 1, '["authorization_code","refresh_token"]', 'https://*.stellar.k8s.internal.egon.top/chuanshe/', 'openid profile chuanshe:read chuanshe:write', '900s', 'ACTIVE')
ON CONFLICT DO NOTHING;

UPDATE tq_oauth_client
SET scopes = scopes || ' chuanshe:send'
WHERE client_id IN ('zongren-service-m2m', 'bodu-service-m2m', 'liesi-service-m2m')
  AND scopes NOT LIKE '%chuanshe:send%';

INSERT INTO tq_oauth_client_grant (id, oauth_client_id, resource_server_code, scopes) VALUES
(217, 1,  'chuanshe', '["chuanshe:read"]'),
(218, 27, 'chuanshe', '["chuanshe:read","chuanshe:write"]'),
(219, 24, 'chuanshe', '["chuanshe:send"]'),
(220, 25, 'chuanshe', '["chuanshe:send"]'),
(221, 26, 'chuanshe', '["chuanshe:send"]')
ON CONFLICT DO NOTHING;
