-- V12: 天市经营域（tianshi）三大 C 端经营平台（宗人 zongren / 帛度 bodu / 列肆 liesi）应用目录、RBAC3 角色权限与 OAuth2 M2M 注册

-- 1. 注册天市经营域三大应用（domain_name = 'tianshi'）
INSERT INTO tq_app (app_code, app_name, domain_name, default_path, status, sort_order) VALUES
('zongren', '宗人 · C 端用户与认证中心', 'tianshi', '/customers',      'ACTIVE', 110),
('bodu',    '帛度 · 会员与权益配额中心', 'tianshi', '/plans',          'ACTIVE', 120),
('liesi',   '列肆 · 活动与营销中心',     'tianshi', '/campaigns',      'ACTIVE', 130)
ON CONFLICT DO NOTHING;

-- 2. 为平台总控租户 control (id=1) 默认开通天市经营域应用（供平台自营 C 端产品如 Smart Reader 运营）
INSERT INTO tq_tenant_app_subscription (tenant_id, app_code, effective_from, effective_to, create_time, update_time)
SELECT 1, 'zongren', CURRENT_TIMESTAMP - INTERVAL '1' DAY, NULL, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP
FROM tq_tenant t
WHERE t.id = 1 AND t.deleted = FALSE
  AND NOT EXISTS (SELECT 1 FROM tq_tenant_app_subscription s WHERE s.tenant_id = 1 AND s.app_code = 'zongren');

INSERT INTO tq_tenant_app_subscription (tenant_id, app_code, effective_from, effective_to, create_time, update_time)
SELECT 1, 'bodu', CURRENT_TIMESTAMP - INTERVAL '1' DAY, NULL, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP
FROM tq_tenant t
WHERE t.id = 1 AND t.deleted = FALSE
  AND NOT EXISTS (SELECT 1 FROM tq_tenant_app_subscription s WHERE s.tenant_id = 1 AND s.app_code = 'bodu');

INSERT INTO tq_tenant_app_subscription (tenant_id, app_code, effective_from, effective_to, create_time, update_time)
SELECT 1, 'liesi', CURRENT_TIMESTAMP - INTERVAL '1' DAY, NULL, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP
FROM tq_tenant t
WHERE t.id = 1 AND t.deleted = FALSE
  AND NOT EXISTS (SELECT 1 FROM tq_tenant_app_subscription s WHERE s.tenant_id = 1 AND s.app_code = 'liesi');

UPDATE tq_tenant
SET subscribed_apps = '["tianquan","tianshu","yuheng","yaoguang","tianji","tianxuan","zongren","bodu","liesi"]'
WHERE id = 1
  AND REPLACE(CAST(subscribed_apps AS VARCHAR), '\"', '"') NOT LIKE '%"zongren"%';

-- 3. 天市经营域页面菜单资源目录
INSERT INTO tq_resource_menu (id, app_code, group_name, code, name, route, super_only, sort_order) VALUES
(2101, 'zongren', '用户治理',     'zongren.page.overview',     '用户经营概览',       '/overview',       FALSE, 10),
(2102, 'zongren', '用户治理',     'zongren.page.customers',    'C 端用户目录',       '/customers',      FALSE, 20),
(2103, 'zongren', '客户端与安全', 'zongren.page.clients',      '消费端应用接入',     '/client-apps',    FALSE, 30),
(2104, 'zongren', '客户端与安全', 'zongren.page.sessions',     '在线设备与会话',     '/sessions',       FALSE, 40),
(2201, 'bodu',    '会员与套餐',   'bodu.page.overview',        '会员经营概览',       '/overview',       FALSE, 10),
(2202, 'bodu',    '会员与套餐',   'bodu.page.plans',           '会员套餐与权益矩阵', '/plans',          FALSE, 20),
(2203, 'bodu',    '会员与套餐',   'bodu.page.subscriptions',   '会员订阅与发放',     '/subscriptions',  FALSE, 30),
(2204, 'bodu',    '配额账本',     'bodu.page.quotas',          '额度钱包与流水账本', '/quotas',         FALSE, 40),
(2301, 'liesi',   '营销增长',     'liesi.page.overview',       '营销转化概览',       '/overview',       FALSE, 10),
(2302, 'liesi',   '营销增长',     'liesi.page.campaigns',      '营销活动管理',       '/campaigns',      FALSE, 20),
(2303, 'liesi',   '兑换与裂变',   'liesi.page.redeem',         '兑换码批次与核销',   '/redeem-batches', FALSE, 30),
(2304, 'liesi',   '兑换与裂变',   'liesi.page.referrals',      '邀请裂变与奖励日志', '/referrals',      FALSE, 40)
ON CONFLICT DO NOTHING;

-- 4. 天市经营域细粒度动作资源
INSERT INTO tq_resource_action (id, menu_id, code, name) VALUES
(21021, 2102, 'zongren:customer:status', '冻结 / 解冻 C 端用户'),
(21031, 2103, 'zongren:client:write',    '注册 / 编辑消费端应用'),
(21041, 2104, 'zongren:session:revoke',  '强制下线 C 端设备会话'),
(22021, 2202, 'bodu:plan:write',         '配置会员套餐与权益项'),
(22031, 2203, 'bodu:subscription:grant', '人工发放 / 延期会员订阅'),
(22041, 2204, 'bodu:quota:credit',       '发放 / 冲正用户配额点数'),
(23021, 2302, 'liesi:campaign:write',    '创建 / 启停营销活动'),
(23031, 2303, 'liesi:redeem:write',      '生成 / 作废兑换码批次')
ON CONFLICT DO NOTHING;

-- 5. 系统预置角色与 RBAC3 角色继承
INSERT INTO tq_role (id, tenant_id, group_id, app_code, code, name, is_platform_admin, status, note) VALUES
(21, 0, 2, 'zongren', 'ZONGREN_ADMIN', '宗人应用管理员', FALSE, 'ACTIVE', 'C 端用户目录、消费端应用接入与多设备会话治理'),
(22, 0, 2, 'bodu',    'BODU_ADMIN',    '帛度应用管理员', FALSE, 'ACTIVE', 'C 端会员套餐、权益定义、订阅发放与配额账本管理'),
(23, 0, 2, 'liesi',   'LIESI_ADMIN',   '列肆应用管理员', FALSE, 'ACTIVE', 'C 端营销活动、兑换码批次与邀请裂变奖励管理')
ON CONFLICT DO NOTHING;

INSERT INTO tq_role_inheritance (role_id, parent_role_id) VALUES
(1, 21), (1, 22), (1, 23),
(2, 21), (2, 22), (2, 23),
(21, 13), (22, 13), (23, 13)
ON CONFLICT DO NOTHING;

INSERT INTO tq_role_menu_grant (role_id, menu_id, data_scope, scope_targets) VALUES
(21, 2101, 'ALL', '[]'), (21, 2102, 'ALL', '[]'), (21, 2103, 'ALL', '[]'), (21, 2104, 'ALL', '[]'),
(22, 2201, 'ALL', '[]'), (22, 2202, 'ALL', '[]'), (22, 2203, 'ALL', '[]'), (22, 2204, 'ALL', '[]'),
(23, 2301, 'ALL', '[]'), (23, 2302, 'ALL', '[]'), (23, 2303, 'ALL', '[]'), (23, 2304, 'ALL', '[]')
ON CONFLICT DO NOTHING;

INSERT INTO tq_role_action_grant (role_id, action_id, data_scope, scope_targets) VALUES
(21, 21021, 'FOLLOW_PAGE', '[]'), (21, 21031, 'FOLLOW_PAGE', '[]'), (21, 21041, 'FOLLOW_PAGE', '[]'),
(22, 22021, 'FOLLOW_PAGE', '[]'), (22, 22031, 'FOLLOW_PAGE', '[]'), (22, 22041, 'FOLLOW_PAGE', '[]'),
(23, 23021, 'FOLLOW_PAGE', '[]'), (23, 23031, 'FOLLOW_PAGE', '[]')
ON CONFLICT DO NOTHING;

-- 6. OAuth2 资源服务器与 M2M 客户端注册
INSERT INTO tq_oauth_resource_server (id, code, name, audience, scopes, status, note) VALUES
(21, 'zongren', '宗人 · C 端用户与认证 API', 'https://control.stellar.k8s.internal.egon.top/zongren/api', 'zongren:read, zongren:write', 'ACTIVE', '天市经营域 C 端用户中心服务'),
(22, 'bodu',    '帛度 · 会员与权益配额 API', 'https://control.stellar.k8s.internal.egon.top/bodu/api',    'bodu:read, bodu:write, bodu:grant, bodu:quota', 'ACTIVE', '天市经营域 C 端会员与权益账本服务'),
(23, 'liesi',   '列肆 · 活动与营销 API',     'https://control.stellar.k8s.internal.egon.top/liesi/api',   'liesi:read, liesi:write', 'ACTIVE', '天市经营域 C 端活动营销与兑换裂变服务')
ON CONFLICT DO NOTHING;

INSERT INTO tq_oauth_client (id, tenant_id, client_id, name, client_type, secret_hash, secret_version, grant_types, redirect_uris, scopes, access_token_ttl, status) VALUES
(21, 0, 'zongren-web',         '宗人运营工作台前端',   'PUBLIC_PKCE',      '', 1, '["authorization_code","refresh_token"]', 'https://*.stellar.k8s.internal.egon.top/zongren/', 'openid profile zongren:read zongren:write', '900s', 'ACTIVE'),
(22, 0, 'bodu-web',            '帛度运营工作台前端',   'PUBLIC_PKCE',      '', 1, '["authorization_code","refresh_token"]', 'https://*.stellar.k8s.internal.egon.top/bodu/',    'openid profile bodu:read bodu:write', '900s', 'ACTIVE'),
(23, 0, 'liesi-web',           '列肆运营工作台前端',   'PUBLIC_PKCE',      '', 1, '["authorization_code","refresh_token"]', 'https://*.stellar.k8s.internal.egon.top/liesi/',   'openid profile liesi:read liesi:write', '900s', 'ACTIVE'),
(24, 0, 'zongren-service-m2m', '宗人后端服务客户端',   'CONFIDENTIAL_M2M', '', 1, '["client_credentials"]', '', 'iam:read config:read bodu:read bodu:grant', '1800s', 'ACTIVE'),
(25, 0, 'bodu-service-m2m',    '帛度后端服务客户端',   'CONFIDENTIAL_M2M', '', 1, '["client_credentials"]', '', 'iam:read config:read zongren:read', '1800s', 'ACTIVE'),
(26, 0, 'liesi-service-m2m',   '列肆后端服务客户端',   'CONFIDENTIAL_M2M', '', 1, '["client_credentials"]', '', 'iam:read config:read zongren:read bodu:read bodu:grant bodu:quota', '1800s', 'ACTIVE')
ON CONFLICT DO NOTHING;

INSERT INTO tq_oauth_client_grant (id, oauth_client_id, resource_server_code, scopes) VALUES
(201, 1,  'zongren', '["zongren:read"]'),
(202, 1,  'bodu',    '["bodu:read"]'),
(203, 1,  'liesi',   '["liesi:read"]'),
(204, 21, 'zongren', '["zongren:read","zongren:write"]'),
(205, 22, 'bodu',    '["bodu:read","bodu:write"]'),
(206, 23, 'liesi',   '["liesi:read","liesi:write"]'),
(207, 24, 'tianquan','["iam:read"]'),
(208, 24, 'tianshu', '["config:read"]'),
(209, 24, 'bodu',    '["bodu:read","bodu:grant"]'),
(210, 25, 'tianquan','["iam:read"]'),
(211, 25, 'tianshu', '["config:read"]'),
(212, 25, 'zongren', '["zongren:read"]'),
(213, 26, 'tianquan','["iam:read"]'),
(214, 26, 'tianshu', '["config:read"]'),
(215, 26, 'zongren', '["zongren:read"]'),
(216, 26, 'bodu',    '["bodu:read","bodu:grant","bodu:quota"]')
ON CONFLICT DO NOTHING;
