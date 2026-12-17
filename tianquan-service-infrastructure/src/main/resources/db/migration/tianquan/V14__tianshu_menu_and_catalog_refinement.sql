-- V14: 天枢（Tianshu）菜单结构瘦身、命名规范化及智能体与 AI 资产整合
-- 1. 更新天枢默认入口为 Agent 注册（/si/agents）
UPDATE tq_app
SET app_name     = '天枢 · 元数据与智能体配置',
    default_path = '/si/agents'
WHERE app_code = 'tianshu';

-- 2. 下线已废弃/冗余的 5 个天枢菜单：
--    510 命名空间 (/namespaces)、511 作用域绑定 (/bindings)、512 元数据资源目录 (/metadata/resources，已归口天权)、
--    516 旧 SI 资源目录 (/si/catalog)、517 旧 SI 环境矩阵 (/si/matrix，已内聚至资产详情与抽屉)
UPDATE tq_resource_menu
SET deleted     = TRUE,
    update_time = CURRENT_TIMESTAMP
WHERE app_code = 'tianshu'
  AND id IN (510, 511, 512, 516, 517);

DELETE FROM tq_role_menu_grant
WHERE menu_id IN (510, 511, 512, 516, 517);

-- 3. 统一「系统元数据」分组名称，并将原误名「企业元数据中心 / 国际化元数据」更名为准确的「国际化文案」
UPDATE tq_resource_menu
SET group_name  = '系统元数据',
    sort_order  = 30,
    deleted     = FALSE,
    update_time = CURRENT_TIMESTAMP
WHERE id = 507 AND app_code = 'tianshu';

UPDATE tq_resource_menu
SET group_name  = '系统元数据',
    sort_order  = 32,
    deleted     = FALSE,
    update_time = CURRENT_TIMESTAMP
WHERE id = 508 AND app_code = 'tianshu';

UPDATE tq_resource_menu
SET group_name  = '系统元数据',
    sort_order  = 34,
    deleted     = FALSE,
    update_time = CURRENT_TIMESTAMP
WHERE id = 509 AND app_code = 'tianshu';

UPDATE tq_resource_menu
SET group_name  = '系统元数据',
    name        = '国际化文案',
    sort_order  = 36,
    deleted     = FALSE,
    update_time = CURRENT_TIMESTAMP
WHERE id = 513 AND app_code = 'tianshu';

-- 4. 合并「智能体与 AI 资产」一级菜单：Agent 注册、MCP 注册、Prompt 管理、Skill 管理
INSERT INTO tq_resource_menu (id, app_code, group_name, code, name, route, super_only, sort_order) VALUES
(518, 'tianshu', '智能体与 AI 资产', 'tianshu.page.siAgents', 'Agent 注册', '/si/agents', FALSE, 10),
(519, 'tianshu', '智能体与 AI 资产', 'tianshu.page.siMcps',   'MCP 注册',   '/si/mcps',   FALSE, 12)
ON CONFLICT DO NOTHING;

UPDATE tq_resource_menu
SET group_name  = '智能体与 AI 资产',
    code        = 'tianshu.page.siAgents',
    name        = 'Agent 注册',
    route       = '/si/agents',
    super_only  = FALSE,
    sort_order  = 10,
    deleted     = FALSE,
    update_time = CURRENT_TIMESTAMP
WHERE id = 518 AND app_code = 'tianshu';

UPDATE tq_resource_menu
SET group_name  = '智能体与 AI 资产',
    code        = 'tianshu.page.siMcps',
    name        = 'MCP 注册',
    route       = '/si/mcps',
    super_only  = FALSE,
    sort_order  = 12,
    deleted     = FALSE,
    update_time = CURRENT_TIMESTAMP
WHERE id = 519 AND app_code = 'tianshu';

UPDATE tq_resource_menu
SET group_name  = '智能体与 AI 资产',
    name        = 'Prompt 管理',
    sort_order  = 14,
    deleted     = FALSE,
    update_time = CURRENT_TIMESTAMP
WHERE id = 514 AND app_code = 'tianshu';

UPDATE tq_resource_menu
SET group_name  = '智能体与 AI 资产',
    name        = 'Skill 管理',
    sort_order  = 16,
    deleted     = FALSE,
    update_time = CURRENT_TIMESTAMP
WHERE id = 515 AND app_code = 'tianshu';

-- 5. 授予 TIANSHU_ADMIN (role_id = 4) 新菜单权限（平台超管与租户管理员通过 RBAC3 角色继承自动获得）
INSERT INTO tq_role_menu_grant (role_id, menu_id, data_scope, scope_targets) VALUES
(4, 518, 'ALL', '[]'),
(4, 519, 'ALL', '[]')
ON CONFLICT DO NOTHING;

-- 6. 清理用户星标与最近访问中的已下线路径（兼容单库与 ShardingSphere 分片广播）
DELETE FROM tq_user_page_star
WHERE page_url IN (
    '/xingyuan/tianshu/namespaces',
    '/xingyuan/tianshu/bindings',
    '/xingyuan/tianshu/metadata/resources',
    '/xingyuan/tianshu/si/catalog',
    '/xingyuan/tianshu/si/matrix',
    '/ziwei/tianshu/namespaces',
    '/ziwei/tianshu/bindings',
    '/ziwei/tianshu/metadata/resources',
    '/ziwei/tianshu/si/catalog',
    '/ziwei/tianshu/si/matrix'
);

DELETE FROM tq_user_page_recent
WHERE page_url IN (
    '/xingyuan/tianshu/namespaces',
    '/xingyuan/tianshu/bindings',
    '/xingyuan/tianshu/metadata/resources',
    '/xingyuan/tianshu/si/catalog',
    '/xingyuan/tianshu/si/matrix',
    '/ziwei/tianshu/namespaces',
    '/ziwei/tianshu/bindings',
    '/ziwei/tianshu/metadata/resources',
    '/ziwei/tianshu/si/catalog',
    '/ziwei/tianshu/si/matrix'
);
