-- V8: 天枢（Tianshu）与天璇（Tianxuan）应用定位、介绍及门户应用中心菜单重构
-- 1. 更新天枢与天璇应用名称、介绍定位及默认入口路由
UPDATE tq_app
SET app_name     = '天枢 · 元数据与智能体配置',
    default_path = '/si/catalog'
WHERE app_code = 'tianshu';

UPDATE tq_app
SET app_name     = '天璇 · 云原生运维与运行治理',
    default_path = '/dashboard'
WHERE app_code = 'tianxuan';

-- 2. 更新内置角色职责说明
UPDATE tq_role
SET note        = '系统元数据、企业建模主数据、AI 资源与智能体 SI 注册配置管理',
    update_time = CURRENT_TIMESTAMP
WHERE id = 4 AND code = 'TIANSHU_ADMIN';

UPDATE tq_role
SET note        = 'Kubernetes 云原生运行运维、动态配置发布与动态线程池治理',
    update_time = CURRENT_TIMESTAMP
WHERE id = 8 AND code = 'TIANXUAN_ADMIN';

-- 3. 从天枢下线已迁移至天璇的「运行态 (runtime)」与「配置管理 (configuration)」6 个菜单
UPDATE tq_resource_menu
SET deleted     = TRUE,
    update_time = CURRENT_TIMESTAMP
WHERE app_code = 'tianshu'
  AND id IN (501, 502, 503, 504, 505, 506);

DELETE FROM tq_role_menu_grant
WHERE menu_id IN (501, 502, 503, 504, 505, 506);

-- 4. 重构天璇（Tianxuan）完整四组 13 个菜单（其中 Kubernetes 运行控制台标记 super_only = TRUE，仅平台超管可见）
UPDATE tq_resource_menu
SET group_name  = '运行概览',
    code        = 'tianxuan.page.dashboard',
    name        = '运行总览报表',
    route       = '/dashboard',
    super_only  = FALSE,
    sort_order  = 10,
    deleted     = FALSE,
    update_time = CURRENT_TIMESTAMP
WHERE id = 901;

INSERT INTO tq_resource_menu (id, app_code, group_name, code, name, route, super_only, sort_order) VALUES
(902, 'tianxuan', '动态线程池',            'tianxuan.page.dtp.executors',    '线程池实例',      '/dtp/executors',  FALSE, 20),
(903, 'tianxuan', '动态线程池',            'tianxuan.page.dtp.audit',        '治理审计日志',    '/dtp/audit',      FALSE, 22),
(911, 'tianxuan', 'Kubernetes 运行控制台', 'tianxuan.page.k8s.workloads',    '工作负载',        '/k8s/workloads',  TRUE,  30),
(912, 'tianxuan', 'Kubernetes 运行控制台', 'tianxuan.page.k8s.services',     '服务发现与端点',  '/k8s/services',   TRUE,  32),
(913, 'tianxuan', 'Kubernetes 运行控制台', 'tianxuan.page.k8s.pods',         'Pod 实例诊断',    '/k8s/pods',       TRUE,  34),
(914, 'tianxuan', 'Kubernetes 运行控制台', 'tianxuan.page.k8s.events',       '集群事件流',      '/k8s/events',     TRUE,  36),
(915, 'tianxuan', 'Kubernetes 运行控制台', 'tianxuan.page.k8s.configmaps',   'ConfigMap 字典',  '/k8s/configmaps', TRUE,  38),
(921, 'tianxuan', '动态配置与实例治理',    'tianxuan.page.config.items',     '动态配置列表',    '/configs',        FALSE, 50),
(922, 'tianxuan', '动态配置与实例治理',    'tianxuan.page.config.publishes', '配置发布任务',    '/publish-tasks',  FALSE, 52),
(923, 'tianxuan', '动态配置与实例治理',    'tianxuan.page.config.instances', '配置客户端实例',  '/instances',      FALSE, 54),
(924, 'tianxuan', '动态配置与实例治理',    'tianxuan.page.config.cache',     '缓存一致性巡检',  '/cache',          FALSE, 56),
(925, 'tianxuan', '动态配置与实例治理',    'tianxuan.page.config.oplogs',    '配置操作审计',    '/operation-logs', FALSE, 58)
ON CONFLICT DO NOTHING;

-- 5. 新增天璇细粒度动作资源
INSERT INTO tq_resource_action (id, menu_id, code, name) VALUES
(9111, 911, 'tianxuan:k8s:workload:restart', '滚动重启 Deployment / StatefulSet'),
(9112, 911, 'tianxuan:k8s:cronjob:trigger',  '从 CronJob 手动触发 Job'),
(9131, 913, 'tianxuan:k8s:pod:logs',         '查看与下载 Pod 容器日志'),
(9211, 921, 'tianxuan:config:write',         '新增 / 编辑 / 回滚动态配置'),
(9212, 921, 'tianxuan:config:publish',       '发布动态配置任务'),
(9241, 924, 'tianxuan:cache:rebuild',        '重建配置缓存')
ON CONFLICT DO NOTHING;

-- 6. 补齐 TIANSHU_ADMIN (role_id=4) 与 TIANXUAN_ADMIN (role_id=8) 角色菜单与动作授权
INSERT INTO tq_role_menu_grant (role_id, menu_id, data_scope, scope_targets) VALUES
(4, 507, 'ALL', '[]'), (4, 508, 'ALL', '[]'), (4, 509, 'ALL', '[]'), (4, 510, 'ALL', '[]'),
(4, 511, 'ALL', '[]'), (4, 512, 'ALL', '[]'), (4, 513, 'ALL', '[]'), (4, 514, 'ALL', '[]'),
(4, 515, 'ALL', '[]'), (4, 516, 'ALL', '[]'), (4, 517, 'ALL', '[]'), (4, 521, 'ALL', '[]'),
(4, 522, 'ALL', '[]'), (4, 523, 'ALL', '[]'), (4, 524, 'ALL', '[]'), (4, 525, 'ALL', '[]'),
(4, 526, 'ALL', '[]'),
(8, 901, 'ALL', '[]'), (8, 902, 'ALL', '[]'), (8, 903, 'ALL', '[]'),
(8, 921, 'ALL', '[]'), (8, 922, 'ALL', '[]'), (8, 923, 'ALL', '[]'),
(8, 924, 'ALL', '[]'), (8, 925, 'ALL', '[]')
ON CONFLICT DO NOTHING;

INSERT INTO tq_role_action_grant (role_id, action_id, data_scope, scope_targets) VALUES
(8, 9011, 'FOLLOW_PAGE', '[]'),
(8, 9012, 'FOLLOW_PAGE', '[]'),
(8, 9211, 'FOLLOW_PAGE', '[]'),
(8, 9212, 'FOLLOW_PAGE', '[]'),
(8, 9241, 'FOLLOW_PAGE', '[]')
ON CONFLICT DO NOTHING;

-- 7. 平滑迁移用户历史星标与最近访问中指向旧天枢运维/配置路径的记录到天璇（避免唯一键冲突）
DELETE FROM tq_user_page_star s
WHERE s.page_url IN (
    '/xingyuan/tianshu/configs',
    '/xingyuan/tianshu/publish-tasks',
    '/xingyuan/tianshu/instances',
    '/xingyuan/tianshu/cache',
    '/xingyuan/tianshu/operation-logs',
    '/xingyuan/tianshu/registry'
)
AND EXISTS (
    SELECT 1 FROM tq_user_page_star existing
    WHERE existing.tenant_id = s.tenant_id
      AND existing.user_id = s.user_id
      AND existing.page_url = CASE s.page_url
          WHEN '/xingyuan/tianshu/registry' THEN '/xingyuan/tianxuan/k8s/services'
          ELSE REPLACE(s.page_url, '/xingyuan/tianshu/', '/xingyuan/tianxuan/')
      END
);

UPDATE tq_user_page_star
SET app_code   = 'tianxuan',
    page_url   = CASE page_url
        WHEN '/xingyuan/tianshu/registry' THEN '/xingyuan/tianxuan/k8s/services'
        ELSE REPLACE(page_url, '/xingyuan/tianshu/', '/xingyuan/tianxuan/')
    END,
    group_label = CASE page_url
        WHEN '/xingyuan/tianshu/registry' THEN 'Kubernetes 运行控制台'
        ELSE '动态配置与实例治理'
    END
WHERE page_url IN (
    '/xingyuan/tianshu/configs',
    '/xingyuan/tianshu/publish-tasks',
    '/xingyuan/tianshu/instances',
    '/xingyuan/tianshu/cache',
    '/xingyuan/tianshu/operation-logs',
    '/xingyuan/tianshu/registry'
);

DELETE FROM tq_user_page_recent r
WHERE r.page_url IN (
    '/xingyuan/tianshu/configs',
    '/xingyuan/tianshu/publish-tasks',
    '/xingyuan/tianshu/instances',
    '/xingyuan/tianshu/cache',
    '/xingyuan/tianshu/operation-logs',
    '/xingyuan/tianshu/registry'
)
AND EXISTS (
    SELECT 1 FROM tq_user_page_recent existing
    WHERE existing.tenant_id = r.tenant_id
      AND existing.user_id = r.user_id
      AND existing.page_url = CASE r.page_url
          WHEN '/xingyuan/tianshu/registry' THEN '/xingyuan/tianxuan/k8s/services'
          ELSE REPLACE(r.page_url, '/xingyuan/tianshu/', '/xingyuan/tianxuan/')
      END
);

UPDATE tq_user_page_recent
SET app_code   = 'tianxuan',
    page_url   = CASE page_url
        WHEN '/xingyuan/tianshu/registry' THEN '/xingyuan/tianxuan/k8s/services'
        ELSE REPLACE(page_url, '/xingyuan/tianshu/', '/xingyuan/tianxuan/')
    END,
    group_label = CASE page_url
        WHEN '/xingyuan/tianshu/registry' THEN 'Kubernetes 运行控制台'
        ELSE '动态配置与实例治理'
    END
WHERE page_url IN (
    '/xingyuan/tianshu/configs',
    '/xingyuan/tianshu/publish-tasks',
    '/xingyuan/tianshu/instances',
    '/xingyuan/tianshu/cache',
    '/xingyuan/tianshu/operation-logs',
    '/xingyuan/tianshu/registry'
);
