-- V11: 天璇（Tianxuan）新增「系统运行日志」统一日志中心菜单目录（仅平台超管 / control 运维可见，接入 Grafana Loki 全栈运行日志）

INSERT INTO tq_resource_menu (id, app_code, group_name, code, name, route, super_only, sort_order) VALUES
(945, 'tianxuan', '运行治理', 'tianxuan.page.logs', '系统运行日志', '/logs', TRUE, 10)
ON CONFLICT DO NOTHING;
