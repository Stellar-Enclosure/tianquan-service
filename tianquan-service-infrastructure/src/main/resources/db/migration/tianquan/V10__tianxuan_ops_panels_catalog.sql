-- V10: 天璇（Tianxuan）新增「运维面板汇总」菜单目录（仅平台超管 / control 运维可见，内嵌现网全套基础设施与观测面板）

INSERT INTO tq_resource_menu (id, app_code, group_name, code, name, route, super_only, sort_order) VALUES
(931, 'tianxuan', '运维面板汇总', 'tianxuan.page.ops.pve',          'PVE 虚拟化控制台',   '/ops/pve',          TRUE, 11),
(932, 'tianxuan', '运维面板汇总', 'tianxuan.page.ops.ceph',         'Ceph 存储控制台',    '/ops/ceph',         TRUE, 12),
(933, 'tianxuan', '运维面板汇总', 'tianxuan.page.ops.rancher',      'Rancher 集群管理',   '/ops/rancher',      TRUE, 13),
(934, 'tianxuan', '运维面板汇总', 'tianxuan.page.ops.headlamp',     'Headlamp K8s 面板',  '/ops/headlamp',     TRUE, 14),
(935, 'tianxuan', '运维面板汇总', 'tianxuan.page.ops.hubble',       'Hubble 网络观测',    '/ops/hubble',       TRUE, 15),
(936, 'tianxuan', '运维面板汇总', 'tianxuan.page.ops.grafana',      'Grafana 可观测大盘', '/ops/grafana',      TRUE, 16),
(937, 'tianxuan', '运维面板汇总', 'tianxuan.page.ops.prometheus',   'Prometheus 指标查询','/ops/prometheus',   TRUE, 17),
(938, 'tianxuan', '运维面板汇总', 'tianxuan.page.ops.alertmanager', 'Alertmanager 告警',  '/ops/alertmanager', TRUE, 18),
(939, 'tianxuan', '运维面板汇总', 'tianxuan.page.ops.argocd',       'Argo CD 持续交付',   '/ops/argocd',       TRUE, 19),
(940, 'tianxuan', '运维面板汇总', 'tianxuan.page.ops.gitlab',       'GitLab 代码与 CI',   '/ops/gitlab',       TRUE, 20),
(941, 'tianxuan', '运维面板汇总', 'tianxuan.page.ops.harbor',       'Harbor 镜像仓库',    '/ops/harbor',       TRUE, 21),
(942, 'tianxuan', '运维面板汇总', 'tianxuan.page.ops.nexus',        'Nexus 制品仓库',     '/ops/nexus',        TRUE, 22),
(943, 'tianxuan', '运维面板汇总', 'tianxuan.page.ops.rabbitmq',     'RabbitMQ 消息队列',  '/ops/rabbitmq',     TRUE, 23),
(944, 'tianxuan', '运维面板汇总', 'tianxuan.page.ops.redis',        'Redis Insight 面板', '/ops/redis',        TRUE, 24)
ON CONFLICT DO NOTHING;
