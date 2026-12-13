-- V7: 瑶光（Yaoguang）知识管理/检索问答/任务治理 6 菜单重构、细粒度按钮权限与 RBAC3 授权初始化

-- 1. 升级原 701 菜单为「知识管理 / 知识库工作区」
UPDATE tq_resource_menu
SET group_name = '知识管理',
    name       = '知识库工作区',
    route      = '/knowledge',
    sort_order = 10,
    update_time = CURRENT_TIMESTAMP
WHERE id = 701;

-- 2. 新增瑶光其余 5 个一级业务菜单（共 3 组 6 菜单，全部支持天权 RBAC3 数据范围配置）
INSERT INTO tq_resource_menu (id, app_code, group_name, code, name, route, super_only, sort_order) VALUES
(702, 'yaoguang', '知识管理',   'yaoguang.page.categories', '知识分类字典',   '/categories', FALSE, 20),
(703, 'yaoguang', '知识管理',   'yaoguang.page.wiki',       'Wiki 与知识图谱','/wiki',       FALSE, 30),
(704, 'yaoguang', '检索与问答', 'yaoguang.page.assistant',  '知识问答助手',   '/assistant',  FALSE, 40),
(705, 'yaoguang', '检索与问答', 'yaoguang.page.retrieval',  '召回与权限测试', '/retrieval',  FALSE, 50),
(706, 'yaoguang', '运行治理',   'yaoguang.page.jobs',       '索引任务监控',   '/jobs',       FALSE, 60)
ON CONFLICT DO NOTHING;

-- 3. 新增瑶光细粒度操作按钮资源（保留既有 7011/7012 兼容）
INSERT INTO tq_resource_action (id, menu_id, code, name) VALUES
(7013, 701, 'yaoguang:kb:create',       '新建知识库'),
(7014, 701, 'yaoguang:kb:manage',       '管理知识库设置与成员'),
(7015, 701, 'yaoguang:folder:write',    '管理树状分组目录'),
(7016, 701, 'yaoguang:acl:manage',      '配置知识库/目录/文档数据权限'),
(7017, 701, 'yaoguang:doc:upload',      '上传知识文件'),
(7018, 701, 'yaoguang:doc:write_text',  '在线填写 / 编辑知识文本'),
(7019, 701, 'yaoguang:doc:delete',      '删除知识条目'),
(7021, 702, 'yaoguang:category:write',  '维护知识分类字典'),
(7031, 703, 'yaoguang:wiki:write',      '编写 / 生成 Wiki 页面'),
(7032, 703, 'yaoguang:wiki:publish',    '发布 / 下线 Wiki 页面'),
(7041, 704, 'yaoguang:rag:ask',         '发起知识问答'),
(7051, 705, 'yaoguang:rag:retrieve',    '执行召回与权限调试'),
(7061, 706, 'yaoguang:job:retry',       '重试索引与生成任务')
ON CONFLICT DO NOTHING;

-- 4. 授予 YAOGUANG_ADMIN (role_id=6) 全部瑶光菜单与动作权限（作为租户开通瑶光后的权限天花板）
INSERT INTO tq_role_menu_grant (role_id, menu_id, data_scope, scope_targets) VALUES
(6, 702, 'ALL', '[]'),
(6, 703, 'ALL', '[]'),
(6, 704, 'ALL', '[]'),
(6, 705, 'ALL', '[]'),
(6, 706, 'ALL', '[]')
ON CONFLICT DO NOTHING;

INSERT INTO tq_role_action_grant (role_id, action_id, data_scope, scope_targets) VALUES
(6, 7013, 'FOLLOW_PAGE', '[]'),
(6, 7014, 'FOLLOW_PAGE', '[]'),
(6, 7015, 'FOLLOW_PAGE', '[]'),
(6, 7016, 'FOLLOW_PAGE', '[]'),
(6, 7017, 'FOLLOW_PAGE', '[]'),
(6, 7018, 'FOLLOW_PAGE', '[]'),
(6, 7019, 'FOLLOW_PAGE', '[]'),
(6, 7021, 'FOLLOW_PAGE', '[]'),
(6, 7031, 'FOLLOW_PAGE', '[]'),
(6, 7032, 'FOLLOW_PAGE', '[]'),
(6, 7041, 'FOLLOW_PAGE', '[]'),
(6, 7051, 'FOLLOW_PAGE', '[]'),
(6, 7061, 'FOLLOW_PAGE', '[]')
ON CONFLICT DO NOTHING;
