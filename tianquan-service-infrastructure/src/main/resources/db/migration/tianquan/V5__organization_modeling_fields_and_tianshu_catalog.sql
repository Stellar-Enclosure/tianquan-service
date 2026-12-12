-- V5: 扩展天权组织表 tq_org 全量 6 分组建模字段，并在资源目录中将 6 项「企业建模基础资料」注册到天枢 (tianshu)
-- 天权自身菜单结构保持不变（组织与用户 / 授权 / 身份与安全 / 企业公告）

-- ============================================================================
-- 1. 扩展组织表 tq_org（覆盖基本信息、核算组织、国家/币别、职能类型、区域地理、工商税务 6 大分组）
-- ============================================================================
ALTER TABLE tq_org ADD COLUMN IF NOT EXISTS short_name          VARCHAR(64)  NOT NULL DEFAULT '';
ALTER TABLE tq_org ADD COLUMN IF NOT EXISTS org_form            VARCHAR(32)  NOT NULL DEFAULT 'COMPANY';
ALTER TABLE tq_org ADD COLUMN IF NOT EXISTS description         TEXT         NOT NULL DEFAULT '';
ALTER TABLE tq_org ADD COLUMN IF NOT EXISTS is_accounting_org   BOOLEAN      NOT NULL DEFAULT FALSE;
ALTER TABLE tq_org ADD COLUMN IF NOT EXISTS accounting_org_type VARCHAR(32)  NOT NULL DEFAULT '';
ALTER TABLE tq_org ADD COLUMN IF NOT EXISTS country_code        VARCHAR(16)  NOT NULL DEFAULT 'CN';
ALTER TABLE tq_org ADD COLUMN IF NOT EXISTS currency_code       VARCHAR(16)  NOT NULL DEFAULT 'CNY';
ALTER TABLE tq_org ADD COLUMN IF NOT EXISTS function_type_codes JSON         NOT NULL DEFAULT '[]';
ALTER TABLE tq_org ADD COLUMN IF NOT EXISTS admin_region_id     BIGINT;
ALTER TABLE tq_org ADD COLUMN IF NOT EXISTS admin_region_path   JSON         NOT NULL DEFAULT '[]';
ALTER TABLE tq_org ADD COLUMN IF NOT EXISTS postal_code         VARCHAR(32)  NOT NULL DEFAULT '';
ALTER TABLE tq_org ADD COLUMN IF NOT EXISTS fax                 VARCHAR(64)  NOT NULL DEFAULT '';
ALTER TABLE tq_org ADD COLUMN IF NOT EXISTS email               VARCHAR(128) NOT NULL DEFAULT '';
ALTER TABLE tq_org ADD COLUMN IF NOT EXISTS id_type_code        VARCHAR(64)  NOT NULL DEFAULT '';
ALTER TABLE tq_org ADD COLUMN IF NOT EXISTS registration_no     VARCHAR(128) NOT NULL DEFAULT '';
ALTER TABLE tq_org ADD COLUMN IF NOT EXISTS branch_code         VARCHAR(64)  NOT NULL DEFAULT '';
ALTER TABLE tq_org ADD COLUMN IF NOT EXISTS duns_code           VARCHAR(32)  NOT NULL DEFAULT '';
ALTER TABLE tq_org ADD COLUMN IF NOT EXISTS company_name        VARCHAR(200) NOT NULL DEFAULT '';
ALTER TABLE tq_org ADD COLUMN IF NOT EXISTS company_type        VARCHAR(64)  NOT NULL DEFAULT '';
ALTER TABLE tq_org ADD COLUMN IF NOT EXISTS registered_address  VARCHAR(255) NOT NULL DEFAULT '';
ALTER TABLE tq_org ADD COLUMN IF NOT EXISTS established_date    VARCHAR(32)  NOT NULL DEFAULT '';
ALTER TABLE tq_org ADD COLUMN IF NOT EXISTS business_term_end   VARCHAR(32)  NOT NULL DEFAULT '';
ALTER TABLE tq_org ADD COLUMN IF NOT EXISTS industry_code       VARCHAR(64)  NOT NULL DEFAULT '';
ALTER TABLE tq_org ADD COLUMN IF NOT EXISTS business_scope      TEXT         NOT NULL DEFAULT '';
ALTER TABLE tq_org ADD COLUMN IF NOT EXISTS taxpayer_id         VARCHAR(128) NOT NULL DEFAULT '';
ALTER TABLE tq_org ADD COLUMN IF NOT EXISTS company_phone       VARCHAR(64)  NOT NULL DEFAULT '';
ALTER TABLE tq_org ADD COLUMN IF NOT EXISTS bank_name           VARCHAR(128) NOT NULL DEFAULT '';
ALTER TABLE tq_org ADD COLUMN IF NOT EXISTS bank_account        VARCHAR(128) NOT NULL DEFAULT '';
ALTER TABLE tq_org ADD COLUMN IF NOT EXISTS taxpayer_type       VARCHAR(64)  NOT NULL DEFAULT '';

-- 回填存量组织的兼容字段
UPDATE tq_org SET registration_no = credit_code WHERE registration_no = '' AND credit_code <> '';
UPDATE tq_org SET taxpayer_id = credit_code WHERE taxpayer_id = '' AND credit_code <> '';
UPDATE tq_org SET id_type_code = 'CN_USCC' WHERE id_type_code = '' AND credit_code <> '';
UPDATE tq_org SET company_name = name WHERE company_name = '';
UPDATE tq_org SET registered_address = address WHERE registered_address = '' AND address <> '';

-- ============================================================================
-- 2. 补齐组织管理扩展字段到天权资源目录 (menu_id = 103)
-- ============================================================================
INSERT INTO tq_resource_field (id, menu_id, field_key, name, sensitive, default_access) VALUES
(10310, 103, 'org.shortName',         '组织简称',       FALSE, 'WRITABLE'),
(10311, 103, 'org.orgForm',           '组织形态',       FALSE, 'WRITABLE'),
(10312, 103, 'org.isAccountingOrg',   '是否核算组织',   FALSE, 'WRITABLE'),
(10313, 103, 'org.accountingOrgType', '核算组织类型',   FALSE, 'WRITABLE'),
(10314, 103, 'org.countryCode',       '国家/地区',      FALSE, 'WRITABLE'),
(10315, 103, 'org.currencyCode',      '本位币种',       FALSE, 'WRITABLE'),
(10316, 103, 'org.functionTypeCodes', '职能类型',       FALSE, 'WRITABLE'),
(10317, 103, 'org.adminRegionId',     '行政区划',       FALSE, 'WRITABLE'),
(10318, 103, 'org.idTypeCode',        '标识类型',       FALSE, 'WRITABLE'),
(10319, 103, 'org.registrationNo',    '注册标识号',     FALSE, 'WRITABLE'),
(10320, 103, 'org.dunsCode',          '邓白氏编码',     FALSE, 'WRITABLE'),
(10321, 103, 'org.industryCode',      '所属行业',       FALSE, 'WRITABLE'),
(10322, 103, 'org.taxpayerId',        '纳税识别号',     TRUE,  'MASKED'),
(10323, 103, 'org.bankAccount',       '银行账户',       TRUE,  'MASKED'),
(10324, 103, 'org.taxpayerType',      '纳税人类型',     FALSE, 'WRITABLE')
ON CONFLICT DO NOTHING;

-- ============================================================================
-- 3. 在资源目录中向天枢 (tianshu) 注册「企业建模基础资料」6 个页面、按钮与字段
-- ============================================================================
INSERT INTO tq_resource_menu (id, app_code, group_name, code, name, route, super_only, sort_order) VALUES
(521, 'tianshu', '企业建模基础资料', 'tianshu.page.modeling.currencies',    '币种管理',       '/modeling/currencies',     FALSE, 110),
(522, 'tianshu', '企业建模基础资料', 'tianshu.page.modeling.exchangeRates', '汇率管理',       '/modeling/exchange-rates', FALSE, 112),
(523, 'tianshu', '企业建模基础资料', 'tianshu.page.modeling.functionTypes', '职能类型',       '/modeling/function-types', FALSE, 114),
(524, 'tianshu', '企业建模基础资料', 'tianshu.page.modeling.adminRegions',  '行政区划',       '/modeling/admin-regions',  FALSE, 116),
(525, 'tianshu', '企业建模基础资料', 'tianshu.page.modeling.taxIdTypes',    '注册与纳税标识', '/modeling/tax-id-types',   FALSE, 118),
(526, 'tianshu', '企业建模基础资料', 'tianshu.page.modeling.industries',    '行业分类',       '/modeling/industries',     FALSE, 120)
ON CONFLICT DO NOTHING;

INSERT INTO tq_resource_action (id, menu_id, code, name) VALUES
(5211, 521, 'tianshu:currency:create',      '新增币种'),
(5212, 521, 'tianshu:currency:edit',        '编辑币种'),
(5213, 521, 'tianshu:currency:delete',      '删除币种'),
(5214, 521, 'tianshu:currency:sync',        '从平台基准同步'),
(5221, 522, 'tianshu:exchangeRate:create',  '新增汇率'),
(5222, 522, 'tianshu:exchangeRate:edit',    '编辑汇率'),
(5223, 522, 'tianshu:exchangeRate:delete',  '删除汇率'),
(5224, 522, 'tianshu:exchangeRate:sync',    '从平台基准同步'),
(5231, 523, 'tianshu:functionType:create',  '新增职能类型'),
(5232, 523, 'tianshu:functionType:edit',    '编辑职能类型'),
(5233, 523, 'tianshu:functionType:delete',  '删除职能类型'),
(5234, 523, 'tianshu:functionType:sync',    '从平台基准同步'),
(5241, 524, 'tianshu:adminRegion:create',   '新增行政区划'),
(5242, 524, 'tianshu:adminRegion:edit',     '编辑行政区划'),
(5243, 524, 'tianshu:adminRegion:delete',   '删除行政区划'),
(5244, 524, 'tianshu:adminRegion:sync',     '从平台基准同步'),
(5251, 525, 'tianshu:taxIdType:create',     '新增注册与纳税标识'),
(5252, 525, 'tianshu:taxIdType:edit',       '编辑注册与纳税标识'),
(5253, 525, 'tianshu:taxIdType:delete',     '删除注册与纳税标识'),
(5254, 525, 'tianshu:taxIdType:sync',       '从平台基准同步'),
(5261, 526, 'tianshu:industry:create',      '新增行业分类'),
(5262, 526, 'tianshu:industry:edit',        '编辑行业分类'),
(5263, 526, 'tianshu:industry:delete',      '删除行业分类'),
(5264, 526, 'tianshu:industry:sync',        '从平台基准同步')
ON CONFLICT DO NOTHING;

INSERT INTO tq_resource_field (id, menu_id, field_key, name, sensitive, default_access) VALUES
(52101, 521, 'currency.code',                '币种编码',       FALSE, 'WRITABLE'),
(52102, 521, 'currency.name',                '币种名称',       FALSE, 'WRITABLE'),
(52103, 521, 'currency.symbol',              '货币符号',       FALSE, 'WRITABLE'),
(52104, 521, 'currency.decimalPlaces',       '小数精度',       FALSE, 'WRITABLE'),
(52201, 522, 'exchangeRate.countryCode',     '适用国家/地区',  FALSE, 'WRITABLE'),
(52202, 522, 'exchangeRate.rateType',        '汇率类型',       FALSE, 'WRITABLE'),
(52203, 522, 'exchangeRate.sourceCurrency',  '源币种',         FALSE, 'WRITABLE'),
(52204, 522, 'exchangeRate.targetCurrency',  '目标币种',       FALSE, 'WRITABLE'),
(52205, 522, 'exchangeRate.rate',            '汇率值',         FALSE, 'WRITABLE'),
(52301, 523, 'functionType.countryCode',     '适用国家/地区',  FALSE, 'WRITABLE'),
(52302, 523, 'functionType.code',            '职能编码',       FALSE, 'WRITABLE'),
(52303, 523, 'functionType.name',            '职能名称',       FALSE, 'WRITABLE'),
(52401, 524, 'adminRegion.countryCode',      '国家/地区',      FALSE, 'WRITABLE'),
(52402, 524, 'adminRegion.code',             '区划编码',       FALSE, 'WRITABLE'),
(52403, 524, 'adminRegion.name',             '区划名称',       FALSE, 'WRITABLE'),
(52404, 524, 'adminRegion.levelNo',          '区划层级',       FALSE, 'WRITABLE'),
(52501, 525, 'taxIdType.countryCode',        '国家/地区',      FALSE, 'WRITABLE'),
(52502, 525, 'taxIdType.code',               '标识编码',       FALSE, 'WRITABLE'),
(52503, 525, 'taxIdType.name',               '标识名称',       FALSE, 'WRITABLE'),
(52504, 525, 'taxIdType.idCategory',         '标识类别',       FALSE, 'WRITABLE'),
(52601, 526, 'industry.countryCode',         '国家/地区',      FALSE, 'WRITABLE'),
(52602, 526, 'industry.standardName',        '分类标准',       FALSE, 'WRITABLE'),
(52603, 526, 'industry.code',                '行业编码',       FALSE, 'WRITABLE'),
(52604, 526, 'industry.name',                '行业名称',       FALSE, 'WRITABLE')
ON CONFLICT DO NOTHING;

-- 授予天枢应用管理员 (role_id = 4)，SYSTEM_SUPER_ADMIN (1) 通过 RBAC3 角色继承自动获得
INSERT INTO tq_role_menu_grant (role_id, menu_id, data_scope, scope_targets) VALUES
(4, 521, 'ALL', '[]'), (4, 522, 'ALL', '[]'), (4, 523, 'ALL', '[]'),
(4, 524, 'ALL', '[]'), (4, 525, 'ALL', '[]'), (4, 526, 'ALL', '[]')
ON CONFLICT DO NOTHING;

INSERT INTO tq_role_action_grant (role_id, action_id, data_scope, scope_targets) VALUES
(4, 5211, 'FOLLOW_PAGE', '[]'), (4, 5212, 'FOLLOW_PAGE', '[]'), (4, 5213, 'FOLLOW_PAGE', '[]'), (4, 5214, 'FOLLOW_PAGE', '[]'),
(4, 5221, 'FOLLOW_PAGE', '[]'), (4, 5222, 'FOLLOW_PAGE', '[]'), (4, 5223, 'FOLLOW_PAGE', '[]'), (4, 5224, 'FOLLOW_PAGE', '[]'),
(4, 5231, 'FOLLOW_PAGE', '[]'), (4, 5232, 'FOLLOW_PAGE', '[]'), (4, 5233, 'FOLLOW_PAGE', '[]'), (4, 5234, 'FOLLOW_PAGE', '[]'),
(4, 5241, 'FOLLOW_PAGE', '[]'), (4, 5242, 'FOLLOW_PAGE', '[]'), (4, 5243, 'FOLLOW_PAGE', '[]'), (4, 5244, 'FOLLOW_PAGE', '[]'),
(4, 5251, 'FOLLOW_PAGE', '[]'), (4, 5252, 'FOLLOW_PAGE', '[]'), (4, 5253, 'FOLLOW_PAGE', '[]'), (4, 5254, 'FOLLOW_PAGE', '[]'),
(4, 5261, 'FOLLOW_PAGE', '[]'), (4, 5262, 'FOLLOW_PAGE', '[]'), (4, 5263, 'FOLLOW_PAGE', '[]'), (4, 5264, 'FOLLOW_PAGE', '[]')
ON CONFLICT DO NOTHING;
