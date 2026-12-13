-- V9: Revoke V1 placeholder signing key (missing RSA n/e) and seed confidential M2M service clients for client_credentials JWT issuance.

UPDATE tq_signing_key
SET key_status = 'REVOKED'
WHERE id = 1
  AND kid = 'stellar-rs256-202612';

UPDATE tq_oauth_resource_server
SET scopes = 'process:read, process:write, tianji:process:read, tianji:process:observe, tianji:process:publish, tianji:agent:read, tianji:agent:write'
WHERE code = 'tianji';

INSERT INTO tq_oauth_client (id, tenant_id, client_id, name, client_type, secret_hash, secret_version, grant_types, redirect_uris, scopes, access_token_ttl, status) VALUES
(11, 0, 'tianshu-service-m2m',  '天枢后端服务客户端',   'CONFIDENTIAL_M2M', '', 1, '["client_credentials"]', '', 'iam:read config:read config:write registry:read', '1800s', 'ACTIVE'),
(12, 0, 'yuheng-admin-m2m',     '玉衡管理端服务客户端', 'CONFIDENTIAL_M2M', '', 1, '["client_credentials"]', '', 'iam:read config:read registry:read gateway:read gateway:write', '1800s', 'ACTIVE'),
(13, 0, 'yaoguang-service-m2m', '瑶光后端服务客户端',   'CONFIDENTIAL_M2M', '', 1, '["client_credentials"]', '', 'iam:read config:read gateway:read llm:read knowledge:read knowledge:write', '1800s', 'ACTIVE'),
(14, 0, 'tianji-agent-m2m',     '天机 Agent 服务客户端','CONFIDENTIAL_M2M', '', 1, '["client_credentials"]', '', 'iam:read config:read gateway:read llm:read mcp:read knowledge:read tianji:process:read tianji:process:observe', '1800s', 'ACTIVE'),
(15, 0, 'tianji-process-m2m',   '天机流程服务客户端',   'CONFIDENTIAL_M2M', '', 1, '["client_credentials"]', '', 'iam:read config:read tianji:agent:read tianji:agent:write tianji:process:read tianji:process:observe', '1800s', 'ACTIVE'),
(16, 0, 'tianxuan-service-m2m', '天璇后端服务客户端',   'CONFIDENTIAL_M2M', '', 1, '["client_credentials"]', '', 'iam:read config:read dtp:read dtp:tune', '1800s', 'ACTIVE')
ON CONFLICT DO NOTHING;

INSERT INTO tq_oauth_client_grant (id, oauth_client_id, resource_server_code, scopes) VALUES
(101, 11, 'tianquan', '["iam:read"]'),
(102, 11, 'tianshu',  '["config:read","config:write","registry:read"]'),
(103, 12, 'tianquan', '["iam:read"]'),
(104, 12, 'tianshu',  '["config:read","registry:read"]'),
(105, 12, 'yuheng',   '["gateway:read","gateway:write"]'),
(106, 13, 'tianquan', '["iam:read"]'),
(107, 13, 'tianshu',  '["config:read"]'),
(108, 13, 'yuheng',   '["gateway:read"]'),
(109, 13, 'yaoguang', '["knowledge:read","knowledge:write"]'),
(110, 14, 'tianquan', '["iam:read"]'),
(111, 14, 'tianshu',  '["config:read"]'),
(112, 14, 'yuheng',   '["gateway:read"]'),
(113, 14, 'yaoguang', '["knowledge:read"]'),
(114, 14, 'tianji',   '["tianji:process:read","tianji:process:observe"]'),
(115, 15, 'tianquan', '["iam:read"]'),
(116, 15, 'tianshu',  '["config:read"]'),
(117, 15, 'tianji',   '["tianji:agent:read","tianji:agent:write","tianji:process:read","tianji:process:observe"]'),
(118, 16, 'tianquan', '["iam:read"]'),
(119, 16, 'tianshu',  '["config:read"]'),
(120, 16, 'tianxuan', '["dtp:read","dtp:tune"]')
ON CONFLICT DO NOTHING;
