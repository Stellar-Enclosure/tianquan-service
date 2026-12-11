# tianquan-service

星垣平台统一身份认证与 RBAC3 权限治理后端服务（**Stellar-Enclosure COLA-Web 7 模块架构**）。

## 模块结构（COLA-Web）

- `tianquan-service-common`：统一响应壳 `TianquanApiResponse` 与业务异常 `TianquanBizException`。
- `tianquan-service-facade`：对外契约与上下文视图（`ActorContext`、`MePermissionsView`）。
- `tianquan-service-domain`：纯领域策略与 Gateway 端口（`DataScopePolicy`、`RolePolicy`、`DirectoryPolicy`、`JwksKeyGenerator` 及 5 个 `*Gateway` 接口）。
- `tianquan-service-application`：事务型应用服务编排（`AuthApplicationService`、`DirectoryApplicationService`、`RbacApplicationService`、`OAuthSecurityApplicationService`、`OperationLogApplicationService`）。
- `tianquan-service-infrastructure`：Flyway 单文件建表与预制初始化、PostgreSQL 原生 `JSON` 支撑与 JDBC Gateway 实现。
- `tianquan-service-adapter`：无状态 Bearer 会话安全过滤链与 REST 控制器（`/api/v1/tianquan/**`、`/.well-known/jwks.json`、`/.well-known/openid-configuration`）。
- `tianquan-service-starter`：Spring Boot 启动入口、配置与端到端集成测试。

## 数据库自动初始化

全量 DDL 与初始预制数据收敛在唯一 SQL 文件中：
- `tianquan-service-infrastructure/src/main/resources/db/migration/tianquan/V1__init_tianquan.sql`

服务启动时由 `TianquanFlywayConfiguration` 自动执行（`tianquan.flyway.enabled=true`），自动创建 27 张 `tq_*` 表并预制 `control`/`test1`/`test2` 租户、9 大应用与 24 个页面资源目录、12 个预制角色与 RBAC3 继承/互斥关系、组织/区划/岗位/用户/职员、OAuth2 客户端/资源服务器及签名密钥。

## 构建与测试

```bash
./mvnw -Pmg-nexus clean test package
```
