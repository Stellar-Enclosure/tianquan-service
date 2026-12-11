package top.egon.cola.platform.tianquan.server.web;

import top.egon.cola.platform.tianquan.contract.TianquanMenuItem;

import java.util.List;

/**
 * Provides navigation menu catalog definitions for a given application code.
 */
@FunctionalInterface
public interface TianquanMenuCatalogProvider {

    List<TianquanMenuItem> menusForApp(String appCode);

    /** Default built-in Tianquan unified IAM navigation catalog aligned with prototype & V1__init_tianquan.sql. */
    static TianquanMenuCatalogProvider defaultCatalog() {
        List<TianquanMenuItem> builtin = List.of(
                // 目录
                new TianquanMenuItem("tianquan.page.tenants", "租户管理", "目录", "/iam/tenants", "tianquan.page.tenants",
                        List.of("tenant:create", "tenant:edit", "tenant:apps")),
                new TianquanMenuItem("tianquan.page.regions", "监管区划", "目录", "/iam/regions", "tianquan.page.regions",
                        List.of("region:create", "region:edit", "region:delete", "region:level")),
                new TianquanMenuItem("tianquan.page.orgs", "组织管理", "目录", "/iam/organizations", "tianquan.page.orgs",
                        List.of("org:create", "org:edit", "org:delete")),
                new TianquanMenuItem("tianquan.page.depts", "部门管理", "目录", "/iam/departments", "tianquan.page.depts",
                        List.of("dept:create", "dept:edit", "dept:delete")),
                new TianquanMenuItem("tianquan.page.positions", "岗位管理", "目录", "/iam/positions", "tianquan.page.positions",
                        List.of("position:create", "position:edit", "position:delete")),
                new TianquanMenuItem("tianquan.page.staffs", "职员管理", "目录", "/iam/staffs", "tianquan.page.staffs",
                        List.of("staff:create", "staff:edit", "staff:role:assign", "staff:archive", "staff:empno:rule")),
                new TianquanMenuItem("tianquan.page.users", "用户管理", "目录", "/iam/users", "tianquan.page.users",
                        List.of("user:create", "user:edit", "user:status")),
                // 授权（角色与权限 + 资源目录）
                new TianquanMenuItem("tianquan.page.roles", "角色与权限", "授权", "/iam/roles", "tianquan.page.roles",
                        List.of("role:write", "role:grant")),
                new TianquanMenuItem("tianquan.page.catalog", "资源目录", "授权", "/iam/catalog/apps", "tianquan.page.catalog",
                        List.of("catalog:write")),
                // 身份与安全（原授柄 OAuth2 能力合入天权）
                new TianquanMenuItem("tianquan.page.oauth.clients", "OAuth 客户端", "身份与安全", "/iam/oauth/clients", "tianquan.page.oauth.clients",
                        List.of("oauth:client:create", "oauth:client:grant", "oauth:client:rotate", "oauth:client:status")),
                new TianquanMenuItem("tianquan.page.oauth.servers", "资源服务器", "身份与安全", "/iam/oauth/resource-servers", "tianquan.page.oauth.servers",
                        List.of("oauth:rs:write")),
                new TianquanMenuItem("tianquan.page.security.sessions", "登录设备与会话", "身份与安全", "/iam/security/sessions", "tianquan.page.security.sessions",
                        List.of("security:session:revoke")),
                new TianquanMenuItem("tianquan.page.security.keys", "签名密钥", "身份与安全", "/iam/security/keys", "tianquan.page.security.keys",
                        List.of("security:jwks:rotate", "security:jwks:revoke")),
                // 日志
                new TianquanMenuItem("tianquan.page.oplogs", "操作日志", "日志", "/iam/operation-logs", "tianquan.page.oplogs",
                        List.of("oplog:export"))
        );
        return appCode -> builtin;
    }
}
