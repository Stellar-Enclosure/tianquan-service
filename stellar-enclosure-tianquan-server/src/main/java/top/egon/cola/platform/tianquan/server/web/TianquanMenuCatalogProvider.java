package top.egon.cola.platform.tianquan.server.web;

import top.egon.cola.platform.tianquan.contract.TianquanMenuItem;

import java.util.List;

/**
 * Provides navigation menu catalog definitions for a given application code.
 */
@FunctionalInterface
public interface TianquanMenuCatalogProvider {

    List<TianquanMenuItem> menusForApp(String appCode);

    /** Default built-in Tianquan IAM navigation catalog. */
    static TianquanMenuCatalogProvider defaultCatalog() {
        List<TianquanMenuItem> builtin = List.of(
                new TianquanMenuItem(
                        "tianquan-users",
                        "Users",
                        "iam",
                        "/tianquan/users",
                        "tianquan:user:read",
                        List.of("tianquan:user:create", "tianquan:user:update", "tianquan:user:disable")
                ),
                new TianquanMenuItem(
                        "tianquan-roles",
                        "Roles",
                        "iam",
                        "/tianquan/roles",
                        "tianquan:role:read",
                        List.of("tianquan:role:create", "tianquan:role:update", "tianquan:role:grant")
                ),
                new TianquanMenuItem(
                        "tianquan-clients",
                        "OAuth Clients",
                        "identity",
                        "/tianquan/clients",
                        "tianquan:client:read",
                        List.of("tianquan:client:create", "tianquan:client:update")
                ),
                new TianquanMenuItem(
                        "tianquan-audit",
                        "Audit Logs",
                        "security",
                        "/tianquan/audit",
                        "tianquan:audit:read",
                        List.of("tianquan:audit:export")
                )
        );
        return appCode -> builtin;
    }
}
