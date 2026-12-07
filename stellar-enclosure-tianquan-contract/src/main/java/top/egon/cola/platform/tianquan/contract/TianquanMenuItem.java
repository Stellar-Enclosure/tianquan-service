package top.egon.cola.platform.tianquan.contract;

import java.util.List;

/**
 * Unified menu item contract returned in {@link TianquanMePermissionsResponse}.
 *
 * @param code    unique menu code
 * @param name    display name of the menu item
 * @param group   optional navigation group key
 * @param route   frontend route path
 * @param perm    optional required permission code guarding visibility
 * @param actions allowed action permission codes under this menu item
 */
public record TianquanMenuItem(
        String code,
        String name,
        String group,
        String route,
        String perm,
        List<String> actions
) {

    public TianquanMenuItem {
        code = required(code, "code");
        name = required(name, "name");
        group = optional(group);
        route = required(route, "route");
        perm = optional(perm);
        actions = actions == null
                ? List.of()
                : actions.stream()
                .map(action -> required(action, "actions"))
                .distinct()
                .toList();
    }

    private static String required(String value, String fieldName) {
        if (value == null || value.isBlank()) {
            throw new IllegalArgumentException(fieldName + " is required");
        }
        return value.trim();
    }

    private static String optional(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        return value.trim();
    }
}
