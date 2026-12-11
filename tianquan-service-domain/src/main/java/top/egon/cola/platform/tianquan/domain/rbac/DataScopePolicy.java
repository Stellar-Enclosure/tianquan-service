package top.egon.cola.platform.tianquan.domain.rbac;

import java.util.Map;
import java.util.Set;

/**
 * Pure domain policy enforcing {@code ButtonScope <= PageQueryScope} containment and field access rank.
 */
public final class DataScopePolicy {

    public static final Map<String, Set<String>> ALLOWED_CHILD_SCOPES = Map.of(
            "ALL", Set.of("ALL", "ORG_AND_SUB", "ORG", "DEPT_AND_SUB", "DEPT", "REGION", "CUSTOM", "SELF"),
            "ORG_AND_SUB", Set.of("ORG_AND_SUB", "ORG", "DEPT_AND_SUB", "DEPT", "SELF"),
            "ORG", Set.of("ORG", "DEPT_AND_SUB", "DEPT", "SELF"),
            "DEPT_AND_SUB", Set.of("DEPT_AND_SUB", "DEPT", "SELF"),
            "DEPT", Set.of("DEPT", "SELF"),
            "REGION", Set.of("REGION", "SELF"),
            "CUSTOM", Set.of("CUSTOM", "SELF"),
            "SELF", Set.of("SELF")
    );

    public static final Map<String, Integer> FIELD_ACCESS_RANK = Map.of(
            "HIDDEN", 0,
            "MASKED", 1,
            "READONLY", 2,
            "WRITABLE", 3
    );

    private DataScopePolicy() {}

    public static boolean isScopeWithin(String buttonScope, String pageScope) {
        if (buttonScope == null || "FOLLOW_PAGE".equals(buttonScope)) {
            return true;
        }
        return ALLOWED_CHILD_SCOPES.getOrDefault(pageScope, Set.of("SELF")).contains(buttonScope);
    }

    public static int fieldRank(String accessLevel) {
        return FIELD_ACCESS_RANK.getOrDefault(accessLevel, 0);
    }
}
