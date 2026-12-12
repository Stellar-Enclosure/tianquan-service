package top.egon.cola.platform.tianquan.facade;

import java.util.List;
import java.util.Map;

public record MePermissionsView(
        long tenantId,
        String tenantCode,
        boolean superAdmin,
        Long userId,
        Long staffId,
        String username,
        String realName,
        String lastLoginAt,
        List<String> subscribedApps,
        List<Map<String, Object>> subscribedAppCatalog,
        List<String> roleCodes,
        List<String> roleNames,
        List<String> pageCodes,
        List<String> actionCodes,
        List<Map<String, Object>> menus
) {}
