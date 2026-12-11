package top.egon.cola.platform.tianquan.facade;

import top.egon.cola.platform.tianquan.common.TianquanBizException;

public record ActorContext(
        long tenantId,
        String tenantCode,
        boolean superAdmin,
        Long userId,
        Long staffId,
        Long orgId,
        String username
) {
    public void requireSuperAdmin() {
        if (!superAdmin) {
            throw TianquanBizException.forbidden("仅平台系统管理员可执行此操作");
        }
    }
}
