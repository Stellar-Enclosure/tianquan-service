package top.egon.cola.platform.tianquan.auth.starter.datascope;

import top.egon.cola.component.common.mybatis.datascope.EgonColaCompiledDataScope;
import top.egon.cola.component.common.mybatis.datascope.EgonColaDataScopeContext;

import java.util.Set;

/**
 * Optional runtime bridge syncing {@link TianquanDataScopeContext} with the MP-SDJ
 * {@link EgonColaDataScopeContext} used by {@code EgonColaDataScopeInnerInterceptor}.
 * Loaded lazily only when {@code EgonColaDataScopeContext} is present on the classpath.
 */
final class EgonColaMybatisDataScopeBridge {

    private EgonColaMybatisDataScopeBridge() {
    }

    static AutoCloseable openScope(
            Long actorOrgId,
            Long actorDeptId,
            TianquanCompiledScopeVO queryScope,
            TianquanCompiledScopeVO actionScope,
            Set<String> selfUserIds
    ) {
        EgonColaCompiledDataScope mpQuery = toMpScope(queryScope, selfUserIds);
        EgonColaCompiledDataScope mpAction = toMpScope(actionScope, selfUserIds);
        Long effOrg = actorOrgId == null ? 0L : actorOrgId;
        Long effDept = actorDeptId == null ? 0L : actorDeptId;
        return EgonColaDataScopeContext.open(effOrg, effDept, mpQuery, mpAction);
    }

    static AutoCloseable openUnscoped() {
        return EgonColaDataScopeContext.openUnscoped();
    }

    static EgonColaCompiledDataScope toMpScope(TianquanCompiledScopeVO scope, Set<String> selfUserIds) {
        if (scope == null || scope.deny()) {
            return EgonColaCompiledDataScope.deny();
        }
        if (scope.all()) {
            return EgonColaCompiledDataScope.all();
        }
        Set<String> effSelf = selfUserIds == null ? Set.of() : selfUserIds;
        if (scope.selfOnly()) {
            return effSelf.isEmpty()
                    ? EgonColaCompiledDataScope.deny()
                    : EgonColaCompiledDataScope.custom(Set.of(), Set.of(), effSelf);
        }
        return EgonColaCompiledDataScope.custom(scope.orgIds(), scope.deptIds(), effSelf);
    }
}
