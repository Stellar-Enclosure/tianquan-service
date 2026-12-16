package top.egon.cola.platform.tianquan.auth.starter.datascope;

import org.slf4j.MDC;
import org.springframework.util.ClassUtils;

import java.util.Objects;
import java.util.Set;
import java.util.function.Supplier;

/**
 * Thread-scoped Tianquan RBAC3 DataScope holder with stack-restoring {@link ScopeToken} closures.
 *
 * <p>Automatically synchronizes MDC {@code orgId}/{@code deptId} and, when MP-SDJ is on the classpath,
 * opens the matching {@code EgonColaDataScopeContext} so {@code EgonColaDataScopeInnerInterceptor}
 * rewrites SQL ASTs transparently without per-Mapper boilerplate.</p>
 */
public final class TianquanDataScopeContext {

    public static final String MDC_ORG_ID = "orgId";
    public static final String MDC_DEPT_ID = "deptId";
    public static final String MDC_USER_ID = "userId";

    private static final boolean MP_DATA_SCOPE_PRESENT = ClassUtils.isPresent(
            "top.egon.cola.component.common.mybatis.datascope.EgonColaDataScopeContext",
            TianquanDataScopeContext.class.getClassLoader()
    );

    private static final ThreadLocal<Binding> CURRENT = new ThreadLocal<>();

    private TianquanDataScopeContext() {
    }

    /**
     * Binds the authenticated actor's compiled DataScope snapshot for the lifetime of an HTTP request.
     * Does not activate row filtering until {@link #openScope} (typically via {@link TianquanDataScope})
     * binds a specific menu/action scope, while already publishing actor {@code orgId}/{@code deptId} to MDC.
     */
    public static ScopeToken openActor(TianquanMeDataScopeVO actor) {
        Objects.requireNonNull(actor, "actor must not be null");
        Binding previous = CURRENT.get();
        String prevOrgMdc = MDC.get(MDC_ORG_ID);
        String prevDeptMdc = MDC.get(MDC_DEPT_ID);
        putMdcLong(MDC_ORG_ID, actor.orgId());
        putMdcLong(MDC_DEPT_ID, actor.deptId());
        Binding next = new Binding(actor, null, null, "", "", false, false);
        CURRENT.set(next);
        return new ScopeToken(previous, next, prevOrgMdc, prevDeptMdc, null);
    }

    /**
     * Activates a compiled {@code (queryScope, actionScope)} pair for the current thread and bridges it
     * to MP-SDJ {@code EgonColaDataScopeContext} when present on the classpath.
     */
    public static ScopeToken openScope(
            TianquanMeDataScopeVO actor,
            TianquanCompiledScopeVO queryScope,
            TianquanCompiledScopeVO actionScope,
            String menuCode,
            String actionCode
    ) {
        Objects.requireNonNull(actor, "actor must not be null");
        Objects.requireNonNull(queryScope, "queryScope must not be null");
        TianquanCompiledScopeVO effAction = actionScope == null ? queryScope : actionScope;

        Binding previous = CURRENT.get();
        String prevOrgMdc = MDC.get(MDC_ORG_ID);
        String prevDeptMdc = MDC.get(MDC_DEPT_ID);
        putMdcLong(MDC_ORG_ID, actor.orgId());
        putMdcLong(MDC_DEPT_ID, actor.deptId());

        AutoCloseable mpToken = null;
        if (MP_DATA_SCOPE_PRESENT) {
            Set<String> selfIds = actor.selfIdentifiers(MDC.get(MDC_USER_ID));
            mpToken = EgonColaMybatisDataScopeBridge.openScope(
                    actor.orgId(),
                    actor.deptId(),
                    queryScope,
                    effAction,
                    selfIds
            );
        }

        Binding next = new Binding(
                actor,
                queryScope,
                effAction,
                menuCode == null ? "" : menuCode,
                actionCode == null ? "" : actionCode,
                true,
                false
        );
        CURRENT.set(next);
        return new ScopeToken(previous, next, prevOrgMdc, prevDeptMdc, mpToken);
    }

    /**
     * Temporarily suspends business row DataScope filtering (including MP-SDJ) while preserving actor identity.
     */
    public static ScopeToken openUnscoped() {
        Binding previous = CURRENT.get();
        String prevOrgMdc = MDC.get(MDC_ORG_ID);
        String prevDeptMdc = MDC.get(MDC_DEPT_ID);
        AutoCloseable mpToken = MP_DATA_SCOPE_PRESENT ? EgonColaMybatisDataScopeBridge.openUnscoped() : null;
        Binding next = new Binding(
                previous == null ? null : previous.actor(),
                TianquanCompiledScopeVO.allScope(),
                TianquanCompiledScopeVO.allScope(),
                "",
                "",
                false,
                true
        );
        CURRENT.set(next);
        return new ScopeToken(previous, next, prevOrgMdc, prevDeptMdc, mpToken);
    }

    public static <T> T executeUnscoped(Supplier<T> action) {
        try (ScopeToken ignored = openUnscoped()) {
            return action.get();
        }
    }

    public static Binding current() {
        return CURRENT.get();
    }

    public static TianquanMeDataScopeVO currentActor() {
        Binding b = CURRENT.get();
        return b == null ? null : b.actor();
    }

    public static TianquanCompiledScopeVO currentQueryScope() {
        Binding b = CURRENT.get();
        if (b == null || !b.active() || b.unscoped()) {
            return null;
        }
        return b.queryScope();
    }

    public static TianquanCompiledScopeVO currentActionScope() {
        Binding b = CURRENT.get();
        if (b == null || !b.active() || b.unscoped()) {
            return null;
        }
        return b.actionScope();
    }

    public static Long currentOrgId() {
        TianquanMeDataScopeVO actor = currentActor();
        return actor != null && actor.orgId() != null ? actor.orgId() : 0L;
    }

    public static Long currentDeptId() {
        TianquanMeDataScopeVO actor = currentActor();
        return actor != null && actor.deptId() != null ? actor.deptId() : 0L;
    }

    public static Long currentUserId() {
        TianquanMeDataScopeVO actor = currentActor();
        return actor == null ? null : actor.userId();
    }

    public static String currentUsername() {
        TianquanMeDataScopeVO actor = currentActor();
        return actor == null ? "" : actor.username();
    }

    public static Set<String> currentSelfIdentifiers() {
        TianquanMeDataScopeVO actor = currentActor();
        if (actor == null) {
            String mdcUser = MDC.get(MDC_USER_ID);
            return (mdcUser == null || mdcUser.isBlank()) ? Set.of() : Set.of(mdcUser.trim());
        }
        return actor.selfIdentifiers(MDC.get(MDC_USER_ID));
    }

    /**
     * Verifies that a target row falls inside BOTH active {@code queryScope} and {@code actionScope}
     * (enforcing {@code ActionScope <= QueryScope}). Throws HTTP-403 {@link TianquanDataScopeAccessDeniedException}
     * when violated.
     */
    public static void assertWriteAllowed(Long rowOrgId, Long rowDeptId, Long rowCreateUser, String rowCreateUserId) {
        Binding b = CURRENT.get();
        if (b == null || !b.active() || b.unscoped()) {
            return;
        }
        Long actorUserId = b.actor() == null ? null : b.actor().userId();
        Set<String> selfIds = currentSelfIdentifiers();
        boolean queryOk = b.queryScope().matchesRow(rowOrgId, rowDeptId, rowCreateUser, rowCreateUserId, actorUserId, selfIds);
        boolean actionOk = b.actionScope().matchesRow(rowOrgId, rowDeptId, rowCreateUser, rowCreateUserId, actorUserId, selfIds);
        if (!queryOk || !actionOk) {
            throw new TianquanDataScopeAccessDeniedException(
                    "DATA_SCOPE_WRITE_FORBIDDEN",
                    "当前数据权限范围不允许操作目标记录"
            );
        }
    }

    /**
     * Verifies that a newly created or moved record targeting {@code (targetOrgId, targetDeptId)}
     * falls inside the active {@code queryScope} and {@code actionScope} (without self-creator bypass
     * when org/dept bounds are configured).
     */
    public static void assertTargetWriteAllowed(Long targetOrgId, Long targetDeptId) {
        Binding b = CURRENT.get();
        if (b == null || !b.active() || b.unscoped()) {
            return;
        }
        TianquanCompiledScopeVO qs = b.queryScope();
        TianquanCompiledScopeVO as = b.actionScope();
        boolean queryOk = qs.all() || (qs.selfOnly() && !qs.deny())
                || qs.matchesRow(targetOrgId, targetDeptId, null, null, null, Set.of());
        boolean actionOk = as.all() || (as.selfOnly() && !as.deny())
                || as.matchesRow(targetOrgId, targetDeptId, null, null, null, Set.of());
        if (!queryOk || !actionOk) {
            throw new TianquanDataScopeAccessDeniedException(
                    "DATA_SCOPE_WRITE_FORBIDDEN",
                    "目标组织或部门超出当前数据权限范围"
            );
        }
    }

    /**
     * Verifies that a target row falls inside the active {@code queryScope} for read access.
     */
    public static void assertReadAllowed(Long rowOrgId, Long rowDeptId, Long rowCreateUser, String rowCreateUserId) {
        Binding b = CURRENT.get();
        if (b == null || !b.active() || b.unscoped()) {
            return;
        }
        Long actorUserId = b.actor() == null ? null : b.actor().userId();
        Set<String> selfIds = currentSelfIdentifiers();
        if (!b.queryScope().matchesRow(rowOrgId, rowDeptId, rowCreateUser, rowCreateUserId, actorUserId, selfIds)) {
            throw new TianquanDataScopeAccessDeniedException(
                    "DATA_SCOPE_READ_FORBIDDEN",
                    "当前数据权限范围无权查看目标记录"
            );
        }
    }

    public static void clear() {
        CURRENT.remove();
    }

    private static void putMdcLong(String key, Long value) {
        if (value != null && value > 0L) {
            MDC.put(key, String.valueOf(value));
        } else {
            MDC.put(key, "0");
        }
    }

    private static void restoreMdc(String key, String previous) {
        if (previous == null) {
            MDC.remove(key);
        } else {
            MDC.put(key, previous);
        }
    }

    public record Binding(
            TianquanMeDataScopeVO actor,
            TianquanCompiledScopeVO queryScope,
            TianquanCompiledScopeVO actionScope,
            String menuCode,
            String actionCode,
            boolean active,
            boolean unscoped
    ) {
    }

    public static final class ScopeToken implements AutoCloseable {
        private final Binding previous;
        private final Binding active;
        private final String prevOrgMdc;
        private final String prevDeptMdc;
        private final AutoCloseable mpToken;
        private boolean closed;

        private ScopeToken(
                Binding previous,
                Binding active,
                String prevOrgMdc,
                String prevDeptMdc,
                AutoCloseable mpToken
        ) {
            this.previous = previous;
            this.active = active;
            this.prevOrgMdc = prevOrgMdc;
            this.prevDeptMdc = prevDeptMdc;
            this.mpToken = mpToken;
        }

        @Override
        public void close() {
            if (closed) {
                return;
            }
            closed = true;
            try {
                if (mpToken != null) {
                    mpToken.close();
                }
            } catch (Exception ignored) {
                // ignore close errors on nested bridge
            } finally {
                restoreMdc(MDC_ORG_ID, prevOrgMdc);
                restoreMdc(MDC_DEPT_ID, prevDeptMdc);
                if (CURRENT.get() != active) {
                    CURRENT.remove();
                } else if (previous == null) {
                    CURRENT.remove();
                } else {
                    CURRENT.set(previous);
                }
            }
        }
    }
}
