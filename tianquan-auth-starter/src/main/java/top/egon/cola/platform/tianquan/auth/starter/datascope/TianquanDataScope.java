package top.egon.cola.platform.tianquan.auth.starter.datascope;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Declares Tianquan RBAC3 menu/action authorization and row-level DataScope binding on a Controller
 * or Application Service method.
 *
 * <p>Intercepted by Spring AOP ({@link TianquanDataScopeMethodInterceptor}) before {@code @Transactional}:
 * opens {@link TianquanDataScopeContext} and bridges to MP-SDJ {@code EgonColaDataScopeContext}
 * automatically when MyBatis-Plus is on the classpath.</p>
 */
@Target({ElementType.METHOD, ElementType.TYPE})
@Retention(RetentionPolicy.RUNTIME)
@Documented
public @interface TianquanDataScope {

    /** Primary Tianquan menu code (e.g. {@code "tianshu.page.configs"}). */
    String menu() default "";

    /** Optional fallback menu codes checked if primary menu is absent (e.g. migrated menus across apps). */
    String[] fallbackMenus() default {};

    /** Primary Tianquan action code for write operations (e.g. {@code "tianshu:config:edit"}). */
    String action() default "";

    /** Optional fallback action codes. */
    String[] fallbackActions() default {};

    /** Access mode: {@link Mode#READ}, {@link Mode#WRITE}, or {@link Mode#UNSCOPED}. */
    Mode mode() default Mode.READ;

    /** Whether to enforce menu grant presence for non-admin human actors when {@link #menu()} is non-blank. */
    boolean enforceMenu() default true;

    /** Whether to enforce action grant presence for non-admin human actors when {@link #action()} is non-blank. */
    boolean enforceAction() default true;

    /** Optional Tianquan {@code appCode} override when fetching lazily from {@code /me/data-scope}. */
    String appCode() default "";

    enum Mode {
        READ,
        WRITE,
        UNSCOPED
    }
}
