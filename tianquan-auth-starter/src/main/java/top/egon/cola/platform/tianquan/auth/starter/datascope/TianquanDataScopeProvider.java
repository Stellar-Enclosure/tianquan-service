package top.egon.cola.platform.tianquan.auth.starter.datascope;

import java.util.Optional;

/**
 * Strategy interface for resolving an authenticated actor's compiled Tianquan RBAC3 DataScope snapshot.
 * Downstream services default to {@link TianquanHttpDataScopeClient}; {@code tianquan-service} itself
 * overrides this bean with an in-process implementation to avoid loopback HTTP calls.
 */
public interface TianquanDataScopeProvider {

    Optional<TianquanMeDataScopeVO> load(String rawBearerToken, String appCode);

    default void invalidateCache() {
    }
}
