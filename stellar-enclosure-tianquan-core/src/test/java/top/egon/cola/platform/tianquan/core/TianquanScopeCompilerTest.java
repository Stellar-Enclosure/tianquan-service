package top.egon.cola.platform.tianquan.core;

import org.junit.jupiter.api.Test;
import top.egon.cola.platform.tianquan.contract.TianquanMePermissionsResponse;
import top.egon.cola.platform.tianquan.contract.TianquanMenuItem;
import top.egon.cola.platform.tianquan.jianshen.contract.authorization.DataScopeDecision;
import top.egon.cola.platform.tianquan.jianshen.contract.authorization.Decision;
import top.egon.cola.platform.tianquan.jianshen.contract.authorization.SystemAuthorizationSnapshot;
import top.egon.cola.platform.tianquan.jianshen.core.decision.DataScopeMerger;
import top.egon.cola.platform.tianquan.shoubing.contract.AuthenticationContext;
import top.egon.cola.platform.tianquan.shoubing.contract.IdentityPrincipal;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class TianquanScopeCompilerTest {

    private final TianquanScopeCompiler compiler = new TianquanScopeCompiler();

    @Test
    void compilesIdentityAndSnapshotIntoUnifiedMePermissionsResponse() {
        Instant now = Instant.parse("2026-12-06T12:00:00Z");
        IdentityPrincipal identity = new IdentityPrincipal(
                "sub-100",
                "1001",
                "jti-1",
                Set.of("urn:stellar:app:tianquan"),
                now,
                now.plusSeconds(300),
                AuthenticationContext.of("PASSWORD", now)
        );
        DataScopeDecision userReadScope = new DataScopeDecision(
                Decision.ALLOW,
                "SCOPE_DEPT",
                "1001",
                "sub-100",
                "tianquan:user:read",
                "DEPT",
                false,
                Set.of("org-1"),
                true,
                Set.of("dept-2", "dept-1"),
                false,
                Set.of(),
                true,
                "user-100",
                "5",
                1L,
                2L,
                4L,
                List.of("ev-1"),
                now
        );
        SystemAuthorizationSnapshot snapshot = new SystemAuthorizationSnapshot(
                "1001",
                "sub-100",
                "user-100",
                "tianquan",
                2L,
                4L,
                List.of("role-1"),
                Set.of("tianquan:user:read", "tianquan:user:create"),
                Map.of("tianquan:user:read", userReadScope),
                Map.of(),
                "sha256:abc",
                now,
                now.plusSeconds(300)
        );

        List<TianquanMenuItem> catalog = List.of(
                new TianquanMenuItem("users", "Users", "iam", "/iam/users", "tianquan:user:read",
                        List.of("tianquan:user:create", "tianquan:user:delete")),
                new TianquanMenuItem("audit", "Audit", "iam", "/iam/audit", "tianquan:audit:read",
                        List.of("tianquan:audit:export"))
        );

        TianquanMePermissionsResponse response = compiler.compileMePermissions(identity, snapshot, catalog);

        assertThat(response.tenantId()).isEqualTo("1001");
        assertThat(response.subject()).isEqualTo("sub-100");
        assertThat(response.userId()).isEqualTo("user-100");
        assertThat(response.appCode()).isEqualTo("tianquan");
        assertThat(response.authVersion()).isEqualTo(2L);
        assertThat(response.policyVersion()).isEqualTo(4L);
        assertThat(response.permCodes()).containsExactly("tianquan:user:create", "tianquan:user:read");
        assertThat(response.menus()).hasSize(1);
        assertThat(response.menus().getFirst().code()).isEqualTo("users");
        assertThat(response.menus().getFirst().actions()).containsExactly("tianquan:user:create");

        @SuppressWarnings("unchecked")
        Map<String, Object> compiledScope = (Map<String, Object>) response.dataScopes().get("tianquan:user:read");
        assertThat(compiledScope)
                .containsEntry("decision", "ALLOW")
                .containsEntry("scopeType", "DEPT")
                .containsEntry("allInTenant", false)
                .containsEntry("allowedDeptIds", List.of("dept-1", "dept-2"))
                .containsEntry("includeSelf", true)
                .containsEntry("selfUserId", "user-100");
    }

    @Test
    void compilesNormalizedCoreDataScopes() {
        DataScopeMerger.NormalizedDataScope normalized = new DataScopeMerger.NormalizedDataScope(
                false,
                Map.of("DEPT", Set.of("d-2", "d-1")),
                9L
        );

        Map<String, Object> result = compiler.compileNormalizedScopes(Map.of("order:read", normalized));

        @SuppressWarnings("unchecked")
        Map<String, Object> entry = (Map<String, Object>) result.get("order:read");
        assertThat(entry)
                .containsEntry("allInTenant", false)
                .containsEntry("directorySnapshotVersion", 9L)
                .containsEntry("referencesByDimension", Map.of("DEPT", List.of("d-1", "d-2")));
    }

    @Test
    void rejectsMismatchedIdentityAndSnapshot() {
        Instant now = Instant.parse("2026-12-06T12:00:00Z");
        IdentityPrincipal identity = new IdentityPrincipal(
                "sub-100", "1001", "jti-1", Set.of("urn:stellar:app:tianquan"),
                now, now.plusSeconds(300), AuthenticationContext.of("PASSWORD", now));
        SystemAuthorizationSnapshot snapshot = new SystemAuthorizationSnapshot(
                "9999", "sub-100", "user-100", "tianquan",
                1L, 1L, List.of(), Set.of(), Map.of(), Map.of(), "sha256:x", now, now.plusSeconds(300));

        assertThatThrownBy(() -> TianquanPrincipalContext.from(identity, snapshot))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("not bound");
    }
}
