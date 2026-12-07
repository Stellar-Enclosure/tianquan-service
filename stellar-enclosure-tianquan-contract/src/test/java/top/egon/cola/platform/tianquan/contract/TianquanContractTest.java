package top.egon.cola.platform.tianquan.contract;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class TianquanContractTest {

    @Test
    void constructsAndSerializesUnifiedMePermissionsResponse() throws Exception {
        List<String> mutableActions = new ArrayList<>(List.of("iam:role:create", "iam:role:create", "iam:role:read"));
        TianquanMenuItem menu = new TianquanMenuItem(
                "iam-roles",
                "Roles",
                "iam",
                "/iam/roles",
                "iam:role:read",
                mutableActions
        );
        mutableActions.add("iam:role:delete");

        Map<String, Object> scopes = new LinkedHashMap<>();
        scopes.put("iam:user:read", Map.of("allInTenant", true));

        TianquanMePermissionsResponse response = new TianquanMePermissionsResponse(
                "1001",
                "sub-alice",
                "2001",
                "tianquan",
                3L,
                7L,
                List.of(menu),
                List.of("iam:user:read", "iam:role:read", "iam:role:read"),
                scopes
        );

        assertThat(menu.actions()).containsExactly("iam:role:create", "iam:role:read");
        assertThat(response.permCodes()).containsExactly("iam:role:read", "iam:user:read");
        assertThat(response.menus()).hasSize(1);
        assertThat(response.dataScopes()).containsKey("iam:user:read");

        ObjectMapper mapper = new ObjectMapper().findAndRegisterModules();
        String json = mapper.writeValueAsString(response);
        TianquanMePermissionsResponse decoded = mapper.readValue(json, TianquanMePermissionsResponse.class);
        assertThat(decoded.tenantId()).isEqualTo("1001");
        assertThat(decoded.subject()).isEqualTo("sub-alice");
        assertThat(decoded.userId()).isEqualTo("2001");
        assertThat(decoded.appCode()).isEqualTo("tianquan");
        assertThat(decoded.authVersion()).isEqualTo(3L);
        assertThat(decoded.policyVersion()).isEqualTo(7L);
        assertThat(decoded.menus()).containsExactly(menu);
        assertThat(decoded.permCodes()).containsExactly("iam:role:read", "iam:user:read");
    }

    @Test
    void rejectsInvalidFields() {
        assertThatThrownBy(() -> new TianquanMenuItem(" ", "Name", null, "/r", null, List.of()))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("code");

        assertThatThrownBy(() -> new TianquanMePermissionsResponse(
                "1001", "sub-1", "u-1", "tianquan", -1L, 0L, List.of(), List.of(), Map.of()))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("authVersion");
    }
}
