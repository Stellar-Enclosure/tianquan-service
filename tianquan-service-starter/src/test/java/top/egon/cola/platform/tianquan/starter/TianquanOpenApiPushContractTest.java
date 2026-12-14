package top.egon.cola.platform.tianquan.starter;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import top.egon.cola.component.yuheng.openapi.reporting.GatewayOpenApiDocumentGenerator;

import java.util.HashSet;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

@SpringBootTest(properties = {
        "egon.cola.component.yuheng.openapi.enabled=true"
})
@ActiveProfiles("test")
class TianquanOpenApiPushContractTest {

    @Autowired
    private GatewayOpenApiDocumentGenerator generator;

    private final ObjectMapper mapper = new ObjectMapper();

    @Test
    void generatesValidOpenApi31DocumentWithUniqueOperationIdsAcrossAllTianquanControllers() throws Exception {
        String raw = generator.generate(java.util.List.of("tianquan")).get("tianquan");
        assertThat(raw).isNotBlank();
        JsonNode root = mapper.readTree(raw);
        assertThat(root.path("openapi").asText()).startsWith("3.1");
        assertThat(root.path("x-egon-service").path("applicationCode").asText()).isEqualTo("tianquan-service");
        JsonNode paths = root.path("paths");
        assertThat(paths.isObject()).isTrue();
        assertThat(paths.has("/api/v1/tianquan/auth/login")).isTrue();
        assertThat(paths.has("/oauth2/token")).isTrue();
        assertThat(paths.has("/.well-known/jwks.json")).isTrue();

        Set<String> operationIds = new HashSet<>();
        paths.fields().forEachRemaining(pathEntry -> {
            pathEntry.getValue().fields().forEachRemaining(methodEntry -> {
                String verb = methodEntry.getKey();
                if (!Set.of("get", "post", "put", "delete", "patch", "head", "options", "trace").contains(verb)) {
                    return;
                }
                JsonNode op = methodEntry.getValue();
                String operationId = op.path("operationId").asText();
                assertThat(operationId)
                        .as("operationId for %s %s", verb.toUpperCase(), pathEntry.getKey())
                        .isNotBlank();
                assertThat(operationIds.add(operationId))
                        .as("unique operationId %s on %s %s", operationId, verb.toUpperCase(), pathEntry.getKey())
                        .isTrue();
                assertThat(op.path("x-egon").path("catalog").path("interfaceGroupCode").asText())
                        .isEqualTo("tianquan");
            });
        });
        assertThat(operationIds.size()).isGreaterThan(90);
    }
}
