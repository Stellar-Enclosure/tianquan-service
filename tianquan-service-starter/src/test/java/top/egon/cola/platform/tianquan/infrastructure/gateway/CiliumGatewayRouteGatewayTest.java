package top.egon.cola.platform.tianquan.infrastructure.gateway;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CiliumGatewayRouteGatewayTest {

    private final CiliumGatewayRouteGateway gateway = new CiliumGatewayRouteGateway(
            false,
            "ziwei-test",
            "stellar-test-gw",
            "tenant-entry-https",
            "stellar.k8s.internal.egon.top",
            "tianshu.test.stellar.k8s.internal.egon.top",
            "yaoguang.test.stellar.k8s.internal.egon.top",
            "yuheng.test.stellar.k8s.internal.egon.top",
            "tianji.test.stellar.k8s.internal.egon.top",
            new ObjectMapper()
    );

    @Test
    @SuppressWarnings("unchecked")
    void yuhengRouteRewritesUpstreamHostForApi() {
        Map<String, Object> route = gateway.buildAppRoute("control", "yuheng", "control.stellar.k8s.internal.egon.top");
        Map<String, Object> spec = (Map<String, Object>) route.get("spec");
        List<Map<String, Object>> rules = (List<Map<String, Object>>) spec.get("rules");
        Map<String, Object> apiRule = findRuleByPrefix(rules, "/yuheng/api");
        assertEquals("yuheng-admin", backendName(apiRule));
        assertEquals("yuheng.test.stellar.k8s.internal.egon.top", rewriteHostname(apiRule));
    }

    @Test
    @SuppressWarnings("unchecked")
    void tianjiRouteSplitsAgentAndProcessApisWithUpstreamHostRewrite() {
        Map<String, Object> route = gateway.buildAppRoute("control", "tianji", "control.stellar.k8s.internal.egon.top");
        Map<String, Object> spec = (Map<String, Object>) route.get("spec");
        List<Map<String, Object>> rules = (List<Map<String, Object>>) spec.get("rules");

        assertTrue(rules.size() <= 16, "Gateway API HTTPRoute rules must stay within 16-rule limit");

        Map<String, Object> agentRunsRule = findRuleByPrefix(rules, "/tianji/api/tianji/v1/agent-runs");
        assertEquals("tianji-agent-api", backendName(agentRunsRule));
        assertEquals("tianji.test.stellar.k8s.internal.egon.top", rewriteHostname(agentRunsRule));

        Map<String, Object> processNamespaceRule = findRuleByPrefix(rules, "/tianji/api/tianji");
        assertEquals("tianji-process-api", backendName(processNamespaceRule));
        assertEquals("tianji.test.stellar.k8s.internal.egon.top", rewriteHostname(processNamespaceRule));

        Map<String, Object> agentFallbackRule = findRuleByPrefix(rules, "/tianji/api");
        assertEquals("tianji-agent-api", backendName(agentFallbackRule));
        assertEquals("tianji.test.stellar.k8s.internal.egon.top", rewriteHostname(agentFallbackRule));
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> findRuleByPrefix(List<Map<String, Object>> rules, String prefix) {
        return rules.stream()
                .filter(rule -> {
                    List<Map<String, Object>> matches = (List<Map<String, Object>>) rule.get("matches");
                    return matches != null && matches.stream().anyMatch(m -> {
                        Map<String, Object> path = (Map<String, Object>) m.get("path");
                        return path != null && "PathPrefix".equals(path.get("type")) && prefix.equals(path.get("value"));
                    });
                })
                .findFirst()
                .orElseThrow(() -> new AssertionError("Missing PathPrefix rule for " + prefix));
    }

    @SuppressWarnings("unchecked")
    private static String backendName(Map<String, Object> rule) {
        List<Map<String, Object>> refs = (List<Map<String, Object>>) rule.get("backendRefs");
        return (String) refs.getFirst().get("name");
    }

    @SuppressWarnings("unchecked")
    private static String rewriteHostname(Map<String, Object> rule) {
        List<Map<String, Object>> filters = (List<Map<String, Object>>) rule.get("filters");
        Map<String, Object> urlRewrite = (Map<String, Object>) filters.getFirst().get("urlRewrite");
        return (String) urlRewrite.get("hostname");
    }
}
