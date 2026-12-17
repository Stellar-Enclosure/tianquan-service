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

    @Test
    @SuppressWarnings("unchecked")
    void tianshiRoutesIncludeZongrenOAuthAndBoduLiesiBackends() {
        Map<String, Object> zrRoute = gateway.buildAppRoute("control", "zongren", "control.stellar.k8s.internal.egon.top");
        List<Map<String, Object>> zrRules = (List<Map<String, Object>>) ((Map<String, Object>) zrRoute.get("spec")).get("rules");
        assertEquals("zongren-service", backendName(findRuleByPrefix(zrRules, "/zongren/api")));
        assertEquals("zongren-service", backendName(findRuleByPrefix(zrRules, "/zongren/oauth2")));
        assertEquals("zongren-service", backendName(findRuleByPrefix(zrRules, "/zongren/.well-known")));
        assertEquals("zongren-web", backendName(findRuleByPrefix(zrRules, "/zongren")));

        Map<String, Object> bdRoute = gateway.buildAppRoute("control", "bodu", "control.stellar.k8s.internal.egon.top");
        List<Map<String, Object>> bdRules = (List<Map<String, Object>>) ((Map<String, Object>) bdRoute.get("spec")).get("rules");
        assertEquals("bodu-service", backendName(findRuleByPrefix(bdRules, "/bodu/api")));
        assertEquals("bodu-web", backendName(findRuleByPrefix(bdRules, "/bodu")));

        Map<String, Object> lsRoute = gateway.buildAppRoute("control", "liesi", "control.stellar.k8s.internal.egon.top");
        List<Map<String, Object>> lsRules = (List<Map<String, Object>>) ((Map<String, Object>) lsRoute.get("spec")).get("rules");
        assertEquals("liesi-service", backendName(findRuleByPrefix(lsRules, "/liesi/api")));
        assertEquals("liesi-web", backendName(findRuleByPrefix(lsRules, "/liesi")));

        Map<String, Object> csRoute = gateway.buildAppRoute("control", "chuanshe", "control.stellar.k8s.internal.egon.top");
        List<Map<String, Object>> csRules = (List<Map<String, Object>>) ((Map<String, Object>) csRoute.get("spec")).get("rules");
        assertEquals("chuanshe-service", backendName(findRuleByPrefix(csRules, "/chuanshe/api")));
        assertEquals("chuanshe-web", backendName(findRuleByPrefix(csRules, "/chuanshe")));

        Map<String, Object> portalRoute = gateway.buildPortalRoute("control", "control.stellar.k8s.internal.egon.top");
        List<Map<String, Object>> portalRules = (List<Map<String, Object>>) ((Map<String, Object>) portalRoute.get("spec")).get("rules");
        assertEquals("portal-web", backendName(findRuleByPrefix(portalRules, "/portal")));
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
