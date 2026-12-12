package top.egon.cola.platform.tianquan.adapter.web;

import org.springframework.web.bind.annotation.*;
import top.egon.cola.platform.tianquan.application.LoginLogApplicationService;
import top.egon.cola.platform.tianquan.application.OAuthSecurityApplicationService;
import top.egon.cola.platform.tianquan.common.TianquanApiResponse;
import top.egon.cola.platform.tianquan.common.TianquanPageData;
import top.egon.cola.platform.tianquan.common.TianquanPageQuery;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/tianquan")
public class TianquanOAuthSecurityController {

    private final OAuthSecurityApplicationService service;
    private final LoginLogApplicationService loginLogService;
    private final ActorContextResolver actorResolver;

    public TianquanOAuthSecurityController(
            OAuthSecurityApplicationService service,
            LoginLogApplicationService loginLogService,
            ActorContextResolver actorResolver
    ) {
        this.service = service;
        this.loginLogService = loginLogService;
        this.actorResolver = actorResolver;
    }

    // 1. OAuth2 Clients
    @GetMapping("/oauth/clients")
    public TianquanApiResponse<List<Map<String, Object>>> listClients(
            @RequestParam(required = false) String clientId,
            @RequestParam(required = false) String name,
            @RequestParam(required = false) String clientType,
            @RequestParam(required = false) String status) {
        return TianquanApiResponse.ok(service.listClients(actorResolver.requireActor(), clientId, name, clientType, status));
    }

    @GetMapping("/oauth/clients/page")
    public TianquanApiResponse<TianquanPageData<Map<String, Object>>> pageClients(
            @RequestParam(required = false) String clientId,
            @RequestParam(required = false) String name,
            @RequestParam(required = false) String clientType,
            @RequestParam(required = false) String status,
            @RequestParam(required = false) Integer pageNo,
            @RequestParam(required = false) Integer pageSize) {
        return TianquanApiResponse.ok(service.pageClients(
                actorResolver.requireActor(), clientId, name, clientType, status, TianquanPageQuery.of(pageNo, pageSize)));
    }

    @PostMapping("/oauth/clients")
    public TianquanApiResponse<Map<String, Object>> createClient(@RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.createClient(actorResolver.requireActor(), body));
    }

    @PutMapping("/oauth/clients/{id}")
    public TianquanApiResponse<Map<String, Object>> updateClient(@PathVariable long id, @RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.updateClient(actorResolver.requireActor(), id, body));
    }

    @PatchMapping("/oauth/clients/{id}/status")
    public TianquanApiResponse<Void> updateClientStatus(@PathVariable long id, @RequestBody Map<String, Object> body) {
        service.updateClientStatus(
                actorResolver.requireActor(),
                id,
                String.valueOf(body.getOrDefault("status", "ACTIVE")),
                body.get("reason") == null ? null : String.valueOf(body.get("reason"))
        );
        return TianquanApiResponse.ok("状态已更新", null);
    }

    @PutMapping("/oauth/clients/{id}/grants")
    public TianquanApiResponse<Map<String, Object>> updateClientGrants(@PathVariable long id, @RequestBody Map<String, Object> body) {
        List<String> servers = new ArrayList<>();
        if (body.get("servers") instanceof List<?> list) {
            for (Object s : list) if (s != null) servers.add(String.valueOf(s));
        }
        String reason = body.get("reason") == null ? null : String.valueOf(body.get("reason"));
        return TianquanApiResponse.ok(service.updateClientGrants(actorResolver.requireActor(), id, servers, reason));
    }

    @PostMapping("/oauth/clients/{id}/rotate-secret")
    public TianquanApiResponse<Map<String, Object>> rotateClientSecret(@PathVariable long id, @RequestBody(required = false) Map<String, Object> body) {
        String reason = body == null || body.get("reason") == null ? null : String.valueOf(body.get("reason"));
        return TianquanApiResponse.ok(service.rotateClientSecret(actorResolver.requireActor(), id, reason));
    }

    // 2. Resource Servers
    @GetMapping("/oauth/resource-servers")
    public TianquanApiResponse<List<Map<String, Object>>> listResourceServers(
            @RequestParam(required = false) String code,
            @RequestParam(required = false) String name,
            @RequestParam(required = false) String status) {
        return TianquanApiResponse.ok(service.listResourceServers(actorResolver.requireActor(), code, name, status));
    }

    @GetMapping("/oauth/resource-servers/page")
    public TianquanApiResponse<TianquanPageData<Map<String, Object>>> pageResourceServers(
            @RequestParam(required = false) String code,
            @RequestParam(required = false) String name,
            @RequestParam(required = false) String status,
            @RequestParam(required = false) Integer pageNo,
            @RequestParam(required = false) Integer pageSize) {
        return TianquanApiResponse.ok(service.pageResourceServers(
                actorResolver.requireActor(), code, name, status, TianquanPageQuery.of(pageNo, pageSize)));
    }

    @PostMapping("/oauth/resource-servers")
    public TianquanApiResponse<Map<String, Object>> createResourceServer(@RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.createResourceServer(actorResolver.requireActor(), body));
    }

    @PutMapping("/oauth/resource-servers/{id}")
    public TianquanApiResponse<Map<String, Object>> updateResourceServer(@PathVariable long id, @RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.updateResourceServer(actorResolver.requireActor(), id, body));
    }

    @DeleteMapping("/oauth/resource-servers/{id}")
    public TianquanApiResponse<Void> deleteResourceServer(@PathVariable long id) {
        service.deleteResourceServer(actorResolver.requireActor(), id);
        return TianquanApiResponse.ok("删除成功", null);
    }

    // 3. Multi-Device Online Sessions (Single-terminal kick)
    @GetMapping("/security/sessions")
    public TianquanApiResponse<List<Map<String, Object>>> listSessions(
            @RequestParam(required = false) String username,
            @RequestParam(required = false) Long tenantId,
            @RequestParam(required = false) String channel,
            @RequestParam(required = false) String ip) {
        return TianquanApiResponse.ok(service.listSessions(actorResolver.requireActor(), username, tenantId, channel, ip));
    }

    @GetMapping("/security/sessions/page")
    public TianquanApiResponse<TianquanPageData<Map<String, Object>>> pageSessions(
            @RequestParam(required = false) String username,
            @RequestParam(required = false) Long tenantId,
            @RequestParam(required = false) String channel,
            @RequestParam(required = false) String ip,
            @RequestParam(required = false) Integer pageNo,
            @RequestParam(required = false) Integer pageSize) {
        return TianquanApiResponse.ok(service.pageSessions(
                actorResolver.requireActor(), username, tenantId, channel, ip, TianquanPageQuery.of(pageNo, pageSize)));
    }

    @PostMapping("/security/sessions/{id}/revoke")
    public TianquanApiResponse<Map<String, Object>> revokeSingleSession(@PathVariable long id, @RequestBody(required = false) Map<String, Object> body) {
        String reason = body == null || body.get("reason") == null ? null : String.valueOf(body.get("reason"));
        return TianquanApiResponse.ok(service.revokeSingleSession(actorResolver.requireActor(), id, reason));
    }

    // 3.5 Login Logs (Identity & Security -> Login Logs, RBAC data-scoped)
    @GetMapping("/security/login-logs/page")
    public TianquanApiResponse<TianquanPageData<Map<String, Object>>> pageLoginLogs(
            @RequestParam(required = false) String username,
            @RequestParam(required = false) String channel,
            @RequestParam(required = false) String result,
            @RequestParam(required = false) String ipAddress,
            @RequestParam(required = false) String keyword,
            @RequestParam(required = false) Integer pageNo,
            @RequestParam(required = false) Integer pageSize) {
        return TianquanApiResponse.ok(loginLogService.queryAdminPage(
                actorResolver.requireActor(), username, channel, result, ipAddress, keyword,
                TianquanPageQuery.of(pageNo, pageSize)));
    }

    // 4. Signing Keys (JWKS RS256)
    @GetMapping("/security/keys")
    public TianquanApiResponse<List<Map<String, Object>>> listSigningKeys() {
        return TianquanApiResponse.ok(service.listSigningKeys(actorResolver.requireActor()));
    }

    @GetMapping("/security/keys/page")
    public TianquanApiResponse<TianquanPageData<Map<String, Object>>> pageSigningKeys(
            @RequestParam(required = false) Integer pageNo,
            @RequestParam(required = false) Integer pageSize) {
        return TianquanApiResponse.ok(service.pageSigningKeys(
                actorResolver.requireActor(), TianquanPageQuery.of(pageNo, pageSize)));
    }

    @PostMapping("/security/keys/rotate")
    public TianquanApiResponse<Map<String, Object>> rotateSigningKey(@RequestBody(required = false) Map<String, Object> body) {
        String reason = body == null || body.get("reason") == null ? null : String.valueOf(body.get("reason"));
        return TianquanApiResponse.ok(service.rotateSigningKey(actorResolver.requireActor(), reason));
    }

    @DeleteMapping("/security/keys/{id}")
    public TianquanApiResponse<Void> revokeSigningKey(@PathVariable long id, @RequestParam(required = false) String reason) {
        service.revokeSigningKey(actorResolver.requireActor(), id, reason);
        return TianquanApiResponse.ok("密钥已吊销", null);
    }
}
