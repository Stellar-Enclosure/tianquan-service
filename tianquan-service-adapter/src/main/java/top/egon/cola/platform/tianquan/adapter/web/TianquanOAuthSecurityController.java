package top.egon.cola.platform.tianquan.adapter.web;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.web.bind.annotation.*;
import top.egon.cola.component.yuheng.openapi.annotation.EgonApiCatalog;
import top.egon.cola.component.yuheng.openapi.annotation.EgonGatewayPolicy;
import top.egon.cola.platform.tianquan.application.LoginLogApplicationService;
import top.egon.cola.platform.tianquan.application.OAuthSecurityApplicationService;
import top.egon.cola.platform.tianquan.auth.starter.datascope.TianquanDataScope;
import top.egon.cola.platform.tianquan.common.TianquanApiResponse;
import top.egon.cola.platform.tianquan.common.TianquanPageData;
import top.egon.cola.platform.tianquan.common.TianquanPageQuery;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/tianquan")
@Tag(name = "tianquan")
@EgonApiCatalog(
        businessDomainCode = "xingyuan",
        businessDomainName = "平台治理域",
        entityDomainCode = "tianquan",
        entityDomainName = "天权统一身份与权限实体域",
        interfaceGroupCode = "tianquan")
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
    @Operation(operationId = "tianquan.oauthSecurity.listClients", summary = "List OAuth2 clients")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @GetMapping("/oauth/clients")
    public TianquanApiResponse<List<Map<String, Object>>> listClients(
            @RequestParam(required = false) String clientId,
            @RequestParam(required = false) String name,
            @RequestParam(required = false) String clientType,
            @RequestParam(required = false) String status) {
        return TianquanApiResponse.ok(service.listClients(actorResolver.requireActor(), clientId, name, clientType, status));
    }

    @Operation(operationId = "tianquan.oauthSecurity.pageClients", summary = "Page OAuth2 clients")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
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

    @Operation(operationId = "tianquan.oauthSecurity.createClient", summary = "Create OAuth2 client")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @PostMapping("/oauth/clients")
    public TianquanApiResponse<Map<String, Object>> createClient(@RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.createClient(actorResolver.requireActor(), body));
    }

    @Operation(operationId = "tianquan.oauthSecurity.updateClient", summary = "Update OAuth2 client")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @PutMapping("/oauth/clients/{id}")
    public TianquanApiResponse<Map<String, Object>> updateClient(@PathVariable long id, @RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.updateClient(actorResolver.requireActor(), id, body));
    }

    @Operation(operationId = "tianquan.oauthSecurity.updateClientStatus", summary = "Update OAuth2 client status")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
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

    @Operation(operationId = "tianquan.oauthSecurity.updateClientGrants", summary = "Update OAuth2 client resource server grants")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @PutMapping("/oauth/clients/{id}/grants")
    public TianquanApiResponse<Map<String, Object>> updateClientGrants(@PathVariable long id, @RequestBody Map<String, Object> body) {
        List<String> servers = new ArrayList<>();
        if (body.get("servers") instanceof List<?> list) {
            for (Object s : list) if (s != null) servers.add(String.valueOf(s));
        }
        String reason = body.get("reason") == null ? null : String.valueOf(body.get("reason"));
        return TianquanApiResponse.ok(service.updateClientGrants(actorResolver.requireActor(), id, servers, reason));
    }

    @Operation(operationId = "tianquan.oauthSecurity.rotateClientSecret", summary = "Rotate OAuth2 client secret")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @PostMapping("/oauth/clients/{id}/rotate-secret")
    public TianquanApiResponse<Map<String, Object>> rotateClientSecret(@PathVariable long id, @RequestBody(required = false) Map<String, Object> body) {
        String reason = body == null || body.get("reason") == null ? null : String.valueOf(body.get("reason"));
        return TianquanApiResponse.ok(service.rotateClientSecret(actorResolver.requireActor(), id, reason));
    }

    // 2. Resource Servers
    @Operation(operationId = "tianquan.oauthSecurity.listResourceServers", summary = "List OAuth2 resource servers")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @GetMapping("/oauth/resource-servers")
    public TianquanApiResponse<List<Map<String, Object>>> listResourceServers(
            @RequestParam(required = false) String code,
            @RequestParam(required = false) String name,
            @RequestParam(required = false) String status) {
        return TianquanApiResponse.ok(service.listResourceServers(actorResolver.requireActor(), code, name, status));
    }

    @Operation(operationId = "tianquan.oauthSecurity.pageResourceServers", summary = "Page OAuth2 resource servers")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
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

    @Operation(operationId = "tianquan.oauthSecurity.createResourceServer", summary = "Create OAuth2 resource server")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @PostMapping("/oauth/resource-servers")
    public TianquanApiResponse<Map<String, Object>> createResourceServer(@RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.createResourceServer(actorResolver.requireActor(), body));
    }

    @Operation(operationId = "tianquan.oauthSecurity.updateResourceServer", summary = "Update OAuth2 resource server")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @PutMapping("/oauth/resource-servers/{id}")
    public TianquanApiResponse<Map<String, Object>> updateResourceServer(@PathVariable long id, @RequestBody Map<String, Object> body) {
        return TianquanApiResponse.ok(service.updateResourceServer(actorResolver.requireActor(), id, body));
    }

    @Operation(operationId = "tianquan.oauthSecurity.deleteResourceServer", summary = "Delete OAuth2 resource server")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @DeleteMapping("/oauth/resource-servers/{id}")
    public TianquanApiResponse<Void> deleteResourceServer(@PathVariable long id) {
        service.deleteResourceServer(actorResolver.requireActor(), id);
        return TianquanApiResponse.ok("删除成功", null);
    }

    // 3. Multi-Device Online Sessions (Single-terminal kick)
    @Operation(operationId = "tianquan.oauthSecurity.listSessions", summary = "List active user terminal sessions")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @TianquanDataScope(menu = "tianquan.page.security.sessions")
    @GetMapping("/security/sessions")
    public TianquanApiResponse<List<Map<String, Object>>> listSessions(
            @RequestParam(required = false) String username,
            @RequestParam(required = false) Long tenantId,
            @RequestParam(required = false) String channel,
            @RequestParam(required = false) String ip) {
        return TianquanApiResponse.ok(service.listSessions(actorResolver.requireActor(), username, tenantId, channel, ip));
    }

    @Operation(operationId = "tianquan.oauthSecurity.pageSessions", summary = "Page active user terminal sessions")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @TianquanDataScope(menu = "tianquan.page.security.sessions")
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

    @Operation(operationId = "tianquan.oauthSecurity.revokeSingleSession", summary = "Revoke single user terminal session")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @TianquanDataScope(menu = "tianquan.page.security.sessions", action = "security:session:revoke", mode = TianquanDataScope.Mode.WRITE)
    @PostMapping("/security/sessions/{id}/revoke")
    public TianquanApiResponse<Map<String, Object>> revokeSingleSession(@PathVariable long id, @RequestBody(required = false) Map<String, Object> body) {
        String reason = body == null || body.get("reason") == null ? null : String.valueOf(body.get("reason"));
        return TianquanApiResponse.ok(service.revokeSingleSession(actorResolver.requireActor(), id, reason));
    }

    // 3.5 Login Logs (Identity & Security -> Login Logs, RBAC data-scoped)
    @Operation(operationId = "tianquan.oauthSecurity.pageLoginLogs", summary = "Page tenant login logs")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @TianquanDataScope(menu = "tianquan.page.security.loginLogs")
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
    @Operation(operationId = "tianquan.oauthSecurity.listSigningKeys", summary = "List RS256 JWT signing keys")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @GetMapping("/security/keys")
    public TianquanApiResponse<List<Map<String, Object>>> listSigningKeys() {
        return TianquanApiResponse.ok(service.listSigningKeys(actorResolver.requireActor()));
    }

    @Operation(operationId = "tianquan.oauthSecurity.pageSigningKeys", summary = "Page RS256 JWT signing keys")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @GetMapping("/security/keys/page")
    public TianquanApiResponse<TianquanPageData<Map<String, Object>>> pageSigningKeys(
            @RequestParam(required = false) Integer pageNo,
            @RequestParam(required = false) Integer pageSize) {
        return TianquanApiResponse.ok(service.pageSigningKeys(
                actorResolver.requireActor(), TianquanPageQuery.of(pageNo, pageSize)));
    }

    @Operation(operationId = "tianquan.oauthSecurity.rotateSigningKey", summary = "Rotate active RS256 JWT signing key")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @PostMapping("/security/keys/rotate")
    public TianquanApiResponse<Map<String, Object>> rotateSigningKey(@RequestBody(required = false) Map<String, Object> body) {
        String reason = body == null || body.get("reason") == null ? null : String.valueOf(body.get("reason"));
        return TianquanApiResponse.ok(service.rotateSigningKey(actorResolver.requireActor(), reason));
    }

    @Operation(operationId = "tianquan.oauthSecurity.revokeSigningKey", summary = "Revoke RS256 JWT signing key")
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.EXTERNAL)
    @DeleteMapping("/security/keys/{id}")
    public TianquanApiResponse<Void> revokeSigningKey(@PathVariable long id, @RequestParam(required = false) String reason) {
        service.revokeSigningKey(actorResolver.requireActor(), id, reason);
        return TianquanApiResponse.ok("密钥已吊销", null);
    }
}
