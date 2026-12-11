package top.egon.cola.platform.tianquan.server.unified;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/api/v1/tianquan")
public class TianquanOAuthAdminController {

    private final TianquanRequestContext ctx;
    private final TianquanOAuthAdminService service;

    public TianquanOAuthAdminController(TianquanRequestContext ctx, TianquanOAuthAdminService service) {
        this.ctx = ctx;
        this.service = service;
    }

    // ---- OAuth Clients ----
    @GetMapping("/oauth/clients")
    public TianquanApiResponse<List<Map<String, Object>>> listClients(
            @RequestParam(required = false) String clientId, @RequestParam(required = false) String name,
            @RequestParam(required = false) String clientType, @RequestParam(required = false) String status,
            Authentication auth, HttpServletRequest req) {
        return TianquanApiResponse.ok(service.listClients(ctx.resolve(auth, req), clientId, name, clientType, status));
    }

    @PostMapping("/oauth/clients")
    public TianquanApiResponse<Map<String, Object>> createClient(
            @RequestBody Map<String, Object> body, Authentication auth, HttpServletRequest req) {
        return TianquanApiResponse.ok(service.createClient(ctx.resolve(auth, req), body));
    }

    @PutMapping("/oauth/clients/{id}")
    public TianquanApiResponse<Map<String, Object>> updateClient(
            @PathVariable long id, @RequestBody Map<String, Object> body, Authentication auth, HttpServletRequest req) {
        return TianquanApiResponse.ok(service.updateClient(ctx.resolve(auth, req), id, body));
    }

    @PatchMapping("/oauth/clients/{id}/status")
    public TianquanApiResponse<Void> updateClientStatus(
            @PathVariable long id, @RequestBody Map<String, Object> body, Authentication auth, HttpServletRequest req) {
        service.updateClientStatus(ctx.resolve(auth, req), id, String.valueOf(body.get("status")),
                body.get("reason") == null ? "" : String.valueOf(body.get("reason")));
        return TianquanApiResponse.ok("客户端状态已更新", null);
    }

    @PutMapping("/oauth/clients/{id}/grants")
    public TianquanApiResponse<Map<String, Object>> updateClientGrants(
            @PathVariable long id, @RequestBody Map<String, Object> body, Authentication auth, HttpServletRequest req) {
        List<String> serverCodes = body.get("servers") instanceof List<?> l
                ? l.stream().map(String::valueOf).toList() : List.of();
        String reason = body.get("reason") == null ? "" : String.valueOf(body.get("reason"));
        return TianquanApiResponse.ok(service.updateClientGrants(ctx.resolve(auth, req), id, serverCodes, reason));
    }

    @PostMapping("/oauth/clients/{id}/rotate-secret")
    public TianquanApiResponse<Map<String, Object>> rotateSecret(
            @PathVariable long id, @RequestBody(required = false) Map<String, Object> body, Authentication auth, HttpServletRequest req) {
        String reason = body != null && body.get("reason") != null ? String.valueOf(body.get("reason")) : "";
        return TianquanApiResponse.ok(service.rotateClientSecret(ctx.resolve(auth, req), id, reason));
    }

    // ---- Resource Servers ----
    @GetMapping("/oauth/resource-servers")
    public TianquanApiResponse<List<Map<String, Object>>> listResourceServers(
            @RequestParam(required = false) String code, @RequestParam(required = false) String name,
            @RequestParam(required = false) String status, Authentication auth, HttpServletRequest req) {
        return TianquanApiResponse.ok(service.listResourceServers(ctx.resolve(auth, req), code, name, status));
    }

    @PostMapping("/oauth/resource-servers")
    public TianquanApiResponse<Map<String, Object>> createResourceServer(
            @RequestBody Map<String, Object> body, Authentication auth, HttpServletRequest req) {
        return TianquanApiResponse.ok(service.createResourceServer(ctx.resolve(auth, req), body));
    }

    @PutMapping("/oauth/resource-servers/{id}")
    public TianquanApiResponse<Map<String, Object>> updateResourceServer(
            @PathVariable long id, @RequestBody Map<String, Object> body, Authentication auth, HttpServletRequest req) {
        return TianquanApiResponse.ok(service.updateResourceServer(ctx.resolve(auth, req), id, body));
    }

    @DeleteMapping("/oauth/resource-servers/{id}")
    public TianquanApiResponse<Void> deleteResourceServer(@PathVariable long id, Authentication auth, HttpServletRequest req) {
        service.deleteResourceServer(ctx.resolve(auth, req), id);
        return TianquanApiResponse.ok("资源服务器已删除", null);
    }

    // ---- Multi-Device Sessions (Single-Terminal Kick) ----
    @GetMapping("/security/sessions")
    public TianquanApiResponse<List<Map<String, Object>>> listSessions(
            @RequestParam(required = false) String username, @RequestParam(required = false) Long tenantId,
            @RequestParam(required = false) String channel, @RequestParam(required = false) String ip,
            Authentication auth, HttpServletRequest req) {
        return TianquanApiResponse.ok(service.listSessions(ctx.resolve(auth, req), username, tenantId, channel, ip));
    }

    @PostMapping("/security/sessions/{id}/revoke")
    public TianquanApiResponse<Map<String, Object>> revokeSingleSession(
            @PathVariable long id, @RequestBody(required = false) Map<String, Object> body, Authentication auth, HttpServletRequest req) {
        String reason = body != null && body.get("reason") != null ? String.valueOf(body.get("reason")) : "";
        return TianquanApiResponse.ok(service.revokeSingleSession(ctx.resolve(auth, req), id, reason));
    }

    // ---- Signing Keys (JWKS) ----
    @GetMapping("/security/keys")
    public TianquanApiResponse<List<Map<String, Object>>> listKeys(Authentication auth, HttpServletRequest req) {
        return TianquanApiResponse.ok(service.listSigningKeys(ctx.resolve(auth, req)));
    }

    @GetMapping("/security/jwks")
    public Map<String, Object> jwks() {
        return service.publicJwks();
    }

    @PostMapping("/security/keys/rotate")
    public TianquanApiResponse<Map<String, Object>> rotateKey(
            @RequestBody(required = false) Map<String, Object> body, Authentication auth, HttpServletRequest req) {
        String reason = body != null && body.get("reason") != null ? String.valueOf(body.get("reason")) : "";
        return TianquanApiResponse.ok(service.rotateSigningKey(ctx.resolve(auth, req), reason));
    }

    @DeleteMapping("/security/keys/{id}")
    public TianquanApiResponse<Void> revokeKey(
            @PathVariable long id, @RequestParam(required = false) String reason, Authentication auth, HttpServletRequest req) {
        service.revokeSigningKey(ctx.resolve(auth, req), id, reason);
        return TianquanApiResponse.ok("历史签名密钥已吊销", null);
    }
}
