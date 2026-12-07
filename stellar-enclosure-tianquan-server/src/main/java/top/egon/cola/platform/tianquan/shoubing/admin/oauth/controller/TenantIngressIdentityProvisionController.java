package top.egon.cola.platform.tianquan.shoubing.admin.oauth.controller;

import java.util.Map;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestAttribute;
import org.springframework.web.bind.annotation.RestController;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.controller.filter.OAuthAuthorityAuthenticationFilter;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.dto.TenantIngressIdentityProvisionDTO;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.dto.TenantIngressIdentityProvisionDTO.ReceiptResult;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.dto.TenantIngressIdentityProvisionDTO.VerifyQuery;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.service.impl.OAuthAuthorityService.Caller;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.service.impl.TenantIngressIdentityProvisionService;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.service.impl.TenantIngressIdentityProvisionService.ProvisioningException;

@RestController("tenantIngressIdentityProvisionController")
@io.swagger.v3.oas.annotations.Hidden
@Slf4j
@RequiredArgsConstructor(onConstructor_ = @Autowired)
public class TenantIngressIdentityProvisionController {
    private final TenantIngressIdentityProvisionService service;

    @PostMapping(path = TenantIngressIdentityProvisionDTO.VALIDATE_PATH, produces = "application/json")
    public ReceiptResult validate(@RequestAttribute(OAuthAuthorityAuthenticationFilter.PROVISION_CALLER_ATTRIBUTE) Caller caller,
            @RequestAttribute(OAuthAuthorityAuthenticationFilter.PROVISION_BODY_ATTRIBUTE) TenantIngressIdentityProvisionDTO command) {
        return service.validate(caller, command);
    }

    @PostMapping(path = TenantIngressIdentityProvisionDTO.EXECUTE_PATH, produces = "application/json")
    public ReceiptResult execute(@RequestAttribute(OAuthAuthorityAuthenticationFilter.PROVISION_CALLER_ATTRIBUTE) Caller caller,
            @RequestAttribute(OAuthAuthorityAuthenticationFilter.PROVISION_BODY_ATTRIBUTE) TenantIngressIdentityProvisionDTO command) {
        return service.execute(caller, command);
    }

    @PostMapping(path = TenantIngressIdentityProvisionDTO.VERIFY_PATH, produces = "application/json")
    public ReceiptResult verify(@RequestAttribute(OAuthAuthorityAuthenticationFilter.PROVISION_CALLER_ATTRIBUTE) Caller caller,
            @RequestAttribute(OAuthAuthorityAuthenticationFilter.PROVISION_BODY_ATTRIBUTE) VerifyQuery query) {
        return service.verify(caller, query);
    }

    @ExceptionHandler(ProvisioningException.class)
    ResponseEntity<Map<String, String>> reject(ProvisioningException failure) {
        return error(failure.status(), failure.getMessage());
    }

    @ExceptionHandler({DataAccessException.class, IllegalStateException.class, OAuth2AuthenticationException.class})
    ResponseEntity<Map<String, String>> unavailable(Exception failure) {
        log.warn("Tenant ingress owner authority unavailable type={}", failure.getClass().getSimpleName());
        return error(HttpStatus.SERVICE_UNAVAILABLE, "TENANT_INGRESS_IDENTITY_UNAVAILABLE");
    }

    private static ResponseEntity<Map<String, String>> error(HttpStatus status, String code) {
        return ResponseEntity.status(status).header("Cache-Control", "no-store")
                .body(Map.of("error", code, "error_description", "Request rejected"));
    }
}
