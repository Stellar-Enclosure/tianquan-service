package top.egon.cola.platform.tianquan.jianshen.admin.authorization.provisioning.controller;

import jakarta.persistence.PersistenceException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Validator;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.dao.DataAccessException;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.transaction.TransactionException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;
import top.egon.cola.platform.tianquan.jianshen.admin.authorization.provisioning.domain.AuthorizationProvisionCommandDTO;
import top.egon.cola.platform.tianquan.jianshen.admin.authorization.provisioning.domain.AuthorizationProvisionProperties;
import top.egon.cola.platform.tianquan.jianshen.admin.authorization.provisioning.domain.AuthorizationProvisionReceiptVO;
import top.egon.cola.platform.tianquan.jianshen.admin.authorization.provisioning.service.AuthorizationProvisionService;
import top.egon.cola.platform.tianquan.jianshen.admin.config.security.AuthorizationProvisionConnectorConfiguration;
import top.egon.cola.platform.tianquan.jianshen.admin.config.security.AuthorizationProvisionSecurityConfiguration;
import top.egon.cola.platform.tianquan.jianshen.admin.registration.catalog.domain.convertor.PermissionCatalogJson;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.PermissionManifest;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.ResourceAccess;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.ResourceType;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.annotation.LocalizedText;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.annotation.PermissionMessage;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.annotation.PermissionResource;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Map;

@Slf4j
@RestController("authorizationProvisionController")
@PermissionMessage(pageCode = "permission.runtime", key = "tenantIngressAuthorizationProvision", defaultLocale = "en",
        defaults = @LocalizedText(locale = "en", text = "Execute tenant ingress authorization provisioning"))
@RequiredArgsConstructor(onConstructor_ = @Autowired)
public class AuthorizationProvisionController {

    public static final String PATH = "/internal/v1/tenant-ingress/authorization-provisions:execute";
    private static final int MAX_REQUEST_BYTES = 8192;

    private final AuthorizationProvisionProperties properties;
    private final AuthorizationProvisionService service;
    private final PermissionCatalogJson json;
    @Qualifier("defaultValidator")
    private final Validator validator;

    @PostMapping(path = PATH, consumes = MediaType.APPLICATION_JSON_VALUE, produces = MediaType.APPLICATION_JSON_VALUE)
    @PermissionResource(key = "tianquan-jianshen.api.tenantIngress.authorizationProvision",
            type = ResourceType.API, access = ResourceAccess.INTERNAL, labelPage = "permission.runtime",
            labelKey = "tenantIngressAuthorizationProvision", allowedPrincipals = PermissionManifest.PrincipalType.SERVICE,
            oauthScopes = AuthorizationProvisionProperties.EXECUTE_SCOPE)
    public AuthorizationProvisionReceiptVO execute(HttpServletRequest request, Authentication authentication) {
        if (!AuthorizationProvisionConnectorConfiguration.isOwnerTransport(request)) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "AUTHORIZATION_PROVISION_DENIED");
        }
        var principal = AuthorizationProvisionSecurityConfiguration.caller(authentication, properties)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.FORBIDDEN, "AUTHORIZATION_PROVISION_DENIED"));
        var command = readCommand(request);
        if (!principal.sourceEnvironment().equals(command.environment())) {
            throw new ResponseStatusException(HttpStatus.FORBIDDEN, "AUTHORIZATION_PROVISION_DENIED");
        }
        return service.execute(command, properties.environments().get(command.environment()), principal.clientId());
    }

    private AuthorizationProvisionCommandDTO readCommand(HttpServletRequest request) {
        try {
            byte[] bytes = request.getInputStream().readNBytes(MAX_REQUEST_BYTES + 1);
            if (bytes.length > MAX_REQUEST_BYTES) throw invalidCommand();
            String contents = new String(bytes, StandardCharsets.UTF_8);
            var wire = json.readObject(contents);
            if (wire == null) throw invalidCommand();
            if ((wire.containsKey("policyProfileVersion") || wire.containsKey("policyProfileDigest"))
                    && (!Integer.valueOf(AuthorizationProvisionCommandDTO.POLICY_PROFILE_VERSION)
                            .equals(wire.get("policyProfileVersion")) || !(wire.get("policyProfileDigest") instanceof String))) {
                throw invalidCommand();
            }
            var command = json.read(contents, AuthorizationProvisionCommandDTO.class);
            if (command == null || !validator.validate(command).isEmpty()) throw invalidCommand();
            return command;
        } catch (IOException | IllegalArgumentException invalid) {
            throw invalidCommand();
        }
    }

    @ExceptionHandler(ResponseStatusException.class)
    ResponseEntity<Map<String, String>> failure(ResponseStatusException failure) {
        return ResponseEntity.status(failure.getStatusCode()).body(Map.of("code", failure.getReason()));
    }

    @ExceptionHandler({DataAccessException.class, PersistenceException.class, TransactionException.class})
    ResponseEntity<Map<String, String>> persistenceFailure(RuntimeException failure) {
        log.warn("Tenant ingress authorization persistence unavailable ({})", failure.getClass().getSimpleName());
        return ResponseEntity.status(HttpStatus.SERVICE_UNAVAILABLE)
                .body(Map.of("code", "AUTHORIZATION_PROVISION_UNAVAILABLE"));
    }

    private static ResponseStatusException invalidCommand() {
        return new ResponseStatusException(HttpStatus.BAD_REQUEST, "AUTHORIZATION_PROVISION_REQUEST_INVALID");
    }
}
