package top.egon.cola.platform.tianquan.jianshen.admin.authorization.runtime.portal;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.dao.DataAccessException;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.web.filter.OncePerRequestFilter;
import top.egon.cola.component.common.core.pojo.ResultRecord;
import top.egon.cola.platform.tianquan.jianshen.admin.authorization.runtime.catalog.PermissionRuntimeExceptionHandler;
import top.egon.cola.platform.tianquan.jianshen.core.rule.Rbac3RuleViolation;
import top.egon.cola.platform.tianquan.shoubing.contract.IdentityPrincipal;
import top.egon.cola.platform.tianquan.shoubing.starter.ingress.TenantIngressRequestContextVO;

/** Writes the finite self-view after the dedicated Portal security chain has authorized the request. */
@Slf4j
@RequiredArgsConstructor
public final class PortalDirectoryEndpoint extends OncePerRequestFilter {
    private static final PathPatternRequestMatcher GET_DIRECTORY = PathPatternRequestMatcher.withDefaults()
            .matcher(HttpMethod.GET, PortalDirectoryMetadata.PATH);

    private final PortalDirectoryDeploymentPolicy policy;
    private final PortalDirectoryService directory;
    private final ObjectMapper mapper;
    private final PermissionRuntimeExceptionHandler errors = new PermissionRuntimeExceptionHandler();

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return !GET_DIRECTORY.matches(request);
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        var principal = (IdentityPrincipal) SecurityContextHolder.getContext().getAuthentication().getPrincipal();
        int status = HttpServletResponse.SC_OK;
        ResultRecord<?> result;
        try {
            policy.requireActive(principal.expiresAt());
            var ingress = TenantIngressRequestContextVO.find(request);
            result = ResultRecord.success(json(ingress.isPresent()
                    ? directory.current(principal, ingress.get()) : directory.current(principal)));
        } catch (Rbac3RuleViolation failure) {
            var error = errors.rule("DIRECTORY_RUNTIME_UNAVAILABLE".equals(failure.reasonCode())
                    ? new Rbac3RuleViolation("AUTH_RUNTIME_UNAVAILABLE") : failure);
            status = error.getStatusCode().value();
            result = error.getBody();
        } catch (DataAccessException failure) {
            var error = errors.databaseUnavailable(failure);
            status = error.getStatusCode().value();
            result = error.getBody();
        }
        byte[] body = mapper.writeValueAsBytes(result);
        response.setStatus(status);
        response.setHeader(HttpHeaders.CACHE_CONTROL, CacheControl.noStore().getHeaderValue());
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.getOutputStream().write(body);
    }

    private JsonNode json(PortalDirectoryView directory) {
        var data = mapper.createObjectNode();
        data.put("tenantId", directory.tenantId());
        data.put("subject", directory.subject());
        data.put("expiresAt", directory.expiresAt());
        var applications = data.putArray("applications");
        for (var application : directory.applications()) {
            applications.addObject().put("applicationCode", application.applicationCode());
        }
        return data;
    }
}
