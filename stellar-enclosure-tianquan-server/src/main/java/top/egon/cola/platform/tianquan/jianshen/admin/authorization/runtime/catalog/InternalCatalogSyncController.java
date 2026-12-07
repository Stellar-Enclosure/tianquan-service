package top.egon.cola.platform.tianquan.jianshen.admin.authorization.runtime.catalog;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import top.egon.cola.component.common.core.pojo.ResultRecord;
import top.egon.cola.component.yuheng.openapi.annotation.EgonApiCatalog;
import top.egon.cola.component.yuheng.openapi.annotation.EgonGatewayPolicy;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.CatalogSyncRequest;
import top.egon.cola.platform.tianquan.jianshen.contract.permission.CatalogSyncResult;
import top.egon.cola.platform.tianquan.shoubing.contract.ServiceIdentityPrincipal;

import java.util.Objects;

/**
 * Internal idempotent startup catalog sync endpoint.
 *
 * <p>Accepts permission declarations directly from running services without requiring
 * artifact/manifest SHA-256 digests, qualification IDs, or CAS active revision tokens.</p>
 */
@RestController
@RequestMapping("/internal/v1/catalog")
@Tag(name = "internal-catalog-sync", description = "内部启动权限目录幂等同步接口")
@EgonApiCatalog(
        businessDomainCode = "xingyuan",
        businessDomainName = "平台治理域",
        entityDomainCode = "tianquan-jianshen",
        entityDomainName = "RBAC3权限实体域",
        interfaceGroupCode = "internal-catalog-sync"
)
public class InternalCatalogSyncController {

    private final CatalogSyncService catalogSyncService;

    public InternalCatalogSyncController(CatalogSyncService catalogSyncService) {
        this.catalogSyncService = Objects.requireNonNull(catalogSyncService, "catalogSyncService");
    }

    @PostMapping(value = "/sync", consumes = "application/json", produces = "application/json")
    @Operation(
            operationId = "tianquan-jianshen-internal-catalog-sync-v1",
            summary = "服务启动时幂等同步权限目录",
            tags = {"tianquan-jianshen", "internal", "catalog"}
    )
    @EgonGatewayPolicy(exposure = EgonGatewayPolicy.Exposure.INTERNAL)
    public ResultRecord<CatalogSyncResult> sync(@Valid @RequestBody CatalogSyncRequest request) {
        ServiceIdentityPrincipal principal = currentServicePrincipal();
        String effectiveTenantId = request.tenantId();
        if ((effectiveTenantId == null || effectiveTenantId.isBlank()) && principal != null) {
            effectiveTenantId = principal.tenantId();
        }
        CatalogSyncRequest effectiveRequest = Objects.equals(effectiveTenantId, request.tenantId())
                ? request
                : new CatalogSyncRequest(request.appCode(), effectiveTenantId, request.permissions());
        String actor = (principal != null && principal.clientId() != null && !principal.clientId().isBlank())
                ? principal.clientId()
                : "catalog-sync";
        return ResultRecord.success(catalogSyncService.sync(effectiveRequest, actor));
    }

    private static ServiceIdentityPrincipal currentServicePrincipal() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication != null && authentication.getPrincipal() instanceof ServiceIdentityPrincipal service) {
            return service;
        }
        return null;
    }
}
