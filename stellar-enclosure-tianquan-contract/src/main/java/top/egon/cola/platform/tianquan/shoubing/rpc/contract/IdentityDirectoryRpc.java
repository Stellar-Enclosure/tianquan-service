package top.egon.cola.platform.tianquan.shoubing.rpc.contract;

import top.egon.cola.component.rpc.annotation.EgonRpcMethod;
import top.egon.cola.component.rpc.annotation.EgonRpcService;
import top.egon.cola.platform.tianquan.shoubing.rpc.contract.proto.v1.BatchGetIdentityProfilesRequest;
import top.egon.cola.platform.tianquan.shoubing.rpc.contract.proto.v1.BatchGetIdentityProfilesResponse;
import top.egon.cola.platform.tianquan.shoubing.rpc.contract.proto.v1.GetTenantMembershipRequest;
import top.egon.cola.platform.tianquan.shoubing.rpc.contract.proto.v1.GetTenantMembershipResponse;
import top.egon.cola.platform.tianquan.shoubing.rpc.contract.proto.v1.IdentityDirectoryServiceGrpc;
import top.egon.cola.platform.tianquan.shoubing.rpc.contract.proto.v1.FindTenantIdentityByMobileRequest;
import top.egon.cola.platform.tianquan.shoubing.rpc.contract.proto.v1.FindTenantIdentityByMobileResponse;
import top.egon.cola.platform.tianquan.shoubing.rpc.contract.proto.v1.BatchGetTenantIdentityProfilesRequest;
import top.egon.cola.platform.tianquan.shoubing.rpc.contract.proto.v1.BatchGetTenantIdentityProfilesResponse;
import top.egon.cola.platform.tianquan.shoubing.rpc.contract.proto.v1.SearchTenantIdentitySubjectsRequest;
import top.egon.cola.platform.tianquan.shoubing.rpc.contract.proto.v1.SearchTenantIdentitySubjectsResponse;

/**
 * Read-only Tianquan-Shoubing identity directory contract for RBAC profile enrichment.
 */
@EgonRpcService(
        grpcClass = IdentityDirectoryServiceGrpc.class,
        group = IdentityDirectoryRpc.GROUP,
        version = IdentityDirectoryRpc.VERSION
)
public interface IdentityDirectoryRpc {

    String GROUP = "tianquan-shoubing";

    String VERSION = "1.0.0";

    /**
     * Resolves the minimal display profile for a bounded subject batch.
     */
    @EgonRpcMethod(name = "BatchGetIdentityProfiles")
    BatchGetIdentityProfilesResponse batchGetIdentityProfiles(
            BatchGetIdentityProfilesRequest request);

    /**
     * Resolves one tenant membership fact without exposing RBAC identifiers or policy data.
     */
    @EgonRpcMethod(name = "GetTenantMembership", idempotent = true)
    GetTenantMembershipResponse getTenantMembership(
            GetTenantMembershipRequest request);

    @EgonRpcMethod(name = "FindTenantIdentityByMobile")
    FindTenantIdentityByMobileResponse findTenantIdentityByMobile(FindTenantIdentityByMobileRequest request);

    @EgonRpcMethod(name = "BatchGetTenantIdentityProfiles")
    BatchGetTenantIdentityProfilesResponse batchGetTenantIdentityProfiles(BatchGetTenantIdentityProfilesRequest request);

    @EgonRpcMethod(name = "SearchTenantIdentitySubjects")
    SearchTenantIdentitySubjectsResponse searchTenantIdentitySubjects(SearchTenantIdentitySubjectsRequest request);
}
