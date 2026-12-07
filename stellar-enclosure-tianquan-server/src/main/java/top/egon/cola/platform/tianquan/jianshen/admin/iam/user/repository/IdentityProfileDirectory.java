package top.egon.cola.platform.tianquan.jianshen.admin.iam.user.repository;

import io.grpc.Status;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;
import top.egon.cola.component.rpc.annotation.EgonRpcReference;
import top.egon.cola.platform.tianquan.shoubing.rpc.contract.IdentityDirectoryRpc;
import top.egon.cola.platform.tianquan.shoubing.rpc.contract.proto.v1.BatchGetIdentityProfilesRequest;
import top.egon.cola.platform.tianquan.shoubing.rpc.contract.proto.v1.BatchGetIdentityProfilesResponse;
import top.egon.cola.platform.tianquan.shoubing.rpc.contract.proto.v1.IdentityProfile;

import top.egon.cola.platform.tianquan.shoubing.rpc.contract.proto.v1.BatchGetTenantIdentityProfilesRequest;
import top.egon.cola.platform.tianquan.shoubing.rpc.contract.proto.v1.FindTenantIdentityByMobileRequest;
import top.egon.cola.platform.tianquan.shoubing.rpc.contract.proto.v1.SearchTenantIdentitySubjectsRequest;
import top.egon.cola.platform.tianquan.shoubing.rpc.contract.proto.v1.TenantIdentityProfile;
import top.egon.cola.platform.tianquan.jianshen.core.rule.Rbac3RuleViolation;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Optional;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Read-only adapter for Tianquan-Shoubing identity lookups, including tenant-scoped personnel data.
 */
@Slf4j
@Component("identityProfileDirectory")
public final class IdentityProfileDirectory {

    private static final int MAX_SUBJECTS = 100;

    @EgonRpcReference(
            bindingId = "shoubing-identity-directory",
            group = "tianquan-shoubing",
            version = "1.0.0",
            timeoutMs = 5_000,
            retries = 0)
    private IdentityDirectoryRpc rpc;

    public IdentityProfileDirectory() {
    }

    IdentityProfileDirectory(IdentityDirectoryRpc rpc) {
        this.rpc = Objects.requireNonNull(rpc, "rpc");
    }

    /**
     * Resolves a bounded batch of Tianquan-Shoubing profiles and converts transport failures to an unavailable
     * result. The returned data is never written to an RBAC entity.
     */
    public BatchResult batchGet(Collection<String> subjects) {
        List<String> normalized = subjects(subjects);
        if (normalized.isEmpty()) {
            return BatchResult.available(Map.of(), Set.of());
        }
        IdentityDirectoryRpc client = rpc;
        if (client == null) {
            return BatchResult.unavailable();
        }
        try {
            BatchGetIdentityProfilesResponse response = client
                    .batchGetIdentityProfiles(BatchGetIdentityProfilesRequest.newBuilder()
                            .addAllSubjects(normalized)
                            .build());
            return map(response, normalized);
        } catch (RuntimeException failure) {
            log.debug("Tianquan-Shoubing profile batch RPC failed: status={}",
                    Status.fromThrowable(failure).getCode());
            return BatchResult.unavailable();
        }
    }

    public Optional<TenantIdentityProfile> findTenantIdentityByMobile(long tenantId, String mobile) {
        return rpcCall(() -> {
            var response = rpc.findTenantIdentityByMobile(FindTenantIdentityByMobileRequest.newBuilder()
                    .setTenantId(Long.toString(tenantId)).setMobile(mobile).build());
            if (!response.hasProfile()) return Optional.empty();
            if (response.getProfile().getSubject().isBlank() || !response.getProfile().hasMobile()) {
                throw unavailable();
            }
            return Optional.of(response.getProfile());
        });
    }

    public Map<String, TenantIdentityProfile> batchTenantProfiles(long tenantId, Collection<String> identities) {
        List<String> requested = subjects(identities);
        if (requested.isEmpty()) return Map.of();
        return rpcCall(() -> {
            var response = rpc.batchGetTenantIdentityProfiles(BatchGetTenantIdentityProfilesRequest.newBuilder()
                    .setTenantId(Long.toString(tenantId)).addAllSubjects(requested).build());
            var remaining = new LinkedHashSet<>(requested);
            var profiles = new LinkedHashMap<String, TenantIdentityProfile>();
            for (var profile : response.getProfilesList()) {
                if (!remaining.remove(profile.getSubject())) throw unavailable();
                profiles.put(profile.getSubject(), profile);
            }
            for (String missing : response.getMissingSubjectsList()) {
                if (!remaining.remove(missing)) throw unavailable();
            }
            if (!remaining.isEmpty()) throw unavailable();
            return Map.copyOf(profiles);
        });
    }

    public static boolean supportsTenantSubject(String subject) {
        return subject != null && !subject.isBlank() && subject.length() <= 64 && subject.equals(subject.trim())
                && subject.chars().noneMatch(Character::isISOControl);
    }

    public SubjectPageVO searchTenantSubjects(long tenantId, String query, String after, int size) {
        return rpcCall(() -> {
            var response = rpc.searchTenantIdentitySubjects(SearchTenantIdentitySubjectsRequest.newBuilder()
                    .setTenantId(Long.toString(tenantId)).setQuery(query).setAfterSubject(after).setSize(size).build());
            var found = response.getSubjectsList();
            String previous = after;
            if (found.size() > size) throw unavailable();
            for (String subject : found) {
                if (!supportsTenantSubject(subject) || Arrays.compareUnsigned(subject.getBytes(StandardCharsets.UTF_8),
                        previous.getBytes(StandardCharsets.UTF_8)) <= 0) {
                    throw unavailable();
                }
                previous = subject;
            }
            String next = response.getNextAfterSubject();
            if (response.getHasMore() ? found.isEmpty() || !next.equals(previous) : !next.isEmpty()) {
                throw unavailable();
            }
            return new SubjectPageVO(found, next, response.getHasMore());
        });
    }

    private <T> T rpcCall(java.util.function.Supplier<T> operation) {
        if (rpc == null) throw unavailable();
        try {
            return operation.get();
        } catch (Rbac3RuleViolation error) {
            throw error;
        } catch (RuntimeException error) {
            var status = Status.fromThrowable(error).getCode();
            log.debug("Tenant identity directory read failed: {}", status);
            if (status == Status.Code.INVALID_ARGUMENT) {
                throw new Rbac3RuleViolation("REQUEST_INVALID");
            }
            throw unavailable();
        }
    }

    private static Rbac3RuleViolation unavailable() {
        return new Rbac3RuleViolation("DIRECTORY_RUNTIME_UNAVAILABLE");
    }

    public record SubjectPageVO(List<String> subjects, String next, boolean hasMore) {
        public SubjectPageVO { subjects = List.copyOf(subjects); }
    }

    private BatchResult map(
            BatchGetIdentityProfilesResponse response,
            List<String> requested) {
        if (response == null
                || response.getProfilesCount() != requested.size() - response.getMissingSubjectsCount()) {
            return BatchResult.unavailable();
        }
        Map<String, Profile> profiles = new LinkedHashMap<>();
        for (IdentityProfile profile : response.getProfilesList()) {
            if (profile.getSubject().isBlank()
                    || profiles.putIfAbsent(
                    profile.getSubject(),
                    new Profile(
                            profile.getSubject(),
                            profile.getUsername(),
                            profile.getDisplayName(),
                            profile.getStatus(),
                            profile.getVersion())) != null) {
                return BatchResult.unavailable();
            }
        }
        Set<String> missing = new LinkedHashSet<>(
                response.getMissingSubjectsList());
        if (missing.size() != response.getMissingSubjectsCount()
                || missing.stream().anyMatch(String::isBlank)
                || !requested.containsAll(profiles.keySet())
                || !requested.containsAll(missing)
                || profiles.keySet().stream().anyMatch(missing::contains)) {
            return BatchResult.unavailable();
        }
        return BatchResult.available(profiles, missing);
    }

    private List<String> subjects(Collection<String> values) {
        Objects.requireNonNull(values, "subjects");
        if (values.size() > MAX_SUBJECTS) {
            throw new IllegalArgumentException("subjects must not exceed 100");
        }
        LinkedHashSet<String> normalized = new LinkedHashSet<>();
        for (String value : values) {
            if (value == null || value.isBlank()
                    || !value.equals(value.trim())) {
                throw new IllegalArgumentException(
                        "subjects must contain non-blank values");
            }
            if (!normalized.add(value)) {
                throw new IllegalArgumentException(
                        "subjects must not contain duplicates");
            }
        }
        return List.copyOf(normalized);
    }

    public record Profile(
            String subject,
            String username,
            String displayName,
            String status,
            long version) {
    }

    public record BatchResult(
            Map<String, Profile> profiles,
            Set<String> missingSubjects,
            boolean available) {

        public BatchResult {
            profiles = Map.copyOf(Objects.requireNonNull(profiles, "profiles"));
            missingSubjects = Set.copyOf(
                    Objects.requireNonNull(missingSubjects, "missingSubjects"));
        }

        public static BatchResult available(
                Map<String, Profile> profiles,
                Set<String> missingSubjects) {
            return new BatchResult(profiles, missingSubjects, true);
        }

        public static BatchResult unavailable() {
            return new BatchResult(Map.of(), Set.of(), false);
        }
    }
}
