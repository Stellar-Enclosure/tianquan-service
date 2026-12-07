package top.egon.cola.platform.tianquan.jianshen.admin.iam.user.service;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Positive;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.validation.annotation.Validated;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.organization.domain.vo.DirectoryPageVO;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.converter.UserDirectoryViewConverter;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.converter.UserDirectoryViewConverter.MemberProjectionBO;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.domain.dto.LoginAccountCandidateQueryDTO;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.domain.po.UserPO;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.domain.vo.LoginAccountCandidatesVO;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.domain.vo.LoginAccountCandidatesVO.LoginAccountCandidateVO;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.domain.vo.PersonnelOptionsVO;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.domain.vo.UserDirectoryVO;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.repository.IdentityProfileDirectory;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.repository.UserPersonnelRepository;
import top.egon.cola.platform.tianquan.jianshen.admin.iam.user.domain.dto.UserPersonnelQueryDTO;
import top.egon.cola.platform.tianquan.jianshen.admin.shared.domain.DatabaseClock;
import top.egon.cola.platform.tianquan.jianshen.core.rule.Rbac3RuleViolation;
import top.egon.cola.platform.tianquan.shoubing.rpc.contract.proto.v1.TenantIdentityProfile;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;

@Slf4j
@Service("userPersonnelQueryService")
@RequiredArgsConstructor(onConstructor_ = @Autowired)
@Validated
public class UserPersonnelQueryService {
    private static final int SEARCH_BATCH = 500;
    private static final int PROFILE_BATCH = 100;

    @Qualifier("jpaUserPersonnelRepository")
    private final UserPersonnelRepository repository;
    @Qualifier("identityProfileDirectory")
    private final IdentityProfileDirectory identityDirectory;
    @Qualifier("jpaDatabaseClock")
    private final DatabaseClock clock;
    @Qualifier("userDirectoryViewConverterImpl")
    private final UserDirectoryViewConverter converter;

    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ)
    public DirectoryPageVO<UserDirectoryVO> find(@Positive long tenant, @NotNull @Valid UserPersonnelQueryDTO filter, int page, int size) {
        if (page < 0 || size < 1 || size > 200 || (long) page * size > Integer.MAX_VALUE) {
            throw new Rbac3RuleViolation("REQUEST_INVALID");
        }
        int offset = page * size;
        Instant now = clock.transactionNow();
        var local = repository.local(tenant, filter, offset, size, now);
        var pageRows = new ArrayList<>(local.items());
        long total = local.total();
        if (filter.keyword() != null) {
            String after = "";
            long started = System.nanoTime();
            while (true) {
                if (System.nanoTime() - started > java.time.Duration.ofSeconds(25).toNanos()) {
                    throw new Rbac3RuleViolation("DIRECTORY_RUNTIME_UNAVAILABLE");
                }
                var remote = identityDirectory.searchTenantSubjects(tenant, filter.keyword(), after, SEARCH_BATCH);
                var matches = repository.matchingRemoteOnly(tenant, filter, remote.subjects(), now);
                for (String subject : remote.subjects()) {
                    UserPO match = matches.get(subject);
                    if (match != null) {
                        if (total >= offset && pageRows.size() < size) pageRows.add(match);
                        total++;
                    }
                }
                if (!remote.hasMore()) break;
                after = remote.next();
            }
        }
        return new DirectoryPageVO<>(project(tenant, pageRows, now), page, size, total);
    }

    public UserDirectoryVO findOne(@Positive long tenant, @Positive long member) {
        UserPO row = repository.requireMember(tenant, member);
        return project(tenant, List.of(row), clock.transactionNow()).getFirst();
    }

    public PersonnelOptionsVO options(@Positive long tenant) {
        return repository.options(tenant, clock.transactionNow());
    }

    public LoginAccountCandidatesVO candidates(@Positive long tenant, @NotNull @Valid LoginAccountCandidateQueryDTO request) {
        UserPO current = request.currentUserId() == null ? null
                : repository.requireMember(tenant, Long.parseLong(request.currentUserId()));
        var profile = identityDirectory.findTenantIdentityByMobile(tenant, request.mobile().trim());
        if (profile.isEmpty()) return new LoginAccountCandidatesVO(List.of());
        var candidate = profile.get();
        var found = repository.findMemberBySubject(tenant, candidate.getSubject());
        String availability;
        if (!"ACTIVE".equals(candidate.getStatus())) availability = "ACCOUNT_INACTIVE";
        else if (current != null && current.getIdentitySub().equals(candidate.getSubject())) availability = "CURRENT_ACCOUNT";
        else if (found.isPresent()) availability = "ALREADY_BOUND";
        else availability = "AVAILABLE";
        return new LoginAccountCandidatesVO(List.of(new LoginAccountCandidateVO(candidate.getSubject(),
                candidate.getUsername(), candidate.getDisplayName(), candidate.getMobile(),
                candidate.hasAvatarUrl() ? candidate.getAvatarUrl() : null, candidate.getStatus(), availability,
                found.map(UserPO::getEmployeeNo).orElse(null))));
    }

    private List<UserDirectoryVO> project(long tenant, List<UserPO> members, Instant now) {
        if (members.isEmpty()) return List.of();
        var placement = repository.placements(tenant, members.stream().map(UserPO::getId).toList(), now);
        // Historical subjects can predate the identity service's length and character limits.
        var subjects = members.stream().map(UserPO::getIdentitySub)
                .filter(IdentityProfileDirectory::supportsTenantSubject)
                .distinct().toList();
        var profiles = new HashMap<String, TenantIdentityProfile>();
        for (int offset = 0; offset < subjects.size(); offset += PROFILE_BATCH) {
            profiles.putAll(identityDirectory.batchTenantProfiles(tenant,
                    subjects.subList(offset, Math.min(offset + PROFILE_BATCH, subjects.size()))));
        }
        return members.stream().map(member -> converter.toTarget(
                new MemberProjectionBO(member, profiles.get(member.getIdentitySub()), placement.get(member.getId())))).toList();
    }
}
