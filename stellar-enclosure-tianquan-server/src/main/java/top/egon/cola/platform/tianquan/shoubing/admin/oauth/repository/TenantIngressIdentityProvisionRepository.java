package top.egon.cola.platform.tianquan.shoubing.admin.oauth.repository;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.net.URI;
import java.time.Clock;
import java.time.temporal.ChronoUnit;
import java.util.Objects;
import java.util.Optional;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.dao.OptimisticLockingFailureException;
import org.springframework.stereotype.Repository;
import top.egon.cola.component.common.id.snowflake.SnowflakeIdGenerator;
import top.egon.cola.platform.tianquan.shoubing.admin.identity.repo.IdentityDirectoryContext;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.dao.TenantIngressIdentityOperationDAO;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.dao.TenantIngressIdentityProvisionDAO;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.bo.OAuthHumanIssuerBindingBO;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.dto.TenantIngressIdentityProvisionDTO;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.dto.TenantIngressIdentityProvisionDTO.ModeEnum;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.dto.TenantIngressIdentityProvisionDTO.ReceiptResult;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.dto.TenantIngressIdentityProvisionDTO.StepEnum;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.po.TenantIngressIdentityBindingPO;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.po.TenantIngressIdentityOperationPO;

@Repository("tenantIngressIdentityProvisionRepository")
@RequiredArgsConstructor(onConstructor_ = @Autowired)
@Slf4j
public class TenantIngressIdentityProvisionRepository {
    private static final String ACTOR = "tenant-ingress";

    private final TenantIngressIdentityProvisionDAO bindings;
    private final TenantIngressIdentityOperationDAO operations;
    private final IdentityDirectoryContext directory;
    @Qualifier("jacksonObjectMapper")
    private final ObjectMapper mapper;
    @Qualifier("idpClock")
    private final Clock clock;

    public Optional<BindingBO> binding(String environment, String code) {
        return directory.withPlatformDirectoryPartition(() ->
                Optional.ofNullable(bindings.selectBinding(partition(), environment, code)).map(this::binding));
    }

    public Optional<BindingBO> lock(String environment, String code) {
        return directory.withPlatformDirectoryPartition(() ->
                Optional.ofNullable(bindings.lockBinding(partition(), environment, code)).map(this::binding));
    }

    public Optional<BindingBO> claim(TenantIngressIdentityProvisionDTO command, String caller) {
        return directory.withPlatformDirectoryPartition(ACTOR, () -> {
            var now = clock.instant().truncatedTo(ChronoUnit.MICROS);
            bindings.claim(TenantIngressIdentityBindingPO.builder()
                    .id(SnowflakeIdGenerator.nextLongId()).tenantId(partition()).version(0L)
                    .createUserId(ACTOR).createTime(now).updateUserId(ACTOR).updateTime(now)
                    .environment(command.environment()).bindingCode(command.bindingCode()).host(command.host())
                    .authHost(command.authHost()).originChangeId(command.originChangeId()).initiatingCaller(caller)
                    .mode(command.mode().code()).adminSubject(command.initialAdminSubject())
                    .desiredRevision(Long.parseLong(command.desiredRevision())).build());
            return lock(command.environment(), command.bindingCode());
        });
    }

    public void update(BindingBO observed, long tenantId, long revision, OAuthHumanIssuerBindingBO facts) {
        directory.withPlatformDirectoryPartition(ACTOR, () -> {
            String content = facts == null ? null : json(facts);
            var updatedAt = clock.instant().truncatedTo(ChronoUnit.MICROS);
            if (bindings.updateOwner(partition(), observed.id(), observed.version(), tenantId, revision,
                    content, ACTOR, updatedAt) != 1) {
                throw new OptimisticLockingFailureException("TENANT_INGRESS_IDENTITY_OWNER_CHANGED");
            }
            return null;
        });
    }

    public Optional<OperationBO> operation(String environment, String code, String changeId, StepEnum step) {
        return directory.withPlatformDirectoryPartition(() -> Optional.ofNullable(
                operations.selectOperation(partition(), environment, code, changeId, step.code()))
                .map(row -> new OperationBO(row.getCommandDigest(), row.getInitiatingCaller(),
                        decode(row.getReceipt(), ReceiptResult.class))));
    }

    public void record(ReceiptResult receipt, String commandDigest, String caller) {
        directory.withPlatformDirectoryPartition(ACTOR, () -> {
            var now = clock.instant().truncatedTo(ChronoUnit.MICROS);
            var row = TenantIngressIdentityOperationPO.builder()
                    .id(SnowflakeIdGenerator.nextLongId()).tenantId(partition()).version(0L)
                    .createUserId(ACTOR).createTime(now).updateUserId(ACTOR).updateTime(now)
                    .environment(receipt.environment()).bindingCode(receipt.bindingCode()).changeId(receipt.changeId())
                    .step(receipt.step().code()).desiredRevision(Long.parseLong(receipt.desiredRevision()))
                    .requestDigest(receipt.requestDigest()).commandDigest(commandDigest).initiatingCaller(caller)
                    .receipt(json(receipt)).build();
            if (operations.appendReceipt(row) != 1) {
                throw new IllegalStateException("TENANT_INGRESS_IDENTITY_RECEIPT_NOT_WRITTEN");
            }
            return null;
        });
    }

    public OAuthHumanIssuerBindingBO forIssuer(URI issuer) {
        return directory.withPlatformDirectoryPartition(() -> Optional.ofNullable(
                bindings.selectByAuthHost(partition(), issuer.getHost()))
                .map(this::binding).map(BindingBO::facts)
                .filter(value -> value.issuer().toASCIIString().equals(issuer.toASCIIString())).orElse(null));
    }

    public OAuthHumanIssuerBindingBO forTenant(long tenantId) {
        return directory.withPlatformDirectoryPartition(() -> Optional.ofNullable(
                bindings.selectByIdentityTenant(partition(), tenantId))
                .map(this::binding).map(BindingBO::facts).orElse(null));
    }

    private BindingBO binding(TenantIngressIdentityBindingPO row) {
        var facts = row.getAppFacts() == null ? null : decode(row.getAppFacts(), OAuthHumanIssuerBindingBO.class);
        if (facts != null && (!Objects.equals(row.getIdentityTenantId(), facts.tenantId())
                || !("https://" + row.getAuthHost()).equals(facts.issuer().toASCIIString())
                || facts.clients().stream().anyMatch(client -> client.resourceOwner() == null))) {
            throw new IllegalStateException("TENANT_INGRESS_IDENTITY_BINDING_CORRUPT");
        }
        return new BindingBO(row.getId(), row.getVersion(), row.getEnvironment(), row.getBindingCode(), row.getHost(),
                row.getAuthHost(), row.getOriginChangeId(), row.getInitiatingCaller(), ModeEnum.fromCode(row.getMode()),
                row.getAdminSubject(), row.getIdentityTenantId(), row.getDesiredRevision(), facts);
    }

    private long partition() {
        return directory.directoryPartitionId();
    }

    private String json(Object value) {
        try {
            return mapper.writeValueAsString(value);
        } catch (JsonProcessingException failure) {
            throw new IllegalStateException("TENANT_INGRESS_IDENTITY_STATE_ENCODE_FAILED", failure);
        }
    }

    private <T> T decode(String content, Class<T> type) {
        try {
            return mapper.readValue(content, type);
        } catch (JsonProcessingException failure) {
            throw new IllegalStateException("TENANT_INGRESS_IDENTITY_STATE_DECODE_FAILED", failure);
        }
    }

    public record BindingBO(long id, long version, String environment, String code, String host, String authHost,
            String originChangeId, String caller, ModeEnum mode, String adminSubject, Long identityTenantId,
            long revision, OAuthHumanIssuerBindingBO facts) {
    }

    public record OperationBO(String commandDigest, String caller, ReceiptResult receipt) {
    }
}
