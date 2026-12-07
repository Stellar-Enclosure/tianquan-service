package top.egon.cola.platform.tianquan.shoubing.admin.support.bootstrap;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Map;
import java.util.List;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.service.impl.OAuthRealmBootstrapService;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.bo.TrustedRealmBO;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.domain.enums.RealmTypeEnum;
import top.egon.cola.platform.tianquan.shoubing.admin.oauth.repository.OAuthRealmRepository;
import top.egon.cola.platform.tianquan.shoubing.admin.tenant.domain.bo.IdentityTenantBO;
import top.egon.cola.platform.tianquan.shoubing.admin.tenant.service.TenantService;
import top.egon.cola.platform.tianquan.shoubing.admin.token.repository.OAuthSigningKeyRepository;
import top.egon.cola.platform.tianquan.shoubing.core.identity.IdentityUserStatus;
import top.egon.cola.platform.tianquan.shoubing.core.port.IdentityUserStore;

/** Explicit one-shot initial authority preparation, using the existing native owners. */
public final class IdentityAuthorityBootstrapCli {
    public static final String COMMAND = "bootstrap-identity-authority";

    private IdentityAuthorityBootstrapCli() { }

    public record InputDTO(String connectionFile, String username, String passwordFile,
            String tenantCode, String tenantName) { }

    public static int run(String[] args) {
        try {
            if (args.length != 5 || !COMMAND.equals(args[0]) || !"--command-file".equals(args[1])
                    || !"--receipt-file".equals(args[3])) throw PermissionBootstrapFiles.rejected();
            var mapper = PermissionIdentityBootstrapCli.mapper();
            var input = mapper.readValue(PermissionBootstrapFiles.read(PermissionBootstrapFiles.path(args[2]), 16384),
                    InputDTO.class);
            validate(input);
            var connection = mapper.readValue(PermissionBootstrapFiles.read(
                    PermissionBootstrapFiles.path(input.connectionFile()), 16384),
                    PermissionIdentityBootstrapCommand.Connection.class);
            PermissionIdentityBootstrapCli.validateConnection(connection);
            Path receiptFile = PermissionBootstrapFiles.path(args[4]);
            PermissionBootstrapFiles.directory(receiptFile.getParent());
            byte[] password = PermissionBootstrapFiles.read(PermissionBootstrapFiles.path(input.passwordFile()), 4096);
            try (var context = PermissionIdentityBootstrapCli.context(connection, "initial-identity-authority")) {
                context.register(
                        top.egon.cola.platform.tianquan.shoubing.admin.identity.repository.IdentityCredentialRepository.class,
                        top.egon.cola.platform.tianquan.shoubing.admin.identity.domain.converter.IdentityCredentialConverterImpl.class,
                        top.egon.cola.platform.tianquan.shoubing.admin.identity.repo.IdentityPersistenceAdapter.class,
                        top.egon.cola.platform.tianquan.shoubing.admin.identity.service.impl.SpringPasswordHashAdapter.class,
                        IdpBootstrapService.class, OAuthRealmBootstrapService.class,
                        top.egon.cola.platform.tianquan.shoubing.admin.tenant.service.impl.TenantServiceImpl.class);
                context.refresh();
                IdentityUserStore users = context.getBean(IdentityUserStore.class);
                var existing = users.findByNormalizedUsername(input.username());
                char[] chars = new String(password, StandardCharsets.UTF_8).stripTrailing().toCharArray();
                if (chars.length < 24 || chars.length > 512) throw PermissionBootstrapFiles.rejected();
                try {
                    if (existing.isEmpty()) {
                        context.getBean(IdpBootstrapService.class).bootstrap(input.username(), chars);
                    } else {
                        var credential = context.getBean(top.egon.cola.platform.tianquan.shoubing.core.port.PasswordCredentialStore.class)
                                .findActive(existing.get().id()).orElseThrow();
                        if (!context.getBean(top.egon.cola.platform.tianquan.shoubing.core.port.PasswordHashPort.class)
                                .matches(chars, credential.passwordHash())) {
                            throw new IllegalStateException("AUTHORITY_IDENTITY_CONFLICT");
                        }
                    }
                } finally { Arrays.fill(chars, '\0'); }
                var actor = users.findByNormalizedUsername(input.username()).orElseThrow();
                if (actor.status() != IdentityUserStatus.ACTIVE) throw new IllegalStateException("AUTHORITY_IDENTITY_INVALID");
                var tenants = context.getBean(TenantService.class);
                var matches = tenants.list().stream().filter(t -> t.tenantCode().equals(input.tenantCode())).toList();
                if (matches.size() > 1) throw new IllegalStateException("AUTHORITY_TENANT_CONFLICT");
                var tenant = matches.isEmpty()
                        ? tenants.create(new TenantService.CreateTenantCommand(input.tenantCode(), input.tenantName(), "{}", actor.id()))
                        : matches.getFirst();
                if (tenant.status() == IdentityTenantBO.Status.INITIALIZING) {
                    tenant = tenants.update(tenant.tenantId(), new TenantService.UpdateTenantCommand(
                            tenant.version(), tenant.tenantName(), tenant.settings(), IdentityTenantBO.Status.ACTIVE, actor.id()));
                }
                if (tenant.status() != IdentityTenantBO.Status.ACTIVE) throw new IllegalStateException("AUTHORITY_TENANT_INVALID");
                var platform = TrustedRealmBO.builder().issuer(connection.publicOrigin().resolve("/platform"))
                        .realmKey("platform").realmType(RealmTypeEnum.PLATFORM)
                        .storagePartitionId(connection.platformStoragePartitionId()).trustVersion(0L).build();
                long tenantId = Long.parseLong(tenant.tenantId());
                var tenantRealm = TrustedRealmBO.builder().issuer(connection.publicOrigin().resolve("/tenants/" + tenantId))
                        .realmKey("tenant:" + tenantId).realmType(RealmTypeEnum.TENANT)
                        .storagePartitionId(tenantId).businessTenantId(tenantId).trustVersion(0L).build();
                if (tenantId == connection.platformStoragePartitionId()) throw new IllegalStateException("AUTHORITY_PARTITION_CONFLICT");
                var realms = context.getBean(OAuthRealmRepository.class);
                var keys = context.getBean(OAuthSigningKeyRepository.class);
                var bootstrap = context.getBean(OAuthRealmBootstrapService.class);
                platform = bootstrap.ensureReady(platform);
                tenantRealm = bootstrap.ensureReady(tenantRealm);
                Map<String, Object> receipt = Map.of(
                        "username", input.username(), "actorSub", actor.id(), "tenantCode", input.tenantCode(),
                        "tenantId", tenant.tenantId(), "platformIssuer", platform.getIssuer().toString(),
                        "tenantIssuer", tenantRealm.getIssuer().toString(), "platformStoragePartitionId", connection.platformStoragePartitionId(),
                        "platformJwks", publicKeys(platform, realms, keys), "tenantJwks", publicKeys(tenantRealm, realms, keys));
                PermissionBootstrapFiles.receipt(receiptFile, mapper.writeValueAsBytes(receipt));
            } finally { Arrays.fill(password, (byte) 0); }
            System.out.println("IDENTITY_AUTHORITY_PREPARED");
            return 0;
        } catch (Exception failure) {
            System.err.println("IDENTITY_AUTHORITY_FAILED: inspect the protected input and authority receipt");
            return 1;
        }
    }

    private static Map<String, Object> publicKeys(TrustedRealmBO realm, OAuthRealmRepository realms,
            OAuthSigningKeyRepository keys) {
        var authority = realms.findByRealmKey(realm).orElseThrow();
        var key = keys.findByKid(realm, authority.getActiveKid()).orElseThrow();
        return Map.of("keys", List.of(key.getPublicJwk()));
    }

    static void validate(InputDTO input) {
        if (input == null || input.username() == null || !input.username().matches("[a-z][a-z0-9-]{2,63}")
                || input.tenantCode() == null || !input.tenantCode().matches("[a-z][a-z0-9-]{2,63}")
                || input.tenantName() == null || input.tenantName().isBlank() || input.tenantName().length() > 200) {
            throw PermissionBootstrapFiles.rejected();
        }
        PermissionBootstrapFiles.path(input.connectionFile());
        PermissionBootstrapFiles.path(input.passwordFile());
    }
}
