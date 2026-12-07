package top.egon.cola.platform.tianquan.jianshen.admin.bootstrap.domain.dto;

import top.egon.cola.platform.tianquan.jianshen.contract.permission.CanonicalJson;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/** Explicit database identity; the credential value is never part of a command, digest or receipt. */
public record PermissionBootstrapConnectionDTO(String jdbcUrl, String databaseName, String databaseOid,
        String databaseOwner, String username, String passwordFile, Integer idMachineId, String schema) {
    public PermissionBootstrapConnectionDTO {
        if (databaseName == null || !databaseName.matches("[A-Za-z0-9_]{1,63}")
                || databaseOid == null || !databaseOid.matches("[1-9][0-9]{0,9}")
                || username == null || !username.matches("[A-Za-z_][A-Za-z0-9_-]{0,62}")
                || databaseOwner == null || !databaseOwner.matches("[A-Za-z_][A-Za-z0-9_-]{0,62}")
                || !(username.equals(databaseOwner) || databaseOwner.endsWith("_owner")
                    && databaseOwner.length() > "_owner".length()
                    && username.equals(databaseOwner.substring(0, databaseOwner.length() - "_owner".length()) + "_migrate"))
                || passwordFile == null || passwordFile.isBlank() || idMachineId == null || idMachineId < 0 || idMachineId > 1023
                || !"public".equals(schema)) throw new IllegalArgumentException("PERMISSION_BOOTSTRAP_CONNECTION_INVALID");
        validateUrl(jdbcUrl, databaseName);
    }

    private static void validateUrl(String jdbcUrl, String databaseName) {
        try {
            if (jdbcUrl == null || !jdbcUrl.startsWith("jdbc:postgresql://")) throw new IllegalArgumentException();
            URI address = URI.create(jdbcUrl.substring("jdbc:".length()));
            if (address.getHost() == null || address.getUserInfo() != null || address.getFragment() != null
                    || !address.getPath().equals("/" + databaseName)) throw new IllegalArgumentException();
            if (address.getRawQuery() == null) {
                // Existing isolated local fixtures retain their explicit loopback connection contract.
                if (!Set.of("localhost", "127.0.0.1", "[::1]").contains(address.getHost())) throw new IllegalArgumentException();
                return;
            }
            Map<String, String> options = new LinkedHashMap<>();
            for (String option : address.getRawQuery().split("&", -1)) {
                String[] pair = option.split("=", 2);
                if (pair.length != 2 || options.put(URLDecoder.decode(pair[0], StandardCharsets.UTF_8),
                        URLDecoder.decode(pair[1], StandardCharsets.UTF_8)) != null) throw new IllegalArgumentException();
            }
            if (!options.keySet().equals(Set.of("sslmode", "sslrootcert"))
                    || !"verify-full".equals(options.get("sslmode"))) throw new IllegalArgumentException();
            Path certificate = Path.of(options.get("sslrootcert"));
            if (!certificate.isAbsolute() || !certificate.normalize().equals(certificate)
                    || !Files.isRegularFile(certificate) || !Files.isReadable(certificate)) throw new IllegalArgumentException();
        } catch (IllegalArgumentException | NullPointerException invalid) {
            throw new IllegalArgumentException("PERMISSION_BOOTSTRAP_CONNECTION_INVALID");
        }
    }

    public String bindingDigest() {
        return CanonicalJson.digest(Map.of("jdbcUrl", jdbcUrl, "databaseName", databaseName, "databaseOid", databaseOid,
                "databaseOwner", databaseOwner, "username", username, "schema", schema));
    }
}
