package top.egon.cola.platform.tianquan.shoubing.starter.security.domain;

import java.net.URI;

/** Exact deployment-owned USER proof tuple for a bounded internal delegation. */
public record DelegatedUserBindingVO(URI issuer, URI resource, String clientId) {
    public DelegatedUserBindingVO {
        requireHttps(issuer);
        requireHttps(resource);
        if (clientId == null || clientId.isBlank() || !clientId.equals(clientId.strip()) || clientId.length() > 200
                || clientId.codePoints().anyMatch(Character::isISOControl)) {
            throw new IllegalArgumentException("DELEGATED_USER_CLIENT_ID_INVALID");
        }
    }

    private static void requireHttps(URI value) {
        if (value == null || !"https".equals(value.getScheme()) || value.getHost() == null
                || value.getRawUserInfo() != null || value.getRawQuery() != null || value.getRawFragment() != null
                || !value.toASCIIString().equals(value.normalize().toString())) {
            throw new IllegalArgumentException("DELEGATED_USER_URI_INVALID");
        }
    }
}
