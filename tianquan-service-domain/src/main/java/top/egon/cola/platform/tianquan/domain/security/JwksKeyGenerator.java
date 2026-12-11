package top.egon.cola.platform.tianquan.domain.security;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPublicKey;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Pure domain helper generating RFC 7517 RSA-2048 JWKs for JWKS rolling rotation.
 */
public final class JwksKeyGenerator {

    public static final int MAX_SESSIONS_PER_USER = 5;

    private JwksKeyGenerator() {}

    public static Map<String, Object> generateRsaPublicJwk(String kid) {
        try {
            KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
            gen.initialize(2048);
            KeyPair kp = gen.generateKeyPair();
            RSAPublicKey pub = (RSAPublicKey) kp.getPublic();
            String n = Base64.getUrlEncoder().withoutPadding().encodeToString(pub.getModulus().toByteArray());
            String e = Base64.getUrlEncoder().withoutPadding().encodeToString(pub.getPublicExponent().toByteArray());
            Map<String, Object> jwk = new LinkedHashMap<>();
            jwk.put("kty", "RSA");
            jwk.put("alg", "RS256");
            jwk.put("use", "sig");
            jwk.put("kid", kid);
            jwk.put("n", n);
            jwk.put("e", e);
            return jwk;
        } catch (Exception ex) {
            throw new IllegalStateException("生成 RSA 密钥失败: " + ex.getMessage(), ex);
        }
    }
}
