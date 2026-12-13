package top.egon.cola.platform.tianquan.domain.security;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPublicKey;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Pure domain helper generating RFC 7517 / RFC 7518 RSA-2048 public JWKs (unsigned Base64urlUInt encoding).
 */
public final class JwksKeyGenerator {

    public static final int MAX_SESSIONS_PER_USER = 5;

    private JwksKeyGenerator() {}

    public static Map<String, Object> generateRsaPublicJwk(String kid) {
        try {
            KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
            gen.initialize(2048);
            KeyPair kp = gen.generateKeyPair();
            return toPublicJwk(kid, (RSAPublicKey) kp.getPublic());
        } catch (Exception ex) {
            throw new IllegalStateException("生成 RSA 密钥失败: " + ex.getMessage(), ex);
        }
    }

    public static Map<String, Object> toPublicJwk(String kid, RSAPublicKey pub) {
        String n = Base64.getUrlEncoder().withoutPadding().encodeToString(toUnsignedBytes(pub.getModulus()));
        String e = Base64.getUrlEncoder().withoutPadding().encodeToString(toUnsignedBytes(pub.getPublicExponent()));
        Map<String, Object> jwk = new LinkedHashMap<>();
        jwk.put("kty", "RSA");
        jwk.put("alg", "RS256");
        jwk.put("use", "sig");
        jwk.put("kid", kid);
        jwk.put("n", n);
        jwk.put("e", e);
        return jwk;
    }

    public static byte[] toUnsignedBytes(BigInteger value) {
        byte[] bytes = value.toByteArray();
        if (bytes.length > 1 && bytes[0] == 0) {
            return Arrays.copyOfRange(bytes, 1, bytes.length);
        }
        return bytes;
    }
}
