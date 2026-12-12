package top.egon.cola.platform.tianquan.infrastructure.gateway;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Repository;
import top.egon.cola.platform.tianquan.common.TianquanBizException;
import top.egon.cola.platform.tianquan.domain.gateway.FileStorageGateway;
import top.egon.cola.platform.tianquan.domain.gateway.OperationLogGateway;
import top.egon.cola.platform.tianquan.facade.ActorContext;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import java.io.InputStream;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.cert.CertificateFactory;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Ceph RGW S3 SigV4 attachment storage gateway (zero extra SDK dependency).
 * Supports real Ceph S3 in cluster mode and falls back to an in-memory store in unit tests.
 */
@Repository
public class CephS3FileStorageGateway implements FileStorageGateway {

    private static final DateTimeFormatter AMZ_DATE = DateTimeFormatter.ofPattern("yyyyMMdd'T'HHmmss'Z'").withZone(ZoneOffset.UTC);
    private static final DateTimeFormatter DATE_STAMP = DateTimeFormatter.ofPattern("yyyyMMdd").withZone(ZoneOffset.UTC);
    private static final long MAX_BYTES = 20L * 1024 * 1024;

    private final boolean enabled;
    private final String endpoint;
    private final String region;
    private final String bucket;
    private final String accessKey;
    private final String secretKey;
    private final HttpClient httpClient;
    private final OperationLogGateway opLog;
    private final Map<String, StoredObject> memoryStore = new ConcurrentHashMap<>();

    public CephS3FileStorageGateway(
            @Value("${tianquan.s3.enabled:false}") boolean enabled,
            @Value("${tianquan.s3.endpoint:https://s3.svc.internal.egon.top}") String endpoint,
            @Value("${tianquan.s3.region:us-east-1}") String region,
            @Value("${tianquan.s3.bucket:business-files}") String bucket,
            @Value("${tianquan.s3.access-key-id:}") String accessKey,
            @Value("${tianquan.s3.secret-access-key:}") String secretKey,
            @Value("${tianquan.s3.ca-cert:/etc/stellar/trust/ca.crt}") String caCertPath,
            OperationLogGateway opLog
    ) {
        this.enabled = enabled;
        this.endpoint = endpoint.endsWith("/") ? endpoint.substring(0, endpoint.length() - 1) : endpoint;
        this.region = region;
        this.bucket = bucket;
        this.accessKey = accessKey;
        this.secretKey = secretKey;
        this.opLog = opLog;
        this.httpClient = buildHttpClient(caCertPath);
    }

    @Override
    public Map<String, Object> upload(ActorContext actor, String category, String fileName, String contentType, byte[] bytes) {
        if (bytes == null || bytes.length == 0) {
            throw TianquanBizException.badRequest("上传文件不能为空");
        }
        if (bytes.length > MAX_BYTES) {
            throw TianquanBizException.badRequest("单个附件不能超过 20MB");
        }
        String safeCat = sanitizeSegment(category, "attachments");
        String safeName = sanitizeFileName(fileName);
        String objectKey = "tianquan/" + sanitizeSegment(actor.tenantCode(), "default")
                + "/" + safeCat + "/" + UUID.randomUUID().toString().replace("-", "") + "-" + safeName;
        String effContentType = (contentType == null || contentType.isBlank()) ? "application/octet-stream" : contentType;

        if (enabled && !accessKey.isBlank() && !secretKey.isBlank()) {
            putS3Object(objectKey, effContentType, bytes);
        } else {
            memoryStore.put(objectKey, new StoredObject(bytes, effContentType, safeName));
        }

        opLog.record(actor, "FILE_STORAGE", "tianquan", "ATTACHMENT_UPLOAD", "SUCCESS",
                Map.of("objectKey", objectKey, "fileName", safeName, "size", bytes.length, "storage", enabled ? "CEPH_S3" : "MEMORY"));

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("objectKey", objectKey);
        result.put("fileName", safeName);
        result.put("contentType", effContentType);
        result.put("size", bytes.length);
        result.put("url", "/tianquan/api/v1/tianquan/files/download?key=" + URLEncoder.encode(objectKey, StandardCharsets.UTF_8));
        return result;
    }

    @Override
    public StoredObject download(ActorContext actor, String objectKey) {
        if (objectKey == null || objectKey.isBlank() || objectKey.contains("..") || !objectKey.startsWith("tianquan/")) {
            throw TianquanBizException.badRequest("无效的附件路径");
        }
        String tenantPrefix = "tianquan/" + sanitizeSegment(actor.tenantCode(), "default") + "/";
        if (!actor.superAdmin() && !objectKey.startsWith(tenantPrefix)) {
            throw TianquanBizException.forbidden("无权下载其他租户的附件");
        }
        String fileName = objectKey.substring(objectKey.lastIndexOf('/') + 1);
        if (fileName.length() > 33 && fileName.charAt(32) == '-') {
            fileName = fileName.substring(33);
        }

        if (enabled && !accessKey.isBlank() && !secretKey.isBlank()) {
            return getS3Object(objectKey, fileName);
        }
        StoredObject stored = memoryStore.get(objectKey);
        if (stored == null) {
            throw TianquanBizException.badRequest("附件不存在或已删除");
        }
        return stored;
    }

    private void putS3Object(String objectKey, String contentType, byte[] bytes) {
        try {
            String canonicalUri = "/" + bucket + "/" + encodeKeyPath(objectKey);
            URI uri = URI.create(endpoint + canonicalUri);
            Instant now = Instant.now();
            String amzDate = AMZ_DATE.format(now);
            String dateStamp = DATE_STAMP.format(now);
            String payloadHash = sha256Hex(bytes);
            String host = uri.getPort() > 0 ? uri.getHost() + ":" + uri.getPort() : uri.getHost();

            String signedHeaders = "content-type;host;x-amz-content-sha256;x-amz-date";
            String canonicalHeaders = "content-type:" + contentType + "\n"
                    + "host:" + host + "\n"
                    + "x-amz-content-sha256:" + payloadHash + "\n"
                    + "x-amz-date:" + amzDate + "\n";
            String auth = signV4("PUT", canonicalUri, "", canonicalHeaders, signedHeaders, payloadHash, amzDate, dateStamp);

            HttpRequest req = HttpRequest.newBuilder(uri)
                    .timeout(Duration.ofSeconds(30))
                    .header("Content-Type", contentType)
                    .header("x-amz-content-sha256", payloadHash)
                    .header("x-amz-date", amzDate)
                    .header("Authorization", auth)
                    .PUT(HttpRequest.BodyPublishers.ofByteArray(bytes))
                    .build();
            HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
                throw new IllegalStateException("Ceph S3 PUT failed: HTTP " + resp.statusCode());
            }
        } catch (TianquanBizException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalStateException("上传附件到 Ceph S3 失败: " + e.getMessage(), e);
        }
    }

    private StoredObject getS3Object(String objectKey, String fileName) {
        try {
            String canonicalUri = "/" + bucket + "/" + encodeKeyPath(objectKey);
            URI uri = URI.create(endpoint + canonicalUri);
            Instant now = Instant.now();
            String amzDate = AMZ_DATE.format(now);
            String dateStamp = DATE_STAMP.format(now);
            String payloadHash = sha256Hex(new byte[0]);
            String host = uri.getPort() > 0 ? uri.getHost() + ":" + uri.getPort() : uri.getHost();

            String signedHeaders = "host;x-amz-content-sha256;x-amz-date";
            String canonicalHeaders = "host:" + host + "\n"
                    + "x-amz-content-sha256:" + payloadHash + "\n"
                    + "x-amz-date:" + amzDate + "\n";
            String auth = signV4("GET", canonicalUri, "", canonicalHeaders, signedHeaders, payloadHash, amzDate, dateStamp);

            HttpRequest req = HttpRequest.newBuilder(uri)
                    .timeout(Duration.ofSeconds(30))
                    .header("x-amz-content-sha256", payloadHash)
                    .header("x-amz-date", amzDate)
                    .header("Authorization", auth)
                    .GET()
                    .build();
            HttpResponse<byte[]> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofByteArray());
            if (resp.statusCode() == 404) {
                throw TianquanBizException.badRequest("附件不存在");
            }
            if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
                throw new IllegalStateException("Ceph S3 GET failed: HTTP " + resp.statusCode());
            }
            String ct = resp.headers().firstValue("Content-Type").orElse("application/octet-stream");
            return new StoredObject(resp.body(), ct, fileName);
        } catch (TianquanBizException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalStateException("从 Ceph S3 读取附件失败: " + e.getMessage(), e);
        }
    }

    private String signV4(String method, String canonicalUri, String canonicalQuery,
                          String canonicalHeaders, String signedHeaders, String payloadHash,
                          String amzDate, String dateStamp) throws Exception {
        String canonicalRequest = method + "\n" + canonicalUri + "\n" + canonicalQuery + "\n"
                + canonicalHeaders + "\n" + signedHeaders + "\n" + payloadHash;
        String scope = dateStamp + "/" + region + "/s3/aws4_request";
        String stringToSign = "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n"
                + sha256Hex(canonicalRequest.getBytes(StandardCharsets.UTF_8));
        byte[] kDate = hmac(("AWS4" + secretKey).getBytes(StandardCharsets.UTF_8), dateStamp);
        byte[] kRegion = hmac(kDate, region);
        byte[] kService = hmac(kRegion, "s3");
        byte[] kSigning = hmac(kService, "aws4_request");
        String signature = HexFormat.of().formatHex(hmac(kSigning, stringToSign));
        return "AWS4-HMAC-SHA256 Credential=" + accessKey + "/" + scope
                + ", SignedHeaders=" + signedHeaders + ", Signature=" + signature;
    }

    private static byte[] hmac(byte[] key, String data) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        return mac.doFinal(data.getBytes(StandardCharsets.UTF_8));
    }

    private static String sha256Hex(byte[] data) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
    }

    private static String encodeKeyPath(String key) {
        String[] parts = key.split("/");
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < parts.length; i++) {
            if (i > 0) sb.append('/');
            sb.append(URLEncoder.encode(parts[i], StandardCharsets.UTF_8).replace("+", "%20"));
        }
        return sb.toString();
    }

    private static String sanitizeSegment(String value, String fallback) {
        if (value == null || value.isBlank()) return fallback;
        String cleaned = value.trim().toLowerCase().replaceAll("[^a-z0-9_-]", "");
        return cleaned.isBlank() ? fallback : cleaned;
    }

    private static String sanitizeFileName(String name) {
        if (name == null || name.isBlank()) return "file.bin";
        String base = name.replace('\\', '/');
        base = base.substring(base.lastIndexOf('/') + 1);
        base = base.replaceAll("[^a-zA-Z0-9._\\-\\u4e00-\\u9fa5]", "_");
        return base.length() > 96 ? base.substring(base.length() - 96) : base;
    }

    private static HttpClient buildHttpClient(String caCertPath) {
        HttpClient.Builder builder = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10));
        try {
            if (caCertPath != null && !caCertPath.isBlank() && Files.isRegularFile(Path.of(caCertPath))) {
                KeyStore ks = KeyStore.getInstance(KeyStore.getDefaultType());
                ks.load(null, null);
                CertificateFactory cf = CertificateFactory.getInstance("X.509");
                int idx = 0;
                try (InputStream in = Files.newInputStream(Path.of(caCertPath))) {
                    for (var cert : cf.generateCertificates(in)) {
                        ks.setCertificateEntry("ca-" + (idx++), cert);
                    }
                }
                TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
                tmf.init(ks);
                SSLContext ssl = SSLContext.getInstance("TLS");
                ssl.init(null, tmf.getTrustManagers(), null);
                builder.sslContext(ssl);
            }
        } catch (Exception ignored) {
            // Fall back to default JVM trust store
        }
        return builder.build();
    }
}
