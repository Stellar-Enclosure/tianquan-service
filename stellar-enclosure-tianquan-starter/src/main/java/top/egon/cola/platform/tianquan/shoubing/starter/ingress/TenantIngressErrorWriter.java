package top.egon.cola.platform.tianquan.shoubing.starter.ingress;

import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Map;

/** Writes terminal admission failures using the public JS or service JSON response contract. */
public class TenantIngressErrorWriter {
    private static final String ATTRIBUTE = TenantIngressErrorWriter.class.getName();
    private final ObjectMapper mapper;

    public TenantIngressErrorWriter(ObjectMapper mapper) {
        this.mapper = mapper;
    }

    static void bind(HttpServletRequest request, TenantIngressErrorWriter writer) {
        request.setAttribute(ATTRIBUTE, writer);
    }

    /** Uses the receiver's writer after a Servlet or Security filter has admitted the transport. */
    public static void writeBound(HttpServletRequest request, HttpServletResponse response,
            TenantIngressErrorEnum error, ObjectMapper fallbackMapper) throws IOException {
        TenantIngressErrorWriter writer = request.getAttribute(ATTRIBUTE) instanceof TenantIngressErrorWriter bound
                ? bound : new TenantIngressErrorWriter(fallbackMapper);
        writer.write(request, response, error);
    }

    public void write(HttpServletRequest request, HttpServletResponse response, TenantIngressErrorEnum error)
            throws IOException {
        response.setStatus(error.status());
        response.setHeader("Cache-Control", "no-store");
        if (error == TenantIngressErrorEnum.SNAPSHOT_UNAVAILABLE) {
            response.setHeader("Retry-After", "1");
        }
        if (TenantIngressRoutePolicy.isConfig(request.getRequestURI())) {
            response.setContentType("application/javascript; charset=utf-8");
            response.setHeader("X-Content-Type-Options", "nosniff");
            response.setHeader("Referrer-Policy", "no-referrer");
            response.setHeader("Vary", "Host");
            if (!"HEAD".equals(request.getMethod())) {
                response.getOutputStream().write(("throw new Error(\"" + error.code() + "\");")
                        .getBytes(StandardCharsets.UTF_8));
            }
        } else {
            writeApi(request, response, error);
        }
    }

    protected void writeApi(HttpServletRequest request, HttpServletResponse response, TenantIngressErrorEnum error)
            throws IOException {
        response.setContentType("application/json");
        if (!"HEAD".equals(request.getMethod())) {
            mapper.writeValue(response.getOutputStream(), Map.of("code", error.code(), "message", "Tenant ingress refused"));
        }
    }
}
