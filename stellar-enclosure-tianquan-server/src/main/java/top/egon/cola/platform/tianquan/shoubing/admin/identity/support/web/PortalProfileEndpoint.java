package top.egon.cola.platform.tianquan.shoubing.admin.identity.support.web;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.FilterChain;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.ConstraintViolationException;
import java.io.IOException;
import java.time.Instant;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.dao.DataAccessException;
import org.springframework.dao.OptimisticLockingFailureException;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;
import top.egon.cola.platform.tianquan.shoubing.admin.identity.domain.bo.PortalProfileOwnerBO;
import top.egon.cola.platform.tianquan.shoubing.admin.identity.domain.dto.UpdatePortalProfileDTO;
import top.egon.cola.platform.tianquan.shoubing.admin.identity.service.impl.PortalProfileService;
import top.egon.cola.platform.tianquan.shoubing.admin.support.web.IdpHttpExceptionHandler;
import top.egon.cola.platform.tianquan.shoubing.admin.support.web.IdpHttpExceptionHandler.ErrorResponse;

/** Handles the profile route after the dedicated Portal bearer chain has authenticated it. */
@RequiredArgsConstructor
public final class PortalProfileEndpoint extends OncePerRequestFilter {
    private static final int MAXIMUM_UPDATE_BYTES = 16 * 1024;

    @Qualifier("portalProfileService")
    private final ObjectProvider<PortalProfileService> profiles;
    @Qualifier("jacksonObjectMapper")
    private final ObjectMapper mapper;
    private final IdpHttpExceptionHandler errors = new IdpHttpExceptionHandler();

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws IOException {
        var owner = (PortalProfileOwnerBO) SecurityContextHolder.getContext().getAuthentication().getPrincipal();
        ResponseEntity<?> result;
        try {
            result = HttpMethod.GET.matches(request.getMethod())
                    ? ResponseEntity.ok(profiles.getObject().get(owner))
                    : update(request, owner);
        } catch (JsonProcessingException | ConstraintViolationException | IllegalArgumentException invalid) {
            result = errors.invalidRequest(invalid);
        } catch (AccessDeniedException denied) {
            result = errors.forbidden(denied);
        } catch (OptimisticLockingFailureException | IllegalStateException conflict) {
            result = errors.conflict(conflict);
        } catch (DataAccessException unavailable) {
            result = ResponseEntity.status(503)
                    .body(new ErrorResponse("TEMPORARILY_UNAVAILABLE", "request temporarily unavailable", Instant.now()));
        }
        response.setStatus(result.getStatusCode().value());
        response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store");
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.getOutputStream().write(mapper.writeValueAsBytes(result.getBody()));
    }

    private ResponseEntity<?> update(HttpServletRequest request, PortalProfileOwnerBO owner) throws IOException {
        if (request.getContentType() == null
                || !MediaType.APPLICATION_JSON.isCompatibleWith(MediaType.parseMediaType(request.getContentType()))) {
            return ResponseEntity.status(415)
                    .body(new ErrorResponse("UNSUPPORTED_MEDIA_TYPE", "request must use application/json", Instant.now()));
        }
        byte[] body = request.getInputStream().readNBytes(MAXIMUM_UPDATE_BYTES + 1);
        if (body.length > MAXIMUM_UPDATE_BYTES) {
            return ResponseEntity.status(413)
                    .body(new ErrorResponse("REQUEST_TOO_LARGE", "request body is too large", Instant.now()));
        }
        var input = mapper.readValue(body, UpdatePortalProfileDTO.class);
        return ResponseEntity.ok(profiles.getObject().update(owner, input));
    }
}
