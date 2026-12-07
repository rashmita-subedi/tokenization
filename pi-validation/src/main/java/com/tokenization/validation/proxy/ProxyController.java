package com.tokenization.validation.proxy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.tokenization.validation.config.CentralProperties;
import com.tokenization.validation.web.RequestGuard;
import com.tokenization.validation.web.ServerResponses;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.RestClient;

import java.io.IOException;
import java.net.URI;
import java.util.Collections;
import java.util.Optional;
import java.util.Set;

/**
 * Catch-all proxy in front of central (customer-be). The client calls this service exactly as it called
 * central (e.g. POST /v4/customer/registration).
 *
 * <ol>
 *   <li>{@link RequestGuard} checks the request. Anything invalid gets the v4 error and is NEVER sent to central.</li>
 *   <li>A valid request is sent to central once, byte for byte: same method, path, query string, headers and body.</li>
 *   <li>Central's answer comes back as-is. Errors that are not already in the v4 envelope (Spring's 404 page, HTML,
 *       an empty body) are wrapped in it, so the client never sees a stack trace.</li>
 * </ol>
 * Central unreachable or too slow: 503 / 504, handled in {@link com.tokenization.validation.web.ErrorHandlers}.
 */
@RestController
public class ProxyController {

    private static final Logger log = LoggerFactory.getLogger(ProxyController.class);

    /** Hop-by-hop / recomputed headers that must not be copied between the two connections. */
    private static final Set<String> SKIP_HEADERS = Set.of(
            "host", "content-length", "transfer-encoding", "connection", "keep-alive", "upgrade",
            "accept-encoding", "content-encoding");

    private final RestClient central;
    private final String centralBaseUrl;
    private final RequestGuard guard;
    private final ObjectMapper mapper;

    public ProxyController(RestClient centralRestClient, CentralProperties centralProps, RequestGuard guard, ObjectMapper mapper) {
        this.central = centralRestClient;
        this.centralBaseUrl = centralProps.baseUrl();
        this.guard = guard;
        this.mapper = mapper;
    }

    /** Versioned API paths only (/v1/..., /v4/...). Anything else, e.g. /validate or /vendor, is not forwarded. */
    @RequestMapping("/{version:v\\d+}/**")
    public ResponseEntity<byte[]> proxy(HttpServletRequest request) throws IOException {
        byte[] body = guard.readBody(request);
        Optional<ResponseEntity<byte[]>> rejection = guard.check(request, body, false);
        if (rejection.isPresent()) return rejection.get();

        // The raw (still-encoded) path and query, as one URI: nothing is decoded or encoded a second time.
        String rawQuery = request.getQueryString();
        URI target = URI.create(centralBaseUrl + request.getRequestURI() + (rawQuery == null ? "" : "?" + rawQuery));

        ResponseEntity<byte[]> upstream = central.method(HttpMethod.valueOf(request.getMethod()))
                .uri(target)
                .headers(h -> copyRequestHeaders(request, h))
                .body(body)
                .retrieve()
                .toEntity(byte[].class);

        byte[] responseBody = upstream.getBody() == null ? new byte[0] : upstream.getBody();

        if (upstream.getStatusCode().isError()) {
            JsonNode json = parseJson(upstream.getHeaders().getContentType(), responseBody, request);
            if (!ServerResponses.isServerResponse(json)) {
                return wrapUpstreamError(request, upstream.getStatusCode().value(), json);
            }
        }

        HttpHeaders out = new HttpHeaders();
        upstream.getHeaders().forEach((k, v) -> { if (!SKIP_HEADERS.contains(k.toLowerCase())) out.put(k, v); });
        return new ResponseEntity<>(responseBody, out, upstream.getStatusCode());
    }

    private JsonNode parseJson(MediaType type, byte[] body, HttpServletRequest request) {
        if (type == null || !type.isCompatibleWith(MediaType.APPLICATION_JSON) || body.length == 0) return null;
        try {
            return mapper.readTree(body);
        } catch (IOException e) {
            log.warn("Central returned non-parsable JSON on {} {}", request.getMethod(), request.getRequestURI());
            return null;
        }
    }

    private ResponseEntity<byte[]> wrapUpstreamError(HttpServletRequest request, int statusCode, JsonNode json) throws IOException {
        HttpStatus status = HttpStatus.resolve(statusCode);
        if (status == null) status = statusCode >= 500 ? HttpStatus.BAD_GATEWAY : HttpStatus.BAD_REQUEST;
        log.warn("Central answered {} {} with {} (not a ServerResponse); wrapping", request.getMethod(), request.getRequestURI(), statusCode);

        if (status.is5xxServerError()) {
            return guard.respond(status, ServerResponses.serverError(status, ServerResponses.SERVER_ERROR,
                    "Server error. Please try again in some time."));
        }
        String message = switch (status) {
            case NOT_FOUND -> "No API found for " + request.getMethod() + " " + request.getRequestURI() + ".";
            case METHOD_NOT_ALLOWED -> "Method " + request.getMethod() + " is not allowed for " + request.getRequestURI() + ".";
            case UNAUTHORIZED -> "Unauthorized.";
            default -> json != null && json.hasNonNull("message") && !json.get("message").asText().isBlank()
                    ? json.get("message").asText() : status.getReasonPhrase() + ".";
        };
        return guard.respond(status, ServerResponses.clientError(status, message));
    }

    private static void copyRequestHeaders(HttpServletRequest request, HttpHeaders target) {
        for (String name : Collections.list(request.getHeaderNames())) {
            if (SKIP_HEADERS.contains(name.toLowerCase())) continue;
            target.put(name, Collections.list(request.getHeaders(name)));
        }
    }
}
