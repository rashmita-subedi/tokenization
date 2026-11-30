package com.foneloan.tokenagent.proxy;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.foneloan.tokenagent.config.AgentProperties;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.client.ResourceAccessException;
import org.springframework.web.client.RestClient;

import java.io.IOException;
import java.net.SocketTimeoutException;
import java.net.http.HttpTimeoutException;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Catch-all proxy (steps 1 and 3 in the diagram). The bank's client module calls this agent exactly as it
 * called foneloan-customer-be (same paths, e.g. POST /v4/customer/registration). The agent validates real PI,
 * swaps it for tokens, forwards to central, and reveals tokens in the response before it goes back on-prem.
 *
 * Every error the client sees is in central's v4 ServerResponse shape (see {@link ServerResponses}).
 */
@RestController
public class ProxyController {

    private static final Logger log = LoggerFactory.getLogger(ProxyController.class);

    /** Hop-by-hop / recomputed headers that must not be copied between the two connections. */
    private static final Set<String> SKIP_HEADERS = Set.of(
            "host", "content-length", "transfer-encoding", "connection", "keep-alive", "upgrade",
            "accept-encoding", "content-encoding");

    private final RestClient central;
    private final PayloadTransformer transformer;
    private final ObjectMapper mapper;
    private final AgentProperties props;

    public ProxyController(RestClient centralRestClient, PayloadTransformer transformer,
                           ObjectMapper mapper, AgentProperties props) {
        this.central = centralRestClient;
        this.transformer = transformer;
        this.mapper = mapper;
        this.props = props;
    }

    @RequestMapping("/v*/**")
    public ResponseEntity<byte[]> proxy(HttpServletRequest request) throws IOException {
        byte[] body = request.getInputStream().readAllBytes();
        String path = request.getRequestURI() + (request.getQueryString() == null ? "" : "?" + request.getQueryString());

        byte[] outbound = body;
        if (isJson(request.getContentType()) && body.length > 0) {
            JsonNode json;
            try {
                json = mapper.readTree(body);
            } catch (JsonProcessingException e) {
                // Unparsable body: reject here with the usual envelope; never forward it to central.
                log.debug("Rejected malformed JSON on {}: {}", path, e.getOriginalMessage());
                return respond(HttpStatus.BAD_REQUEST, ServerResponses.clientError(HttpStatus.BAD_REQUEST, "Malformed JSON request"));
            }
            List<ServerResponses.FieldError> errors = transformer.validateAndTokenize(json, request.getHeader("X-Bank-Code"));
            if (!errors.isEmpty()) return respond(HttpStatus.BAD_REQUEST, ServerResponses.validation(errors));
            outbound = mapper.writeValueAsBytes(json);
        }

        ResponseEntity<byte[]> upstream = central.method(HttpMethod.valueOf(request.getMethod()))
                .uri(path)
                .headers(h -> copyRequestHeaders(request, h))
                .body(outbound)
                .retrieve()
                .toEntity(byte[].class);

        byte[] responseBody = upstream.getBody() == null ? new byte[0] : upstream.getBody();
        MediaType type = upstream.getHeaders().getContentType();
        boolean jsonResponse = type != null && type.isCompatibleWith(MediaType.APPLICATION_JSON) && responseBody.length > 0;

        JsonNode json = null;
        if (jsonResponse) {
            try {
                json = mapper.readTree(responseBody);
            } catch (IOException e) {
                log.warn("Central returned non-parsable JSON on {}; passing through", path);
            }
        }

        // Central errors that are not already a ServerResponse (Spring's default error page, empty body, HTML, ...)
        // are re-wrapped so the client always gets the v4 envelope and never a stack trace.
        if (upstream.getStatusCode().isError() && !ServerResponses.isServerResponse(json)) {
            return wrapUpstreamError(request, upstream.getStatusCode().value(), json);
        }

        if (json != null && props.reveal().onResponses()) {
            transformer.reveal(json, "client-module");
            responseBody = mapper.writeValueAsBytes(json);
        }

        HttpHeaders out = new HttpHeaders();
        upstream.getHeaders().forEach((k, v) -> { if (!SKIP_HEADERS.contains(k.toLowerCase())) out.put(k, v); });
        return new ResponseEntity<>(responseBody, out, upstream.getStatusCode());
    }

    private ResponseEntity<byte[]> wrapUpstreamError(HttpServletRequest request, int statusCode, JsonNode json) throws IOException {
        HttpStatus status = HttpStatus.resolve(statusCode);
        if (status == null) status = statusCode >= 500 ? HttpStatus.BAD_GATEWAY : HttpStatus.BAD_REQUEST;
        log.warn("Central answered {} {} with {} (not a ServerResponse); wrapping", request.getMethod(), request.getRequestURI(), statusCode);

        if (status.is5xxServerError()) {
            return respond(status, ServerResponses.serverError(status, ServerResponses.SERVER_ERROR,
                    "Server error. Please try again in some time."));
        }
        String message = switch (status) {
            case NOT_FOUND -> "No API found for " + request.getMethod() + " " + request.getRequestURI() + ".";
            case METHOD_NOT_ALLOWED -> "Method " + request.getMethod() + " is not allowed for " + request.getRequestURI() + ".";
            case UNAUTHORIZED -> "Unauthorized.";
            default -> json != null && json.hasNonNull("message") && !json.get("message").asText().isBlank()
                    ? json.get("message").asText() : status.getReasonPhrase() + ".";
        };
        return respond(status, ServerResponses.clientError(status, message));
    }

    /** Central unreachable or too slow: same messages as foneloan-common's RestExceptionHandler. */
    @ExceptionHandler(ResourceAccessException.class)
    public ResponseEntity<byte[]> centralUnavailable(ResourceAccessException e) throws IOException {
        if (isTimeout(e)) {
            log.error("Timed out calling central: {}", e.getMessage());
            return respond(HttpStatus.GATEWAY_TIMEOUT, ServerResponses.serverError(HttpStatus.GATEWAY_TIMEOUT,
                    ServerResponses.GATEWAY_TIMEOUT, "Connection Timeout Exception Occurred."));
        }
        log.error("Could not reach central: {}", e.getMessage());
        return respond(HttpStatus.SERVICE_UNAVAILABLE, ServerResponses.serverError(HttpStatus.SERVICE_UNAVAILABLE,
                ServerResponses.SERVER_ERROR, "Could not connect to external service at the moment.Please try in some time."));
    }

    /** Anything else that goes wrong in the agent: generic 500 in the v4 envelope, details only in the log. */
    @ExceptionHandler(Exception.class)
    public ResponseEntity<byte[]> unexpected(Exception e) throws IOException {
        log.error("Unexpected error in proxy", e);
        return respond(HttpStatus.INTERNAL_SERVER_ERROR, ServerResponses.serverError(HttpStatus.INTERNAL_SERVER_ERROR,
                ServerResponses.SERVER_ERROR, "Server error. Please try again in some time."));
    }

    private static boolean isTimeout(Throwable e) {
        for (Throwable t = e; t != null; t = t.getCause())
            if (t instanceof SocketTimeoutException || t instanceof HttpTimeoutException) return true;
        return false;
    }

    private static void copyRequestHeaders(HttpServletRequest request, HttpHeaders target) {
        for (String name : Collections.list(request.getHeaderNames())) {
            if (SKIP_HEADERS.contains(name.toLowerCase())) continue;
            target.put(name, Collections.list(request.getHeaders(name)));
        }
    }

    private static boolean isJson(String contentType) {
        return contentType != null && MediaType.parseMediaType(contentType).isCompatibleWith(MediaType.APPLICATION_JSON);
    }

    private ResponseEntity<byte[]> respond(HttpStatus status, Map<String, Object> body) throws IOException {
        return ResponseEntity.status(status).contentType(MediaType.APPLICATION_JSON).body(mapper.writeValueAsBytes(body));
    }
}
