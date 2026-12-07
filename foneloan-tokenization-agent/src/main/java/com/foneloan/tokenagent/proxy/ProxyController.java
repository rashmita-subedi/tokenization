package com.foneloan.tokenagent.proxy;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.foneloan.tokenagent.config.AgentProperties;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import com.foneloan.tokenagent.token.TokenErrors.UpstreamException;
import org.springframework.beans.factory.annotation.Value;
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
import java.net.URI;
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
    private final long maxBodyBytes;

    public ProxyController(RestClient centralRestClient, PayloadTransformer transformer,
                           ObjectMapper mapper, AgentProperties props,
                           @Value("${agent.max-body-bytes:1048576}") long maxBodyBytes) {
        this.maxBodyBytes = maxBodyBytes;
        this.central = centralRestClient;
        this.transformer = transformer;
        this.mapper = mapper;
        this.props = props;
    }

    @RequestMapping("/v*/**")
    public ResponseEntity<byte[]> proxy(HttpServletRequest request) throws IOException {
        if (request.getContentLengthLong() > maxBodyBytes) return tooLarge();
        byte[] body = request.getInputStream().readNBytes((int) Math.min(maxBodyBytes + 1, Integer.MAX_VALUE));
        if (body.length > maxBodyBytes) return tooLarge();
        String bankHeader = request.getHeader("X-Bank-Code");

        // PI in the query string is validated and tokenized like PI in the body.
        PayloadTransformer.QueryResult query;
        try {
            query = transformer.validateAndTokenizeQuery(request.getQueryString(), bankHeader);
        } catch (IllegalArgumentException e) {
            return respond(HttpStatus.BAD_REQUEST, ServerResponses.clientError(HttpStatus.BAD_REQUEST, "Malformed query string"));
        }
        if (!query.errors().isEmpty()) return respond(HttpStatus.BAD_REQUEST, ServerResponses.validation(query.errors()));
        String path = request.getRequestURI() + (query.query() == null ? "" : "?" + query.query());

        boolean jsonBody = isJson(request.getContentType());
        if (body.length > 0 && !jsonBody && !isNonJsonPath(request.getRequestURI())) {
            // A form or text body could carry PI that the agent cannot find and tokenize: never forward it.
            log.info("Rejected {} {}: Content-Type {} is not JSON", request.getMethod(), request.getRequestURI(), request.getContentType());
            return respond(HttpStatus.UNSUPPORTED_MEDIA_TYPE,
                    ServerResponses.clientError(HttpStatus.UNSUPPORTED_MEDIA_TYPE, "Content-Type must be application/json"));
        }

        byte[] outbound = body;
        if (jsonBody && body.length > 0) {
            JsonNode tree;
            try {
                tree = mapper.readTree(body);
            } catch (JsonProcessingException e) {
                // Unparsable body: reject here with the usual envelope; never forward it to central.
                log.debug("Rejected malformed JSON on {}: {}", path, e.getOriginalMessage());
                return respond(HttpStatus.BAD_REQUEST, ServerResponses.clientError(HttpStatus.BAD_REQUEST, "Malformed JSON request"));
            }
            List<ServerResponses.FieldError> errors = transformer.validateAndTokenize(tree, bankHeader);
            if (!errors.isEmpty()) return respond(HttpStatus.BAD_REQUEST, ServerResponses.validation(errors));
            outbound = mapper.writeValueAsBytes(tree);
        }

        // One absolute URI: the raw path and the (tokenized) query are not decoded or encoded a second time.
        ResponseEntity<byte[]> upstream = central.method(HttpMethod.valueOf(request.getMethod()))
                .uri(URI.create(props.central().baseUrl().replaceAll("/+$", "") + path))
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

    /** The bank vault or the token broker could not tokenize (or reveal): nothing was forwarded with real PI. */
    @ExceptionHandler(UpstreamException.class)
    public ResponseEntity<byte[]> upstreamUnavailable(UpstreamException e) throws IOException {
        log.error("Tokenization service unavailable: {}", e.getMessage());
        HttpStatus status = e.status() == 502 ? HttpStatus.BAD_GATEWAY : HttpStatus.SERVICE_UNAVAILABLE;
        return respond(status, ServerResponses.serverError(status, ServerResponses.SERVER_ERROR,
                "Could not connect to external service at the moment.Please try in some time."));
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

    /** application/json and application/*+json. An unparsable Content-Type is simply "not JSON" (then 415), never a 500. */
    private static boolean isJson(String contentType) {
        if (contentType == null) return false;
        try {
            MediaType type = MediaType.parseMediaType(contentType);
            return type.isCompatibleWith(MediaType.APPLICATION_JSON)
                    || ("application".equals(type.getType()) && "json".equals(type.getSubtypeSuffix()));
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    /** Paths whose non-JSON bodies (file uploads) are forwarded unchanged: agent.non-json-paths, Ant patterns. */
    private boolean isNonJsonPath(String uri) {
        return props.nonJsonPaths().stream().anyMatch(p -> PATHS.match(p, uri));
    }

    private static final org.springframework.util.AntPathMatcher PATHS = new org.springframework.util.AntPathMatcher();

    private ResponseEntity<byte[]> tooLarge() throws IOException {
        return respond(HttpStatus.PAYLOAD_TOO_LARGE, ServerResponses.clientError(HttpStatus.PAYLOAD_TOO_LARGE, "Request body is too large"));
    }

    private ResponseEntity<byte[]> respond(HttpStatus status, Map<String, Object> body) throws IOException {
        return ResponseEntity.status(status).contentType(MediaType.APPLICATION_JSON).body(mapper.writeValueAsBytes(body));
    }
}
