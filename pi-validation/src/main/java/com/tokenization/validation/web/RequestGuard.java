package com.tokenization.validation.web;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.ObjectReader;
import com.tokenization.validation.config.ValidationProperties;
import com.tokenization.validation.validation.PayloadValidator;
import com.tokenization.validation.web.ServerResponses.FieldError;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Component;
import org.springframework.util.AntPathMatcher;

import java.io.IOException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * The one place that decides whether a request may go on. Used by the proxy (before forwarding) and by /validate,
 * so both always apply exactly the same checks:
 *
 * <pre>
 *   body larger than validation.max-body-size               → 413   (never read into memory, never forwarded)
 *   body present, Content-Type not JSON (or *+json)         → 415   (unless the path is in validation.non-json-paths)
 *   body not valid JSON, duplicate keys, trailing content   → 400 "Malformed JSON request"
 *   query string not decodable                              → 400 "Malformed query string"
 *   any PI field in the body or the query string invalid    → 400 with every failing field
 * </pre>
 */
@Component
public class RequestGuard {

    public static final String BANK_CODE_HEADER = "X-Bank-Code";

    private static final Logger log = LoggerFactory.getLogger(RequestGuard.class);

    private final PayloadValidator validator;
    private final ValidationProperties props;
    private final ObjectMapper mapper;
    private final ObjectReader strictReader;
    private final AntPathMatcher paths = new AntPathMatcher();

    public RequestGuard(PayloadValidator validator, ValidationProperties props, ObjectMapper mapper) {
        this.validator = validator;
        this.props = props;
        this.mapper = mapper;
        // Strict: two parsers can disagree on {"a":1,"a":2} or on what follows the first value. Refuse both.
        this.strictReader = mapper.reader()
                .with(JsonParser.Feature.STRICT_DUPLICATE_DETECTION)
                .with(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);
    }

    /** Reads the body, refusing anything over validation.max-body-size without buffering it. */
    public byte[] readBody(HttpServletRequest request) throws IOException {
        long max = props.maxBodySize().toBytes();
        if (request.getContentLengthLong() > max) throw new BodyTooLargeException();
        byte[] body = request.getInputStream().readNBytes((int) Math.min(max + 1, Integer.MAX_VALUE));
        if (body.length > max) throw new BodyTooLargeException();
        return body;
    }

    /**
     * Checks a request whose body has already been read.
     *
     * @param bodyRequired true for /validate (an empty body is an error), false for the proxy (GET, DELETE, ...)
     * @return the error response to send back, or empty when the request may go on
     */
    public Optional<ResponseEntity<byte[]>> check(HttpServletRequest request, byte[] body, boolean bodyRequired) throws IOException {
        boolean json = isJson(request.getContentType());
        if (bodyRequired && !json) return Optional.of(unsupportedMediaType());
        if (bodyRequired && body.length == 0)
            return Optional.of(respond(HttpStatus.BAD_REQUEST, ServerResponses.clientError(HttpStatus.BAD_REQUEST, "Request body is required")));

        String bankHeader = request.getHeader(BANK_CODE_HEADER);
        List<FieldError> errors = new ArrayList<>();

        Map<String, List<String>> query;
        try {
            query = parseQuery(request.getQueryString());
        } catch (IllegalArgumentException e) {
            log.info("Rejected {} {}: malformed query string", request.getMethod(), request.getRequestURI());
            return Optional.of(respond(HttpStatus.BAD_REQUEST, ServerResponses.clientError(HttpStatus.BAD_REQUEST, "Malformed query string")));
        }
        errors.addAll(validator.validateQuery(query, bankHeader));

        if (body.length > 0) {
            if (json) {
                JsonNode root;
                try {
                    root = strictReader.readTree(body);
                } catch (JsonProcessingException e) {
                    // Only the parser's short reason is logged, never the body.
                    log.info("Rejected {} {}: malformed JSON ({})", request.getMethod(), request.getRequestURI(), e.getOriginalMessage());
                    return Optional.of(respond(HttpStatus.BAD_REQUEST, ServerResponses.clientError(HttpStatus.BAD_REQUEST, "Malformed JSON request")));
                }
                errors.addAll(validator.validate(root, bankHeader));
            } else if (!isNonJsonPath(request.getRequestURI())) {
                log.info("Rejected {} {}: Content-Type {} is not JSON", request.getMethod(), request.getRequestURI(), request.getContentType());
                return Optional.of(unsupportedMediaType());
            }
        }

        if (errors.isEmpty()) return Optional.empty();
        // Field names only: the values are PI and stay out of the log.
        log.info("Rejected {} {}: invalid {}", request.getMethod(), request.getRequestURI(),
                errors.stream().map(FieldError::field).toList());
        return Optional.of(respond(HttpStatus.BAD_REQUEST, ServerResponses.validation(errors, props.echoRejectedValue())));
    }

    public ResponseEntity<byte[]> respond(HttpStatus status, Map<String, Object> body) throws IOException {
        return ResponseEntity.status(status).contentType(MediaType.APPLICATION_JSON).body(mapper.writeValueAsBytes(body));
    }

    private ResponseEntity<byte[]> unsupportedMediaType() throws IOException {
        return respond(HttpStatus.UNSUPPORTED_MEDIA_TYPE,
                ServerResponses.clientError(HttpStatus.UNSUPPORTED_MEDIA_TYPE, "Content-Type must be application/json"));
    }

    private boolean isNonJsonPath(String uri) {
        return props.nonJsonPaths().stream().anyMatch(p -> paths.match(p, uri));
    }

    /** application/json, and any application/*+json (e.g. application/vnd.tokenization+json). */
    static boolean isJson(String contentType) {
        if (contentType == null) return false;
        try {
            MediaType type = MediaType.parseMediaType(contentType);
            return type.isCompatibleWith(MediaType.APPLICATION_JSON)
                    || ("application".equals(type.getType()) && "json".equals(type.getSubtypeSuffix()));
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    /** Decodes the raw query string the same way central (Spring) will. Throws IllegalArgumentException on bad escapes. */
    static Map<String, List<String>> parseQuery(String rawQuery) {
        Map<String, List<String>> params = new LinkedHashMap<>();
        if (rawQuery == null || rawQuery.isEmpty()) return params;
        for (String pair : rawQuery.split("&")) {
            if (pair.isEmpty()) continue;
            int eq = pair.indexOf('=');
            String name = URLDecoder.decode(eq < 0 ? pair : pair.substring(0, eq), StandardCharsets.UTF_8);
            String value = eq < 0 ? "" : URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8);
            params.computeIfAbsent(name, k -> new ArrayList<>()).add(value);
        }
        return params;
    }

    /** Thrown by {@link #readBody} and turned into a 413 by {@link ErrorHandlers}. */
    public static class BodyTooLargeException extends RuntimeException {
        BodyTooLargeException() {
            super("Request body is larger than validation.max-body-size", null, false, false);
        }
    }
}
