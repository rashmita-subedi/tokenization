package com.tokenization.validation.web;

import com.fasterxml.jackson.databind.JsonNode;
import org.springframework.http.HttpStatus;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * STEP 4 of the flow: shape the answer. Builds bodies in the exact shape of common's
 * {@code ServerResponse} (as produced by its RestExceptionHandler), so callers parse these errors the same way as
 * central's v4 errors. Extracted from the agent's {@code proxy.ServerResponses}.
 */
public final class ServerResponses {

    /** ServerResponseStatus codes from common. */
    public static final int VALIDATION_ERROR = 41;
    public static final int SERVER_ERROR = 50;
    public static final int GATEWAY_TIMEOUT = 54;

    private static final DateTimeFormatter TIMESTAMP = DateTimeFormatter.ofPattern("dd-MM-yyyy hh:mm:ss a", Locale.ENGLISH);

    private ServerResponses() { }

    /** One field error: where (path), what was sent, and why it was refused. */
    public record FieldError(String field, Object rejectedValue, String message) { }

    /**
     * 400 / 41 / "Request body is invalid." + one entry per failing field.
     * With {@code echoRejectedValue=false} the entry has only field and message, so no real PI leaves the service.
     */
    public static Map<String, Object> validation(List<FieldError> errors, boolean echoRejectedValue) {
        List<Map<String, Object>> apiErrors = new ArrayList<>();
        for (FieldError e : errors) {
            Map<String, Object> entry = new LinkedHashMap<>();
            entry.put("field", e.field());
            if (echoRejectedValue) entry.put("rejectedValue", e.rejectedValue());
            entry.put("message", e.message());
            apiErrors.add(entry);
        }
        Map<String, Object> error = new LinkedHashMap<>();
        error.put("title", "ERROR");
        error.put("message", "Request body is invalid.");
        error.put("apiErrors", apiErrors);
        return build(HttpStatus.BAD_REQUEST, VALIDATION_ERROR, "Request body is invalid.", error);
    }

    /** Client errors without field details (malformed body, wrong content type): code 41. */
    public static Map<String, Object> clientError(HttpStatus status, String message) {
        return build(status, VALIDATION_ERROR, message, null);
    }

    public static Map<String, Object> serverError(HttpStatus status, String message) {
        return build(status, SERVER_ERROR, message, null);
    }

    public static Map<String, Object> serverError(HttpStatus status, int code, String message) {
        return build(status, code, message, null);
    }

    /** True when central already answered in ServerResponse shape, so its body can pass through untouched. */
    public static boolean isServerResponse(JsonNode node) {
        return node != null && node.isObject() && node.has("statusCode") && node.has("code") && node.has("phrase");
    }

    /** The answer for a request that passed every rule. */
    public static Map<String, Object> valid() {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("status", HttpStatus.OK.name());
        body.put("statusCode", HttpStatus.OK.value());
        body.put("message", "Request is valid.");
        body.put("timestamp", LocalDateTime.now().format(TIMESTAMP));
        return body;
    }

    private static Map<String, Object> build(HttpStatus status, int code, String message, Object error) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("status", status.name());
        body.put("statusCode", status.value());
        body.put("series", status.series().name());
        body.put("code", code);
        body.put("phrase", switch (code) {
            case VALIDATION_ERROR -> "Validation error";
            case GATEWAY_TIMEOUT -> "Gateway time out";
            default -> "Server error";
        });
        body.put("message", message);
        if (error != null) body.put("error", error);
        body.put("timestamp", LocalDateTime.now().format(TIMESTAMP));
        return body;
    }
}
