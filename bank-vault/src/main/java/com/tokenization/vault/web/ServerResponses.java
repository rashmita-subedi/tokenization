package com.tokenization.vault.web;

import org.springframework.http.HttpStatus;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Error bodies in the shape of common's ServerResponse, the same as the tokenization agent returns, so callers
 * parse every service's errors one way. Field errors carry field and message only: a value is never echoed back.
 * An extra {@code reason} gives a stable code for programs (for example LIMIT_REACHED).
 */
public final class ServerResponses {

    public static final int VALIDATION_ERROR = 41;
    public static final int SERVER_ERROR = 50;
    private static final DateTimeFormatter TIMESTAMP = DateTimeFormatter.ofPattern("dd-MM-yyyy hh:mm:ss a", Locale.ENGLISH);

    private ServerResponses() { }

    public record FieldError(String field, String message) { }

    public static Map<String, Object> validation(List<FieldError> errors) {
        List<Map<String, Object>> apiErrors = new ArrayList<>();
        for (FieldError e : errors) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("field", e.field());
            m.put("message", e.message());
            apiErrors.add(m);
        }
        Map<String, Object> error = new LinkedHashMap<>();
        error.put("title", "ERROR");
        error.put("message", "Request body is invalid.");
        error.put("apiErrors", apiErrors);
        return build(HttpStatus.BAD_REQUEST, VALIDATION_ERROR, "Request body is invalid.", "VALIDATION_ERROR", error);
    }

    public static Map<String, Object> error(HttpStatus status, String reason, String message) {
        return build(status, status.is5xxServerError() ? SERVER_ERROR : VALIDATION_ERROR, message, reason, null);
    }

    private static Map<String, Object> build(HttpStatus status, int code, String message, String reason, Object error) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("status", status.name());
        body.put("statusCode", status.value());
        body.put("series", status.series().name());
        body.put("code", code);
        body.put("phrase", code == VALIDATION_ERROR ? "Validation error" : "Server error");
        body.put("message", message);
        if (reason != null) body.put("reason", reason);
        if (error != null) body.put("error", error);
        body.put("timestamp", LocalDateTime.now().format(TIMESTAMP));
        return body;
    }
}
