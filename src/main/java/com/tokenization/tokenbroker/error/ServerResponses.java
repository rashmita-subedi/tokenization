package com.tokenization.tokenbroker.error;

import org.springframework.http.HttpStatus;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Error bodies in the same ServerResponse shape the tokenization agent returns (see the agent's ServerResponses),
 * so banks parse broker, agent and central errors the same way. Field errors never carry a rejectedValue:
 * the point of this service is that no PII ends up in responses or logs.
 */
public final class ServerResponses {

    public static final int VALIDATION_ERROR = 41;
    public static final int SERVER_ERROR = 50;
    public static final String INVALID_BODY = "Request body is invalid.";

    private static final DateTimeFormatter TIMESTAMP = DateTimeFormatter.ofPattern("dd-MM-yyyy hh:mm:ss a", Locale.ENGLISH);

    private ServerResponses() { }

    /** One entry per failing field. No rejectedValue on purpose. */
    public record FieldError(String field, String message) { }

    public static Map<String, Object> body(int statusCode, String message, List<FieldError> apiErrors) {
        HttpStatus status = HttpStatus.resolve(statusCode);
        if (status == null) status = HttpStatus.INTERNAL_SERVER_ERROR;
        int code = statusCode >= 500 ? SERVER_ERROR : VALIDATION_ERROR;
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("status", status.name());
        body.put("statusCode", statusCode);
        body.put("series", status.series().name());
        body.put("code", code);
        body.put("phrase", code == VALIDATION_ERROR ? "Validation error" : "Server error");
        body.put("message", message);
        if (apiErrors != null) {
            Map<String, Object> error = new LinkedHashMap<>();
            error.put("title", "ERROR");
            error.put("message", message);
            error.put("apiErrors", apiErrors);
            body.put("error", error);
        }
        body.put("timestamp", LocalDateTime.now().format(TIMESTAMP));
        return body;
    }
}
