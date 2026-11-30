package com.foneloan.tokenagent.proxy;

import com.fasterxml.jackson.databind.JsonNode;
import org.springframework.http.HttpStatus;

import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Builds error bodies in the exact shape of foneloan-common's {@code com.foneloan.response.ServerResponse}
 * (as produced by its RestExceptionHandler), so clients parse agent errors the same way as central's v4 errors.
 */
public final class ServerResponses {

    /** ServerResponseStatus codes from foneloan-common. */
    public static final int VALIDATION_ERROR = 41;
    public static final int SERVER_ERROR = 50;
    public static final int GATEWAY_TIMEOUT = 54;

    private static final DateTimeFormatter TIMESTAMP = DateTimeFormatter.ofPattern("dd-MM-yyyy hh:mm:ss a", Locale.ENGLISH);

    private ServerResponses() { }

    /** One field error, same as foneloan-common ApiValidationError. */
    public record FieldError(String field, Object rejectedValue, String message) { }

    /** Same as RestExceptionHandler#handleValidationExceptions: 400 / 41 / "Request body is invalid." + apiErrors. */
    public static Map<String, Object> validation(List<FieldError> errors) {
        Map<String, Object> apiError = new LinkedHashMap<>();
        apiError.put("title", "ERROR");
        apiError.put("message", "Request body is invalid.");
        apiError.put("apiErrors", errors);
        return build(HttpStatus.BAD_REQUEST, VALIDATION_ERROR, "Request body is invalid.", apiError);
    }

    /** Client errors without field details (malformed body, not found, ...): code 41, like BadRequest/NotFoundException. */
    public static Map<String, Object> clientError(HttpStatus status, String message) {
        return build(status, VALIDATION_ERROR, message, null);
    }

    public static Map<String, Object> serverError(HttpStatus status, int code, String message) {
        return build(status, code, message, null);
    }

    /** True when central already answered in ServerResponse shape, so its body can pass through untouched. */
    public static boolean isServerResponse(JsonNode node) {
        return node != null && node.isObject() && node.has("statusCode") && node.has("code") && node.has("phrase");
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
        if (error != null) body.put("error", error); // ServerResponse is @JsonInclude(NON_NULL)
        body.put("timestamp", LocalDateTime.now().format(TIMESTAMP));
        return body;
    }
}
