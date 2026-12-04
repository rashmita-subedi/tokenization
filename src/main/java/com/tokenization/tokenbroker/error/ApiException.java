package com.tokenization.tokenbroker.error;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** An error with an HTTP status, rendered in the ServerResponse envelope. Never put a submitted value in it. */
public class ApiException extends RuntimeException {

    private final int status;
    private final List<ServerResponses.FieldError> apiErrors;
    private final Map<String, String> headers = new LinkedHashMap<>();

    public ApiException(int status, String message) {
        this(status, message, null);
    }

    public ApiException(int status, String message, List<ServerResponses.FieldError> apiErrors) {
        super(message, null, false, false);   // no stack trace: these are expected answers, not faults
        this.status = status;
        this.apiErrors = apiErrors;
    }

    /** 400 "Request body is invalid." with one field error. */
    public static ApiException invalid(String field, String message) {
        return new ApiException(400, ServerResponses.INVALID_BODY, List.of(new ServerResponses.FieldError(field, message)));
    }

    public ApiException withHeader(String name, String value) {
        headers.put(name, value);
        return this;
    }

    public int status() { return status; }

    public List<ServerResponses.FieldError> apiErrors() { return apiErrors; }

    public Map<String, String> headers() { return headers; }

    public Map<String, Object> toBody() {
        return ServerResponses.body(status, getMessage(), apiErrors);
    }
}
