package com.tokenization.validation.web;

import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.ErrorResponse;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.client.ResourceAccessException;

import java.io.IOException;
import java.net.SocketTimeoutException;
import java.net.http.HttpTimeoutException;

/**
 * Every error leaves in the v4 envelope, with no stack trace and no request body.
 * Shared by the proxy and /validate.
 */
@RestControllerAdvice
public class ErrorHandlers {

    private static final Logger log = LoggerFactory.getLogger(ErrorHandlers.class);

    private final RequestGuard guard;

    public ErrorHandlers(RequestGuard guard) {
        this.guard = guard;
    }

    @ExceptionHandler(RequestGuard.BodyTooLargeException.class)
    public ResponseEntity<byte[]> tooLarge(HttpServletRequest request) throws IOException {
        log.info("Rejected {} {}: body too large", request.getMethod(), request.getRequestURI());
        return guard.respond(HttpStatus.PAYLOAD_TOO_LARGE,
                ServerResponses.clientError(HttpStatus.PAYLOAD_TOO_LARGE, "Request body is too large"));
    }

    /**
     * Central unreachable or too slow: same messages as common's RestExceptionHandler.
     * A timeout means central MAY have processed the request; the client must check before retrying.
     */
    @ExceptionHandler(ResourceAccessException.class)
    public ResponseEntity<byte[]> centralUnavailable(ResourceAccessException e, HttpServletRequest request) throws IOException {
        if (isTimeout(e)) {
            log.error("Timed out waiting for central on {} {} (central may still complete it): {}",
                    request.getMethod(), request.getRequestURI(), e.getMessage());
            return guard.respond(HttpStatus.GATEWAY_TIMEOUT, ServerResponses.serverError(HttpStatus.GATEWAY_TIMEOUT,
                    ServerResponses.GATEWAY_TIMEOUT, "Connection Timeout Exception Occurred."));
        }
        log.error("Could not reach central on {} {}: {}", request.getMethod(), request.getRequestURI(), e.getMessage());
        return guard.respond(HttpStatus.SERVICE_UNAVAILABLE, ServerResponses.serverError(HttpStatus.SERVICE_UNAVAILABLE,
                ServerResponses.SERVER_ERROR, "Could not connect to external service at the moment.Please try in some time."));
    }

    /** Spring's own client errors (unknown path, wrong method, ...): their status, in the v4 envelope. */
    @ExceptionHandler(Exception.class)
    public ResponseEntity<byte[]> unexpected(Exception e, HttpServletRequest request) throws IOException {
        if (e instanceof ErrorResponse er && er.getStatusCode().is4xxClientError()) {
            HttpStatus status = HttpStatus.valueOf(er.getStatusCode().value());
            String message = switch (status) {
                case NOT_FOUND -> "No API found for " + request.getMethod() + " " + request.getRequestURI() + ".";
                case METHOD_NOT_ALLOWED -> "Method " + request.getMethod() + " is not allowed for " + request.getRequestURI() + ".";
                default -> status.getReasonPhrase() + ".";
            };
            return guard.respond(status, ServerResponses.clientError(status, message));
        }
        log.error("Unexpected error on {} {}", request.getMethod(), request.getRequestURI(), e);
        return guard.respond(HttpStatus.INTERNAL_SERVER_ERROR, ServerResponses.serverError(HttpStatus.INTERNAL_SERVER_ERROR,
                "Server error. Please try again in some time."));
    }

    private static boolean isTimeout(Throwable e) {
        for (Throwable t = e; t != null; t = t.getCause())
            if (t instanceof SocketTimeoutException || t instanceof HttpTimeoutException) return true;
        return false;
    }
}
