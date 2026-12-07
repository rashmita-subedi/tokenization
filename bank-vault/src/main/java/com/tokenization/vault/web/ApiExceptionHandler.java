package com.tokenization.vault.web;

import com.tokenization.vault.service.VaultException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.HttpMediaTypeNotSupportedException;
import org.springframework.web.HttpRequestMethodNotSupportedException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.servlet.resource.NoResourceFoundException;

import java.util.Map;

/** Turns every failure into the ServerResponse shape. No stack trace and no request data ever reaches the caller or the log. */
@RestControllerAdvice
public class ApiExceptionHandler {

    private static final Logger log = LoggerFactory.getLogger(ApiExceptionHandler.class);

    @ExceptionHandler(VaultException.class)
    public ResponseEntity<Map<String, Object>> vault(VaultException e) {
        return ResponseEntity.status(e.status()).body(ServerResponses.error(e.status(), e.reason(), e.getMessage()));
    }

    @ExceptionHandler(Requests.ValidationFailure.class)
    public ResponseEntity<Map<String, Object>> validation(Requests.ValidationFailure e) {
        return ResponseEntity.badRequest().body(ServerResponses.validation(e.errors()));
    }

    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<Map<String, Object>> malformed(HttpMessageNotReadableException e) {
        return ResponseEntity.badRequest().body(ServerResponses.error(HttpStatus.BAD_REQUEST, "MALFORMED_JSON", "Malformed JSON request"));
    }

    @ExceptionHandler(HttpMediaTypeNotSupportedException.class)
    public ResponseEntity<Map<String, Object>> mediaType(HttpMediaTypeNotSupportedException e) {
        return ResponseEntity.status(HttpStatus.UNSUPPORTED_MEDIA_TYPE)
                .body(ServerResponses.error(HttpStatus.UNSUPPORTED_MEDIA_TYPE, "UNSUPPORTED_MEDIA_TYPE", "Content-Type must be application/json"));
    }

    @ExceptionHandler(HttpRequestMethodNotSupportedException.class)
    public ResponseEntity<Map<String, Object>> method(HttpRequestMethodNotSupportedException e) {
        return ResponseEntity.status(HttpStatus.METHOD_NOT_ALLOWED)
                .body(ServerResponses.error(HttpStatus.METHOD_NOT_ALLOWED, "METHOD_NOT_ALLOWED", "Method not allowed."));
    }

    @ExceptionHandler(NoResourceFoundException.class)
    public ResponseEntity<Map<String, Object>> notFound(NoResourceFoundException e) {
        return ResponseEntity.status(HttpStatus.NOT_FOUND).body(ServerResponses.error(HttpStatus.NOT_FOUND, "NOT_FOUND", "Not found."));
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<Map<String, Object>> unexpected(Exception e) {
        log.error("Unexpected error: {}", e.toString());          // class and message only; never the request
        return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                .body(ServerResponses.error(HttpStatus.INTERNAL_SERVER_ERROR, "INTERNAL_ERROR", "Server error. Please try again in some time."));
    }
}
