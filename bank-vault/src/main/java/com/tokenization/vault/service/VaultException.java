package com.tokenization.vault.service;

import org.springframework.http.HttpStatus;

/** A refusal the caller should see. The message never contains a value. {@code reason} is a stable, machine-readable code. */
public class VaultException extends RuntimeException {

    private final HttpStatus status;
    private final String reason;

    public VaultException(HttpStatus status, String reason, String message) {
        super(message);
        this.status = status;
        this.reason = reason;
    }

    public HttpStatus status() { return status; }

    public String reason() { return reason; }
}
