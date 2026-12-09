package com.tokenization.tokenagent.api;

import com.tokenization.tokenagent.config.AgentProperties.Client;
import com.tokenization.tokenagent.config.AgentProperties.Role;
import com.tokenization.tokenagent.proxy.ServerResponses;
import com.tokenization.tokenagent.proxy.ServerResponses.FieldError;
import com.tokenization.tokenagent.security.AgentAuthFilter;
import com.tokenization.tokenagent.token.PiType;
import com.tokenization.tokenagent.token.TokenErrors.RevealDeniedException;
import com.tokenization.tokenagent.token.TokenErrors.TokenInUseException;
import com.tokenization.tokenagent.token.TokenErrors.TokenNotFoundException;
import com.tokenization.tokenagent.token.TokenErrors.UpstreamException;
import com.tokenization.tokenagent.token.TokenizationService;
import com.tokenization.tokenagent.validation.PiValidator;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Bank-internal API (never expose it to central's network). Every call needs an API key (agent.clients):
 * <pre>
 *  POST /agent/tokenize          {type, value, bankCode?}   -> {token}          role TOKENIZE
 *  POST /agent/reveal            {token, purpose} + X-Actor -> {token, value}   role REVEAL
 *  POST /agent/admin/rotate/{type}                          -> new key version  role ADMIN (embedded vault only)
 * </pre>
 * Errors use central's v4 ServerResponse envelope. PI values are never echoed in errors.
 */
@RestController
@RequestMapping("/agent")
public class AgentController {

    private static final Logger log = LoggerFactory.getLogger(AgentController.class);

    public record TokenizeRequest(String type, String value, String bankCode) {}

    public record RevealRequest(String token, String purpose) {}

    private final TokenizationService tokens;
    private final PiValidator validator;

    public AgentController(TokenizationService tokens, PiValidator validator) {
        this.tokens = tokens;
        this.validator = validator;
    }

    @PostMapping("/tokenize")
    public ResponseEntity<Map<String, Object>> tokenize(HttpServletRequest http, @RequestBody TokenizeRequest req) {
        Client client = require(http, Role.TOKENIZE);
        List<FieldError> errors = new ArrayList<>();
        PiType type = parseType(req.type(), errors);
        if (req.value() == null || req.value().isBlank()) errors.add(new FieldError("value", null, "value is required"));
        if (errors.isEmpty()) validator.validate(type, req.value(), req.bankCode()).ifPresent(msg -> errors.add(new FieldError("value", null, msg)));
        if (!errors.isEmpty()) return ResponseEntity.badRequest().body(ServerResponses.validation(errors));
        log.debug("tokenize {} for {}", type, client.id());
        TokenizationService.Tokenized t = tokens.tokenize(type, req.value());
        Map<String, Object> out = new java.util.LinkedHashMap<>();
        out.put("token", t.token());
        if (t.globalId() != null) out.put("globalCustomerId", t.globalId());
        return ResponseEntity.ok(out);
    }

    @PostMapping("/reveal")
    public ResponseEntity<Map<String, Object>> reveal(HttpServletRequest http, @RequestBody RevealRequest req) {
        Client client = require(http, Role.REVEAL);
        String actor = http.getHeader("X-Actor");
        List<FieldError> errors = new ArrayList<>();
        if (req.token() == null || req.token().isBlank()) errors.add(new FieldError("token", null, "token is required"));
        if (req.purpose() == null || req.purpose().isBlank()) errors.add(new FieldError("purpose", null, "purpose is required"));
        if (actor == null || actor.isBlank() || actor.length() > 128) {
            errors.add(new FieldError("X-Actor", null, "header X-Actor is required: the person or service this reveal is for"));
        }
        if (!errors.isEmpty()) return ResponseEntity.badRequest().body(ServerResponses.validation(errors));
        // the audit names both: the authenticated client and the person it acts for
        String value = tokens.reveal(req.token(), req.purpose(), client.id() + ":" + actor);
        return ResponseEntity.ok(Map.of("token", req.token(), "value", value));
    }

    @PostMapping("/admin/rotate/{type}")
    public ResponseEntity<Map<String, Object>> rotate(HttpServletRequest http, @PathVariable String type) {
        Client client = require(http, Role.ADMIN);
        List<FieldError> errors = new ArrayList<>();
        PiType t = parseType(type, errors);
        if (!errors.isEmpty()) return ResponseEntity.badRequest().body(ServerResponses.validation(errors));
        return ResponseEntity.ok(tokens.rotate(t, client.id()));
    }

    // ------------------------------------------------------------------ helpers and error mapping

    private static Client require(HttpServletRequest http, Role role) {
        Client c = (Client) http.getAttribute(AgentAuthFilter.CLIENT_ATTRIBUTE);
        if (c == null || c.roles() == null || !c.roles().contains(role)) throw new ForbiddenException();
        return c;
    }

    private static PiType parseType(String raw, List<FieldError> errors) {
        if (raw == null || raw.isBlank()) {
            errors.add(new FieldError("type", null, "type is required"));
            return null;
        }
        try {
            return PiType.valueOf(raw.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            errors.add(new FieldError("type", null, "type must be one of MOBILE, ACCOUNT, NAME, EMAIL, TEXT"));
            return null;
        }
    }

    static class ForbiddenException extends RuntimeException { }

    @ExceptionHandler(ForbiddenException.class)
    public ResponseEntity<Map<String, Object>> forbidden() {
        return error(HttpStatus.FORBIDDEN, "This client may not perform this operation.");
    }

    @ExceptionHandler(RevealDeniedException.class)
    public ResponseEntity<Map<String, Object>> denied(RevealDeniedException e) {
        return error(HttpStatus.FORBIDDEN, e.getMessage());
    }

    @ExceptionHandler(TokenNotFoundException.class)
    public ResponseEntity<Map<String, Object>> notFound(TokenNotFoundException e) {
        return error(HttpStatus.NOT_FOUND, "Unknown token.");
    }

    @ExceptionHandler(TokenInUseException.class)
    public ResponseEntity<Map<String, Object>> inUse(TokenInUseException e) {
        return error(HttpStatus.CONFLICT, e.getMessage());
    }

    @ExceptionHandler(UnsupportedOperationException.class)
    public ResponseEntity<Map<String, Object>> unsupported(UnsupportedOperationException e) {
        return error(HttpStatus.CONFLICT, e.getMessage());
    }

    @ExceptionHandler(HttpMessageNotReadableException.class)
    public ResponseEntity<Map<String, Object>> unreadable() {
        return error(HttpStatus.BAD_REQUEST, "Malformed JSON request");
    }

    @ExceptionHandler(UpstreamException.class)
    public ResponseEntity<Map<String, Object>> upstream(UpstreamException e) {
        HttpStatus status = e.status() == 502 ? HttpStatus.BAD_GATEWAY : HttpStatus.SERVICE_UNAVAILABLE;
        return ResponseEntity.status(status).body(ServerResponses.serverError(status, ServerResponses.SERVER_ERROR,
                "Could not connect to external service at the moment.Please try in some time."));
    }

    private static ResponseEntity<Map<String, Object>> error(HttpStatus status, String message) {
        return ResponseEntity.status(status).body(ServerResponses.clientError(status, message));
    }
}
