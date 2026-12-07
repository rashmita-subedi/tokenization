package com.tokenization.vault.web;

import com.tokenization.vault.config.VaultProperties;
import com.tokenization.vault.config.VaultProperties.Client;
import com.tokenization.vault.config.VaultProperties.Role;
import com.tokenization.vault.domain.PiType;
import com.tokenization.vault.service.VaultException;
import com.tokenization.vault.service.VaultService.Caller;
import com.tokenization.vault.web.ServerResponses.FieldError;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

/** Request-side helpers shared by the controllers: who is calling, what role they need, and field checks. */
@Component
public class Requests {

    private static final Pattern PURPOSE = Pattern.compile("^[A-Za-z0-9_]{1,64}$");
    private static final Pattern TOKEN_SHAPE = Pattern.compile("^[A-Za-z0-9._@-]{4,64}$");

    private final VaultProperties props;

    public Requests(VaultProperties props) {
        this.props = props;
    }

    public Client client(HttpServletRequest request) {
        return (Client) request.getAttribute(ClientAuthFilter.CLIENT_ATTRIBUTE);
    }

    public Client require(HttpServletRequest request, Role role) {
        Client c = client(request);
        if (c.roles() == null || !c.roles().contains(role)) {
            throw new VaultException(HttpStatus.FORBIDDEN, "ROLE_REQUIRED", "This client may not perform this operation.");
        }
        return c;
    }

    public Caller caller(HttpServletRequest request, Client client, boolean actorRequired) {
        String actor = request.getHeader("X-Actor");
        if (actorRequired && (actor == null || actor.isBlank())) {
            throw new ValidationFailure(List.of(new FieldError("X-Actor", "header X-Actor is required (who is this on behalf of)")));
        }
        return new Caller(client.id(), actor == null ? client.id() : actor);
    }

    // ---- field checks: each returns nothing, and adds a message (never the value) when it fails ----

    public PiType type(String raw, List<FieldError> errors) {
        if (raw == null || raw.isBlank()) { errors.add(new FieldError("type", "type is required")); return null; }
        try {
            return PiType.valueOf(raw.toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            errors.add(new FieldError("type", "type must be one of MOBILE, ACCOUNT, NAME, EMAIL, TEXT"));
            return null;
        }
    }

    public void value(String value, List<FieldError> errors) {
        if (value == null || value.isBlank()) errors.add(new FieldError("value", "value is required"));
        else if (value.length() > props.limits().maxValueLength()) {
            errors.add(new FieldError("value", "value must be at most " + props.limits().maxValueLength() + " characters"));
        }
    }

    public void purpose(String purpose, List<FieldError> errors) {
        if (purpose == null || !PURPOSE.matcher(purpose).matches()) {
            errors.add(new FieldError("purpose", "purpose is required (letters, digits and underscore, up to 64)"));
        }
    }

    public void token(String field, String token, List<FieldError> errors) {
        if (token == null || !TOKEN_SHAPE.matcher(token).matches()) errors.add(new FieldError(field, field + " is required and must look like a token"));
    }

    public static List<FieldError> none() {
        return new ArrayList<>();
    }

    public static void failIfAny(List<FieldError> errors) {
        if (!errors.isEmpty()) throw new ValidationFailure(errors);
    }

    /** Thrown when a request fails field checks; becomes the 400 validation body. */
    public static class ValidationFailure extends RuntimeException {
        private final transient List<FieldError> errors;

        public ValidationFailure(List<FieldError> errors) {
            super("Request body is invalid.");
            this.errors = errors;
        }

        public List<FieldError> errors() { return errors; }
    }
}
