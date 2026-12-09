package com.tokenization.vault.web;

import com.tokenization.vault.config.VaultProperties.Client;
import com.tokenization.vault.config.VaultProperties.Role;
import com.tokenization.vault.domain.PiType;
import com.tokenization.vault.service.VaultException;
import com.tokenization.vault.service.VaultService;
import com.tokenization.vault.service.VaultService.Caller;
import com.tokenization.vault.service.VaultService.RevealResult;
import com.tokenization.vault.service.VaultService.StoreResult;
import com.tokenization.vault.web.ServerResponses.FieldError;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** The vault's working API: store, look up and reveal. Roles: TOKENIZE for store and lookup, REVEAL for reveal. */
@RestController
@RequestMapping("/v1")
public class VaultController {

    public record StoreRequest(String type, String value, String token, String globalId, Integer retentionDays) {}
    public record LookupRequest(String type, String value) {}
    public record RevealRequest(String token, String purpose) {}
    public record RevealBatchRequest(List<String> tokens, String purpose) {}

    private final VaultService vault;
    private final Requests requests;

    public VaultController(VaultService vault, Requests requests) {
        this.vault = vault;
        this.requests = requests;
    }

    /** 201 when a new token was created, 200 when the value was already stored (same token returned). */
    @PostMapping("/tokens")
    public ResponseEntity<Map<String, Object>> store(HttpServletRequest http, @RequestBody StoreRequest body) {
        Client client = requests.require(http, Role.TOKENIZE);
        List<FieldError> errors = Requests.none();
        PiType type = requests.type(body.type(), errors);
        requests.value(body.value(), errors);
        if (body.token() != null) requests.token("token", body.token(), errors);
        if (body.globalId() != null) requests.token("globalId", body.globalId(), errors);
        if (body.retentionDays() != null && (body.retentionDays() < 1 || body.retentionDays() > 36500)) {
            errors.add(new FieldError("retentionDays", "retentionDays must be between 1 and 36500"));
        }
        Requests.failIfAny(errors);

        StoreResult r = vault.store(type, body.value(), body.token(), body.globalId(), body.retentionDays(), requests.caller(http, client, false));
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("token", r.token());
        out.put("created", r.created());
        if (r.globalId() != null) out.put("globalId", r.globalId());
        return ResponseEntity.status(r.created() ? HttpStatus.CREATED : HttpStatus.OK).body(out);
    }

    /** The token (and global customer ID, if it has one) for a value if stored, else 404. Never creates anything. */
    @PostMapping("/lookup")
    public Map<String, Object> lookup(HttpServletRequest http, @RequestBody LookupRequest body) {
        requests.require(http, Role.TOKENIZE);
        List<FieldError> errors = Requests.none();
        PiType type = requests.type(body.type(), errors);
        requests.value(body.value(), errors);
        Requests.failIfAny(errors);
        VaultService.LookupResult r = vault.lookup(type, body.value())
                .orElseThrow(() -> new VaultException(HttpStatus.NOT_FOUND, "NOT_STORED", "no token for this value"));
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("token", r.token());
        if (r.globalId() != null) out.put("globalId", r.globalId());
        return out;
    }

    @PostMapping("/reveal")
    public Map<String, Object> reveal(HttpServletRequest http, @RequestBody RevealRequest body) {
        Client client = requests.require(http, Role.REVEAL);
        List<FieldError> errors = Requests.none();
        requests.token("token", body.token(), errors);
        requests.purpose(body.purpose(), errors);
        Caller caller = null;
        try {
            caller = requests.caller(http, client, true);
        } catch (Requests.ValidationFailure f) {
            errors.addAll(f.errors());
        }
        Requests.failIfAny(errors);
        String value = vault.reveal(body.token(), body.purpose(), caller);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("token", body.token());
        out.put("value", value);
        return out;
    }

    /** One result per token, each with its own status; a refused token does not fail the others. */
    @PostMapping("/reveal/batch")
    public Map<String, Object> revealBatch(HttpServletRequest http, @RequestBody RevealBatchRequest body) {
        Client client = requests.require(http, Role.REVEAL);
        List<FieldError> errors = Requests.none();
        if (body.tokens() == null || body.tokens().isEmpty()) errors.add(new FieldError("tokens", "tokens is required"));
        else for (int i = 0; i < body.tokens().size(); i++) requests.token("tokens[" + i + "]", body.tokens().get(i), errors);
        requests.purpose(body.purpose(), errors);
        Caller caller = null;
        try {
            caller = requests.caller(http, client, true);
        } catch (Requests.ValidationFailure f) {
            errors.addAll(f.errors());
        }
        Requests.failIfAny(errors);
        List<Map<String, Object>> results = vault.revealBatch(body.tokens(), body.purpose(), caller).stream().map(VaultController::toMap).toList();
        return Map.of("results", results);
    }

    private static Map<String, Object> toMap(RevealResult r) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("token", r.token());
        m.put("status", r.status());
        if (r.value() != null) m.put("value", r.value());
        if (r.reason() != null) m.put("reason", r.reason());
        return m;
    }
}
