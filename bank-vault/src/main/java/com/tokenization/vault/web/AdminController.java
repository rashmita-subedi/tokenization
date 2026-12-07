package com.tokenization.vault.web;

import com.tokenization.vault.audit.AuditService;
import com.tokenization.vault.config.VaultProperties.Client;
import com.tokenization.vault.config.VaultProperties.Role;
import com.tokenization.vault.domain.PiType;
import com.tokenization.vault.service.VaultService;
import com.tokenization.vault.service.VaultService.Caller;
import com.tokenization.vault.web.ServerResponses.FieldError;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Operator API. Needs the ADMIN role. Keep it on the bank's management network. */
@RestController
@RequestMapping("/v1/admin")
public class AdminController {

    public record PurgeRequest(String token, String reason) {}
    public record ReencryptRequest(Integer max) {}

    private final VaultService vault;
    private final AuditService audit;
    private final Requests requests;

    public AdminController(VaultService vault, AuditService audit, Requests requests) {
        this.vault = vault;
        this.audit = audit;
        this.requests = requests;
    }

    /** Adds a new key version for the type. New values use it at once; old rows are moved by /reencrypt. */
    @PostMapping("/keys/{type}/rotate")
    public Map<String, Object> rotate(HttpServletRequest http, @PathVariable String type) {
        Client client = requests.require(http, Role.ADMIN);
        PiType t = pathType(type);
        int version = vault.rotate(t, requests.caller(http, client, false));
        return Map.of("type", t.name(), "currentVersion", version);
    }

    /** Moves up to {@code max} rows onto the current key. Call again until remaining is 0. */
    @PostMapping("/keys/{type}/reencrypt")
    public Map<String, Object> reencrypt(HttpServletRequest http, @PathVariable String type, @RequestBody(required = false) ReencryptRequest body) {
        Client client = requests.require(http, Role.ADMIN);
        int max = body == null || body.max() == null ? 1000 : body.max();
        if (max < 1) Requests.failIfAny(List.of(new FieldError("max", "max must be at least 1")));
        return vault.reencrypt(pathType(type), max, requests.caller(http, client, false));
    }

    /** Erases one value (right to erasure). The token stays as a tombstone; the ciphertext and match key are removed. */
    @PostMapping("/purge")
    public Map<String, Object> purge(HttpServletRequest http, @RequestBody PurgeRequest body) {
        Client client = requests.require(http, Role.ADMIN);
        List<FieldError> errors = Requests.none();
        requests.token("token", body.token(), errors);
        if (body.reason() != null && body.reason().length() > 120) errors.add(new FieldError("reason", "reason must be at most 120 characters"));
        Requests.failIfAny(errors);
        vault.purge(body.token(), body.reason(), requests.caller(http, client, false));
        return Map.of("token", body.token(), "status", "ERASED");
    }

    /** Erases every value whose retention period has ended (bounded per call). */
    @PostMapping("/purge-expired")
    public Map<String, Object> purgeExpired(HttpServletRequest http) {
        Client client = requests.require(http, Role.ADMIN);
        return vault.purgeExpired(1000, requests.caller(http, client, false));
    }

    /** Counts by type, status and key version. */
    @GetMapping("/stats")
    public Map<String, Object> stats(HttpServletRequest http) {
        requests.require(http, Role.ADMIN);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("rows", vault.stats());
        return out;
    }

    /** Recomputes the audit hash chain. valid=false names the first row that was changed or removed. */
    @GetMapping("/audit/verify")
    public Map<String, Object> verifyAudit(HttpServletRequest http) {
        requests.require(http, Role.ADMIN);
        return audit.verify();
    }

    public record RetokenRequest(String token, String newToken) {}

    /**
     * Cross-bank backfill: moves a stored value from its bank-local token to the broker's global token.
     * 200 {changed:true} when moved, {changed:false} when it already had that token; 409 TOKEN_IN_USE when another value
     * holds newToken. Central must apply the same old → new change (the agent's backfill command writes the mapping file).
     */
    @PostMapping("/retoken")
    public Map<String, Object> retoken(HttpServletRequest http, @RequestBody RetokenRequest body) {
        Client client = requests.require(http, Role.ADMIN);
        List<FieldError> errors = Requests.none();
        requests.token("token", body.token(), errors);
        requests.token("newToken", body.newToken(), errors);
        Requests.failIfAny(errors);
        VaultService.RetokenResult r = vault.retoken(body.token(), body.newToken(), requests.caller(http, client, false));
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("token", r.token());
        out.put("newToken", r.newToken());
        out.put("changed", r.changed());
        return out;
    }

    /** Active tokens of a type in token order (no values), paged with ?after=lastToken. For the backfill. */
    @GetMapping("/tokens/{type}")
    public Map<String, Object> tokens(HttpServletRequest http, @PathVariable String type,
                                      @org.springframework.web.bind.annotation.RequestParam(required = false) String after,
                                      @org.springframework.web.bind.annotation.RequestParam(defaultValue = "500") int limit) {
        requests.require(http, Role.ADMIN);
        List<FieldError> errors = Requests.none();
        if (after != null) requests.token("after", after, errors);
        Requests.failIfAny(errors);
        List<String> tokens = vault.activeTokens(pathType(type), after, limit);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("tokens", tokens);
        out.put("next", tokens.isEmpty() ? null : tokens.get(tokens.size() - 1));
        return out;
    }

    private static PiType pathType(String raw) {
        try {
            return PiType.valueOf(raw.toUpperCase());
        } catch (IllegalArgumentException e) {
            throw new Requests.ValidationFailure(List.of(new FieldError("type", "type must be one of MOBILE, ACCOUNT, NAME, EMAIL, TEXT")));
        }
    }
}
