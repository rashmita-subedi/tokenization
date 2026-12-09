package com.tokenization.vault.service;

import com.tokenization.vault.audit.AuditService;
import com.tokenization.vault.audit.AuditService.Event;
import com.tokenization.vault.config.VaultProperties;
import com.tokenization.vault.config.VaultProperties.Purpose;
import com.tokenization.vault.crypto.CryptoService;
import com.tokenization.vault.crypto.CryptoService.Encrypted;
import com.tokenization.vault.crypto.KeyProvider;
import com.tokenization.vault.domain.PiType;
import com.tokenization.vault.store.VaultRepository;
import com.tokenization.vault.store.VaultRepository.Row;
import com.tokenization.vault.store.VaultRepository.Status;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

/**
 * The vault's rules. Transactions are explicit (TransactionTemplate) so what is atomic is visible in the code.
 * Audit entries are written separately (own transaction), so refusals are recorded even though the request rolls back.
 */
@Service
public class VaultService {

    private static final int MAX_TOKEN_ATTEMPTS = 10;

    /** {@code globalId}: the cross-bank global customer ID stored with the value, or null. */
    public record StoreResult(String token, boolean created, String globalId) {}

    /** A stored value's bank token and its global customer ID (null when it has none). */
    public record LookupResult(String token, String globalId) {}

    public record RevealResult(String token, String value, int status, String reason) {}

    /** Who is calling: the authenticated client service, and the person or service the call is on behalf of. */
    public record Caller(String clientId, String actor) {}

    private final VaultRepository repo;
    private final CryptoService crypto;
    private final KeyProvider keys;
    private final AuditService audit;
    private final VaultProperties props;
    private final TransactionTemplate tx;

    public VaultService(VaultRepository repo, CryptoService crypto, KeyProvider keys, AuditService audit,
                        VaultProperties props, PlatformTransactionManager txManager) {
        this.repo = repo;
        this.crypto = crypto;
        this.keys = keys;
        this.audit = audit;
        this.props = props;
        this.tx = new TransactionTemplate(txManager);
    }

    // ------------------------------------------------------------------ store / lookup

    /**
     * Stores a value and returns its token. Idempotent: the same value (after normalization) always gets the same token.
     * {@code suppliedToken} lets another component choose the token; it must have the type's token shape, and must not
     * already belong to a different value.
     * {@code globalId} is the cross-bank global customer ID from the token registry, kept beside the bank's own token.
     * A value stored without one gets it on a later store (the backfill); a different one for the same value is a 409.
     */
    public StoreResult store(PiType type, String value, String suppliedToken, Integer retentionDays, Caller caller) {
        return store(type, value, suppliedToken, null, retentionDays, caller);
    }

    public StoreResult store(PiType type, String value, String suppliedToken, String globalId, Integer retentionDays, Caller caller) {
        if (suppliedToken != null && !type.isValidToken(suppliedToken)) {
            throw new VaultException(HttpStatus.BAD_REQUEST, "TOKEN_FORMAT", "token does not have the " + type + " token format");
        }
        if (globalId != null && !type.isValidToken(globalId)) {
            throw new VaultException(HttpStatus.BAD_REQUEST, "GLOBAL_ID_FORMAT", "globalId does not have the " + type + " token format");
        }
        String matchKey = crypto.matchKey(type, type.normalize(value));
        Instant now = Instant.now().truncatedTo(ChronoUnit.MICROS);
        Instant retentionUntil = retentionDays == null ? null : now.plus(Duration.ofDays(retentionDays));

        Outcome outcome = null;
        try {
            // Each attempt is its own transaction: on PostgreSQL a failed INSERT aborts the transaction, so a race on a
            // unique constraint is handled by rolling back and retrying, and the retry sees the winner's row.
            for (int attempt = 0; attempt < MAX_TOKEN_ATTEMPTS && outcome == null; attempt++) {
                try {
                    outcome = tx.execute(s -> insertOrReuse(type, value, matchKey, suppliedToken, globalId, now, retentionUntil));
                } catch (DuplicateKeyException race) {
                    // another request stored this value, or took this token, a moment ago: loop and re-read
                }
            }
            if (outcome == null) throw new VaultException(HttpStatus.SERVICE_UNAVAILABLE, "TOKEN_SPACE", "could not allocate a unique token");
        } catch (VaultException e) {
            audit.record(new Event("STORE", type, suppliedToken, null, caller.actor(), caller.clientId(), "CONFLICT", e.reason()));
            throw e;
        }
        StoreResult result = outcome.result();
        if (result.created()) {
            audit.record(new Event("STORE", type, result.token(), null, caller.actor(), caller.clientId(), "OK",
                    result.globalId() == null ? "new token" : "new token, global id " + result.globalId()));
        } else if (outcome.attached()) {
            audit.record(new Event("GLOBAL_ID", type, result.token(), null, caller.actor(), caller.clientId(), "OK", "global id " + result.globalId()));
        }
        return result;
    }

    /** What one attempt did: {@code attached} = an existing value just got its global customer ID. */
    private record Outcome(StoreResult result, boolean attached) {}

    private Outcome insertOrReuse(PiType type, String value, String matchKey, String supplied, String globalId,
                                      Instant now, Instant retentionUntil) {
        Optional<Row> existing = repo.findByMatchKey(type, matchKey);
        if (existing.isPresent()) return reuse(existing.get(), supplied, globalId);
        if (globalId != null && repo.findByGlobalId(globalId).isPresent()) {
            throw new VaultException(HttpStatus.CONFLICT, "GLOBAL_ID_IN_USE", "this global id already belongs to another value");
        }

        for (int attempt = 0; attempt < MAX_TOKEN_ATTEMPTS; attempt++) {
            String token = supplied != null ? supplied : type.generateToken();
            if (repo.findByToken(token).isPresent()) {
                if (supplied != null) throw new VaultException(HttpStatus.CONFLICT, "TOKEN_IN_USE", "token already belongs to another value");
                continue;                                                   // random collision: draw another
            }
            Encrypted enc = crypto.encrypt(type, token, value);
            repo.insert(new Row(token, type, matchKey, enc.iv(), enc.ciphertext(), enc.keyVersion(), Status.ACTIVE, now, retentionUntil, globalId));
            return new Outcome(new StoreResult(token, true, globalId), false);       // a DuplicateKeyException is handled by store(), in a fresh transaction
        }
        throw new VaultException(HttpStatus.SERVICE_UNAVAILABLE, "TOKEN_SPACE", "could not allocate a unique token");
    }

    private Outcome reuse(Row existing, String supplied, String globalId) {
        if (supplied != null && !supplied.equals(existing.token())) {
            throw new VaultException(HttpStatus.CONFLICT, "VALUE_HAS_OTHER_TOKEN", "this value is already stored under a different token");
        }
        if (globalId == null || globalId.equals(existing.globalId())) return new Outcome(new StoreResult(existing.token(), false, existing.globalId()), false);
        if (existing.globalId() != null) {
            throw new VaultException(HttpStatus.CONFLICT, "VALUE_HAS_OTHER_GLOBAL_ID", "this value already has a different global id");
        }
        if (repo.findByGlobalId(globalId).isPresent()) {
            throw new VaultException(HttpStatus.CONFLICT, "GLOBAL_ID_IN_USE", "this global id already belongs to another value");
        }
        if (repo.setGlobalId(existing.token(), globalId) == 0) {
            throw new VaultException(HttpStatus.CONFLICT, "VALUE_CHANGED", "the value was changed or erased meanwhile; retry");
        }
        return new Outcome(new StoreResult(existing.token(), false, globalId), true);
    }

    /** The token and global customer ID for a value, if it is stored. Never creates anything. */
    public Optional<LookupResult> lookup(PiType type, String value) {
        return repo.findByMatchKey(type, crypto.matchKey(type, type.normalize(value))).map(r -> new LookupResult(r.token(), r.globalId()));
    }

    // ------------------------------------------------------------------ reveal

    /**
     * Returns the real value, or refuses. Checks, in order: purpose known, token exists and is not erased, the purpose
     * allows this PI type and this client, and the per-token usage limit. Every outcome is audited; if the audit entry
     * cannot be written the value is NOT returned.
     */
    public String reveal(String token, String purposeRaw, Caller caller) {
        String purpose = purposeRaw == null ? "" : purposeRaw.toUpperCase(Locale.ROOT);
        Purpose policy = props.purposes().get(purpose);
        if (policy == null) {
            throw refuse(null, token, purpose, caller, HttpStatus.FORBIDDEN, "PURPOSE_NOT_ALLOWED", "purpose is not allowed");
        }
        // Locking the row means two reveals of one token take turns, so the usage limit cannot be raced.
        return tx.execute(s -> {
            Row row = repo.lockByToken(token).orElseThrow(() ->
                    refuse(null, token, purpose, caller, HttpStatus.NOT_FOUND, "TOKEN_NOT_FOUND", "unknown token"));
            if (row.status() == Status.PURGED) {
                throw refuse(row.type(), token, purpose, caller, HttpStatus.GONE, "TOKEN_ERASED", "the value for this token has been erased");
            }
            if (policy.types() == null || !policy.types().contains(row.type())) {
                throw refuse(row.type(), token, purpose, caller, HttpStatus.FORBIDDEN, "TYPE_NOT_ALLOWED", "purpose does not allow this kind of value");
            }
            if (policy.clients() != null && !policy.clients().isEmpty() && !policy.clients().contains(caller.clientId())) {
                throw refuse(row.type(), token, purpose, caller, HttpStatus.FORBIDDEN, "CLIENT_NOT_ALLOWED", "this client may not use this purpose");
            }
            if (policy.maxPerToken() > 0) {
                int used = audit.countAllowedReveals(token, purpose, Instant.now().minus(policy.window()));
                if (used >= policy.maxPerToken()) {
                    throw refuse(row.type(), token, purpose, caller, HttpStatus.TOO_MANY_REQUESTS, "LIMIT_REACHED",
                            "usage limit for this purpose has been reached");
                }
            }
            String value = crypto.decrypt(row.type(), row.token(), row.iv(), row.ciphertext(), row.keyVersion());
            audit.record(new Event("REVEAL", row.type(), token, purpose, caller.actor(), caller.clientId(), "OK", null));   // fail closed
            return value;
        });
    }

    /** Several tokens, one purpose. Each token succeeds or fails on its own; a refusal does not stop the others. */
    public List<RevealResult> revealBatch(List<String> tokens, String purpose, Caller caller) {
        if (tokens.size() > props.limits().maxBatch()) {
            throw new VaultException(HttpStatus.BAD_REQUEST, "BATCH_TOO_LARGE", "at most " + props.limits().maxBatch() + " tokens per request");
        }
        List<RevealResult> out = new ArrayList<>();
        for (String token : tokens) {
            try {
                out.add(new RevealResult(token, reveal(token, purpose, caller), 200, null));
            } catch (VaultException e) {
                out.add(new RevealResult(token, null, e.status().value(), e.reason()));
            }
        }
        return out;
    }

    private VaultException refuse(PiType type, String token, String purpose, Caller caller, HttpStatus status, String reason, String message) {
        audit.record(new Event("REVEAL", type, token, purpose, caller.actor(), caller.clientId(), reason, null));
        return new VaultException(status, reason, message);
    }

    // ------------------------------------------------------------------ key rotation and re-encryption

    public int rotate(PiType type, Caller caller) {
        int version = keys.rotate(type);
        audit.record(new Event("KEY_ROTATE", type, null, null, caller.actor(), caller.clientId(), "OK", "new version " + version));
        return version;
    }

    /**
     * Moves up to {@code max} rows of a type onto the current key. Each row is its own short transaction, so it is safe to
     * run while the vault is serving requests, and to stop and resume. Call again until remaining is 0.
     */
    public Map<String, Object> reencrypt(PiType type, int max, Caller caller) {
        int current = crypto.currentVersion(type);
        int done = 0;
        for (String token : repo.tokensToReencrypt(type, current, Math.min(max, props.limits().reencryptBatch()))) {
            Integer moved = tx.execute(s -> {
                Optional<Row> locked = repo.lockByToken(token);
                if (locked.isEmpty() || locked.get().status() != Status.ACTIVE || locked.get().keyVersion() >= current) return 0;
                Row r = locked.get();
                String value = crypto.decrypt(r.type(), r.token(), r.iv(), r.ciphertext(), r.keyVersion());
                Encrypted enc = crypto.encrypt(r.type(), r.token(), value);
                return repo.updateCiphertext(token, enc.iv(), enc.ciphertext(), enc.keyVersion(), r.keyVersion());
            });
            done += moved == null ? 0 : moved;
        }
        int remaining = repo.countToReencrypt(type, current);
        audit.record(new Event("REENCRYPT", type, null, null, caller.actor(), caller.clientId(), "OK", done + " row(s) to v" + current));
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("type", type.name());
        out.put("currentVersion", current);
        out.put("reEncrypted", done);
        out.put("remaining", remaining);
        return out;
    }

    // ------------------------------------------------------------------ re-token (cross-bank backfill)

    public record RetokenResult(String token, String newToken, boolean changed) {}

    /**
     * Gives a stored value a new token (an operator re-keying tool; the cross-bank backfill no longer moves tokens, it
     * attaches the global customer ID with POST /v1/tokens). Idempotent: repeating a move that already happened is
     * a no-op. Refused when the new token already belongs to another row (409 TOKEN_IN_USE: move that row first).
     */
    public RetokenResult retoken(String token, String newToken, Caller caller) {
        RetokenResult result = tx.execute(s -> {
            Optional<Row> locked = repo.lockByToken(token);
            Optional<Row> holder = repo.findByToken(newToken);
            if (locked.isEmpty()) {
                if (holder.isPresent() && holder.get().status() == Status.ACTIVE) return new RetokenResult(token, newToken, false);
                throw new VaultException(HttpStatus.NOT_FOUND, "TOKEN_NOT_FOUND", "unknown token");
            }
            Row r = locked.get();
            if (r.status() == Status.PURGED) {
                throw new VaultException(HttpStatus.GONE, "TOKEN_ERASED", "the value for this token has been erased");
            }
            if (!r.type().isValidToken(newToken)) {
                throw new VaultException(HttpStatus.BAD_REQUEST, "TOKEN_FORMAT", "newToken does not have the " + r.type() + " token format");
            }
            if (token.equals(newToken)) return new RetokenResult(token, newToken, false);
            if (holder.isPresent()) {
                throw new VaultException(HttpStatus.CONFLICT, "TOKEN_IN_USE", "newToken already belongs to another value");
            }
            String value = crypto.decrypt(r.type(), r.token(), r.iv(), r.ciphertext(), r.keyVersion());
            Encrypted enc = crypto.encrypt(r.type(), newToken, value);
            repo.retoken(token, newToken, enc.iv(), enc.ciphertext(), enc.keyVersion());
            return new RetokenResult(token, newToken, true);
        });
        if (result.changed()) {
            // The old token is kept in the hash-chained audit, so a lost mapping file can be rebuilt from audit_log.
            audit.record(new Event("RETOKEN", null, newToken, null, caller.actor(), caller.clientId(), "OK", "from " + token));
        }
        return result;
    }

    /** Active tokens of one type, for walking the vault in pages. Tokens only, never values. */
    public List<String> activeTokens(PiType type, String after, int limit) {
        return repo.activeTokens(type, after, Math.min(Math.max(limit, 1), props.limits().reencryptBatch()));
    }

    // ------------------------------------------------------------------ erasure and retention

    /** Erases one value: ciphertext and match key are removed, the token stays as an inert tombstone. */
    public void purge(String token, String reason, Caller caller) {
        Integer changed = tx.execute(s -> repo.lockByToken(token).map(r -> repo.purge(token, Instant.now())).orElse(-1));
        if (changed == null || changed < 0) {
            throw refuse(null, token, null, caller, HttpStatus.NOT_FOUND, "TOKEN_NOT_FOUND", "unknown token");
        }
        audit.record(new Event("PURGE", null, token, null, caller.actor(), caller.clientId(), changed > 0 ? "OK" : "ALREADY_ERASED",
                reason == null ? null : "reason: " + reason));
    }

    /** Erases values whose retention date has passed. Bounded per call, so run it repeatedly or on a schedule. */
    public Map<String, Object> purgeExpired(int max, Caller caller) {
        int purged = 0;
        for (String token : repo.expiredTokens(Instant.now(), Math.min(max, props.limits().reencryptBatch()))) {
            Integer n = tx.execute(s -> repo.lockByToken(token).map(r -> repo.purge(token, Instant.now())).orElse(0));
            if (n != null && n > 0) {
                purged += n;
                audit.record(new Event("PURGE", null, token, null, caller.actor(), caller.clientId(), "OK", "retention period ended"));
            }
        }
        return Map.of("purged", purged);
    }

    public List<Map<String, Object>> stats() {
        return repo.stats();
    }
}
