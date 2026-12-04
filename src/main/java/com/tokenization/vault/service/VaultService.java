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

    public record StoreResult(String token, boolean created) {}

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
     * {@code suppliedToken} lets another component choose the token (for example the cross-bank broker's global token);
     * it must have the type's token shape, and must not already belong to a different value.
     */
    public StoreResult store(PiType type, String value, String suppliedToken, Integer retentionDays, Caller caller) {
        if (suppliedToken != null && !type.isValidToken(suppliedToken)) {
            throw new VaultException(HttpStatus.BAD_REQUEST, "TOKEN_FORMAT", "token does not have the " + type + " token format");
        }
        String matchKey = crypto.matchKey(type, type.normalize(value));
        Instant now = Instant.now().truncatedTo(ChronoUnit.MICROS);
        Instant retentionUntil = retentionDays == null ? null : now.plus(Duration.ofDays(retentionDays));

        StoreResult result = null;
        try {
            // Each attempt is its own transaction: on PostgreSQL a failed INSERT aborts the transaction, so a race on a
            // unique constraint is handled by rolling back and retrying, and the retry sees the winner's row.
            for (int attempt = 0; attempt < MAX_TOKEN_ATTEMPTS && result == null; attempt++) {
                try {
                    result = tx.execute(s -> insertOrReuse(type, value, matchKey, suppliedToken, now, retentionUntil));
                } catch (DuplicateKeyException race) {
                    // another request stored this value, or took this token, a moment ago: loop and re-read
                }
            }
            if (result == null) throw new VaultException(HttpStatus.SERVICE_UNAVAILABLE, "TOKEN_SPACE", "could not allocate a unique token");
        } catch (VaultException e) {
            audit.record(new Event("STORE", type, suppliedToken, null, caller.actor(), caller.clientId(), "CONFLICT", e.reason()));
            throw e;
        }
        if (result.created()) {
            audit.record(new Event("STORE", type, result.token(), null, caller.actor(), caller.clientId(), "OK", "new token"));
        }
        return result;
    }

    private StoreResult insertOrReuse(PiType type, String value, String matchKey, String supplied, Instant now, Instant retentionUntil) {
        Optional<Row> existing = repo.findByMatchKey(type, matchKey);
        if (existing.isPresent()) return reuse(existing.get(), supplied);

        for (int attempt = 0; attempt < MAX_TOKEN_ATTEMPTS; attempt++) {
            String token = supplied != null ? supplied : type.generateToken();
            if (repo.findByToken(token).isPresent()) {
                if (supplied != null) throw new VaultException(HttpStatus.CONFLICT, "TOKEN_IN_USE", "token already belongs to another value");
                continue;                                                   // random collision: draw another
            }
            Encrypted enc = crypto.encrypt(type, token, value);
            repo.insert(new Row(token, type, matchKey, enc.iv(), enc.ciphertext(), enc.keyVersion(), Status.ACTIVE, now, retentionUntil));
            return new StoreResult(token, true);       // a DuplicateKeyException is handled by store(), in a fresh transaction
        }
        throw new VaultException(HttpStatus.SERVICE_UNAVAILABLE, "TOKEN_SPACE", "could not allocate a unique token");
    }

    private static StoreResult reuse(Row existing, String supplied) {
        if (supplied != null && !supplied.equals(existing.token())) {
            throw new VaultException(HttpStatus.CONFLICT, "VALUE_HAS_OTHER_TOKEN", "this value is already stored under a different token");
        }
        return new StoreResult(existing.token(), false);
    }

    /** The token for a value, if it is stored. Never creates one. */
    public Optional<String> lookup(PiType type, String value) {
        return repo.findByMatchKey(type, crypto.matchKey(type, type.normalize(value))).map(Row::token);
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
