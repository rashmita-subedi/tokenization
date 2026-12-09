package com.tokenization.tokenagent.store;

import com.tokenization.tokenagent.audit.AuditService;
import com.tokenization.tokenagent.crypto.CryptoService;
import com.tokenization.tokenagent.crypto.KeyProvider;
import com.tokenization.tokenagent.token.PiType;
import com.tokenization.tokenagent.token.TokenErrors.TokenInUseException;
import com.tokenization.tokenagent.token.TokenErrors.TokenNotFoundException;
import com.tokenization.tokenagent.token.TokenGenerator;
import com.tokenization.tokenagent.vault.VaultRepository;
import com.tokenization.tokenagent.vault.VaultRepository.VaultEntry;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.stereotype.Component;

import java.util.Collection;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/** Values in the agent's own database (H2 by default) with keys from agent.keys. Development and tests only. */
@Component
@ConditionalOnProperty(name = "agent.vault.mode", havingValue = "embedded", matchIfMissing = true)
public class EmbeddedPiStore implements PiStore {

    private static final int MAX_ATTEMPTS = 10;

    private final VaultRepository vault;
    private final CryptoService crypto;
    private final TokenGenerator generator;
    private final AuditService audit;
    private final KeyProvider keys;

    public EmbeddedPiStore(VaultRepository vault, CryptoService crypto, TokenGenerator generator, AuditService audit, KeyProvider keys) {
        this.vault = vault;
        this.crypto = crypto;
        this.generator = generator;
        this.audit = audit;
        this.keys = keys;
    }

    @Override
    public Optional<Stored> lookup(PiType type, String value) {
        return vault.findByMatchKey(type, crypto.matchKey(type, type.normalize(value))).map(e -> new Stored(e.token(), e.globalId()));
    }

    @Override
    public StoreResult store(PiType type, String value, String globalId) {
        String matchKey = crypto.matchKey(type, type.normalize(value));
        Optional<VaultEntry> existing = vault.findByMatchKey(type, matchKey);
        if (existing.isPresent()) return reuse(existing.get(), globalId);
        if (globalId != null && vault.findByGlobalId(globalId).isPresent()) throw new TokenInUseException("global id already belongs to another value");

        for (int attempt = 0; attempt < MAX_ATTEMPTS; attempt++) {
            String token = generator.generate(type);
            if (vault.tokenExists(token)) continue;
            CryptoService.Encrypted enc = crypto.encrypt(type, value);
            try {
                vault.insert(new VaultEntry(token, type, matchKey, enc.iv(), enc.ciphertext(), enc.keyVersion(), globalId));
                audit.record("TOKENIZE", type, token, null, "agent", "OK", globalId != null ? "new token, global id " + globalId : "new token");
                return new StoreResult(token, true, globalId);
            } catch (DuplicateKeyException race) {
                // a concurrent request stored the same value (reuse it), took this token (retry) or this global id (refuse)
                Optional<VaultEntry> winner = vault.findByMatchKey(type, matchKey);
                if (winner.isPresent()) return reuse(winner.get(), globalId);
                if (globalId != null && vault.findByGlobalId(globalId).isPresent()) throw new TokenInUseException("global id already belongs to another value");
            }
        }
        throw new IllegalStateException("Could not allocate a unique " + type + " token");
    }

    private StoreResult reuse(VaultEntry e, String globalId) {
        if (globalId == null || globalId.equals(e.globalId())) return new StoreResult(e.token(), false, e.globalId());
        if (e.globalId() != null) throw new TokenInUseException("this value already has a different global id");
        if (vault.findByGlobalId(globalId).isPresent()) throw new TokenInUseException("global id already belongs to another value");
        try {
            vault.setGlobalId(e.token(), globalId);
        } catch (DuplicateKeyException race) {
            throw new TokenInUseException("global id already belongs to another value");
        }
        audit.record("GLOBAL_ID", e.type(), e.token(), null, "agent", "OK", "global id " + globalId);
        return new StoreResult(e.token(), false, globalId);
    }

    @Override
    public String reveal(String token, String purpose, String actor) {
        VaultEntry e = vault.findByToken(token).orElseThrow(() -> {
            audit.record("REVEAL", null, token, purpose, actor, "NOT_FOUND", null);
            return new TokenNotFoundException(token);
        });
        audit.record("REVEAL", e.type(), token, purpose, actor, "OK", null);
        return decrypt(e);
    }

    @Override
    public Map<String, String> revealForResponse(Collection<String> tokens, String actor) {
        List<VaultEntry> entries = vault.findByTokens(tokens);
        Map<String, String> out = new HashMap<>();
        for (VaultEntry e : entries) out.put(e.token(), decrypt(e));
        if (!entries.isEmpty()) audit.record("REVEAL_RESPONSE", null, null, "CLIENT_RESPONSE", actor, "OK", entries.size() + " token(s)");
        return out;
    }

    @Override
    public Map<String, Object> rotate(PiType type, String actor) {
        int version = keys.rotate(type);
        int done = 0;
        List<VaultEntry> batch;
        while (!(batch = vault.findOlderThanVersion(type, version, 500)).isEmpty()) {
            for (VaultEntry e : batch) {
                CryptoService.Encrypted enc = crypto.encrypt(type, decrypt(e));
                vault.updateCiphertext(e.token(), enc.iv(), enc.ciphertext(), enc.keyVersion());
                done++;
            }
        }
        audit.record("REENCRYPT", type, null, null, actor, "OK", done + " row(s) to v" + version);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("type", type);
        out.put("currentVersion", version);
        out.put("reEncryptedRows", done);
        return out;
    }

    @Override
    public List<String> activeTokens(PiType type, String after, int limit) {
        return vault.tokensAfter(type, after, limit);
    }

    @Override
    public String revealForBackfill(String token) {
        return reveal(token, "BACKFILL", "backfill");
    }

    private String decrypt(VaultEntry e) {
        return crypto.decrypt(e.type(), e.iv(), e.ciphertext(), e.keyVersion());
    }
}
