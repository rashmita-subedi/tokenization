package com.tokenization.tokenagent.token;

import com.tokenization.tokenagent.audit.AuditService;
import com.tokenization.tokenagent.config.AgentProperties;
import com.tokenization.tokenagent.crypto.CryptoService;
import com.tokenization.tokenagent.crypto.KeyProvider;
import com.tokenization.tokenagent.vault.VaultRepository;
import com.tokenization.tokenagent.vault.VaultRepository.VaultEntry;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.stereotype.Service;

import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

@Service
public class TokenizationService {

    private static final int MAX_ATTEMPTS = 10;

    private final VaultRepository vault;
    private final CryptoService crypto;
    private final TokenGenerator generator;
    private final AuditService audit;
    private final AgentProperties props;
    private final KeyProvider keys;

    public TokenizationService(VaultRepository vault, CryptoService crypto, TokenGenerator generator,
                               AuditService audit, AgentProperties props, KeyProvider keys) {
        this.keys = keys;
        this.vault = vault;
        this.crypto = crypto;
        this.generator = generator;
        this.audit = audit;
        this.props = props;
    }

    /**
     * Returns the stable token for a value: the same person/number always gets the same token,
     * so the central module can keep using it as an identifier.
     */
    public String tokenize(PiType type, String value) {
        String matchKey = crypto.matchKey(type, type.normalize(value));
        Optional<VaultEntry> existing = vault.findByMatchKey(type, matchKey);
        if (existing.isPresent()) return existing.get().token();

        for (int attempt = 0; attempt < MAX_ATTEMPTS; attempt++) {
            String token = generator.generate(type);
            if (vault.tokenExists(token)) continue;
            CryptoService.Encrypted enc = crypto.encrypt(type, value);
            try {
                vault.insert(new VaultEntry(token, type, matchKey, enc.iv(), enc.ciphertext(), enc.keyVersion()));
                audit.record("TOKENIZE", type, token, null, "agent", "OK", "new token");
                return token;
            } catch (DuplicateKeyException race) {
                // Either a concurrent request stored the same value (reuse it) or a token collision (retry).
                Optional<VaultEntry> winner = vault.findByMatchKey(type, matchKey);
                if (winner.isPresent()) return winner.get().token();
            }
        }
        throw new IllegalStateException("Could not allocate a unique " + type + " token");
    }

    /** Policy-checked reveal for bank-side services (OTP/SMS sender, support view, reporting). */
    public String reveal(String token, String purpose, String actor) {
        String p = purpose == null ? "" : purpose.toUpperCase(Locale.ROOT);
        if (!props.reveal().allowedPurposes().contains(p)) {
            audit.record("REVEAL", null, token, p, actor, "DENIED", "purpose not allowed");
            throw new RevealDeniedException("Purpose '" + purpose + "' is not allowed to reveal PI");
        }
        VaultEntry e = vault.findByToken(token).orElseThrow(() -> {
            audit.record("REVEAL", null, token, p, actor, "NOT_FOUND", null);
            return new TokenNotFoundException(token);
        });
        audit.record("REVEAL", e.type(), token, p, actor, "OK", null);
        return decrypt(e);
    }

    /** Bulk reveal used when detokenizing central responses on their way back to the bank's client module. */
    public Map<String, String> revealAll(Collection<String> tokens, String actor) {
        List<VaultEntry> entries = vault.findByTokens(tokens);
        Map<String, String> out = new HashMap<>();
        for (VaultEntry e : entries) out.put(e.token(), decrypt(e));
        if (!entries.isEmpty())
            audit.record("REVEAL_RESPONSE", null, null, "CLIENT_RESPONSE", actor, "OK", entries.size() + " token(s)");
        return out;
    }

    /** Re-encrypts rows still on an old key version (run after KeyProvider.rotate). */
    public int reEncrypt(PiType type, int batchSize) {
        int current = keys.currentVersion(type);
        int done = 0;
        List<VaultEntry> batch;
        while (!(batch = vault.findOlderThanVersion(type, current, batchSize)).isEmpty()) {
            for (VaultEntry e : batch) {
                CryptoService.Encrypted enc = crypto.encrypt(type, decrypt(e));
                vault.updateCiphertext(e.token(), enc.iv(), enc.ciphertext(), enc.keyVersion());
                done++;
            }
        }
        audit.record("REENCRYPT", type, null, null, "admin", "OK", done + " row(s) to v" + current);
        return done;
    }

    private String decrypt(VaultEntry e) {
        return crypto.decrypt(e.type(), e.iv(), e.ciphertext(), e.keyVersion());
    }

    public static class RevealDeniedException extends RuntimeException {
        public RevealDeniedException(String msg) { super(msg); }
    }

    public static class TokenNotFoundException extends RuntimeException {
        public TokenNotFoundException(String token) { super("Unknown token: " + token); }
    }
}
