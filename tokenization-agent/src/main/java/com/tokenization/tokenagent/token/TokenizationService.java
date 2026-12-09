package com.tokenization.tokenagent.token;

import com.tokenization.tokenagent.audit.AuditService;
import com.tokenization.tokenagent.broker.BrokerGateway;
import com.tokenization.tokenagent.config.AgentProperties;
import com.tokenization.tokenagent.store.PiStore;
import com.tokenization.tokenagent.token.TokenErrors.RevealDeniedException;
import org.springframework.stereotype.Service;

import java.util.Collection;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

@Service
public class TokenizationService {

    private final PiStore store;
    private final BrokerGateway broker;
    private final AuditService audit;
    private final AgentProperties props;

    public TokenizationService(PiStore store, BrokerGateway broker, AuditService audit, AgentProperties props) {
        this.store = store;
        this.broker = broker;
        this.audit = audit;
        this.props = props;
    }

    /** A value's bank token (sent to central in place of the value) and its cross-bank global customer ID, or null. */
    public record Tokenized(String token, String globalId) { }

    /**
     * Returns the stable bank token for a value: the same value always gets the same random token at this bank. For a
     * type the broker handles (MOBILE), it also returns the global customer ID: the token registry's random ID, the
     * same at every bank for the same person, obtained through the blinded threshold exchange. A value already stored
     * with its global customer ID needs no broker call; one stored before cross-bank matching gets it now.
     *
     * @throws TokenErrors.UpstreamException when the vault or the broker cannot do its part: nothing is forwarded then
     */
    public Tokenized tokenize(PiType type, String value) {
        Optional<PiStore.Stored> existing = store.lookup(type, value);
        boolean wantsGlobal = broker.handles(type);
        if (existing.isPresent() && (!wantsGlobal || existing.get().globalId() != null)) {
            return new Tokenized(existing.get().token(), existing.get().globalId());
        }
        String global = wantsGlobal ? broker.globalCustomerId(type, type.normalize(value)) : null;
        PiStore.StoreResult r = store.store(type, value, global);
        return new Tokenized(r.token(), r.globalId());
    }

    /** Policy-checked reveal for bank-side services (OTP/SMS sender, support view, reporting). */
    public String reveal(String token, String purpose, String actor) {
        String p = purpose == null ? "" : purpose.toUpperCase(Locale.ROOT);
        if (props.reveal().allowedPurposes() == null || !props.reveal().allowedPurposes().contains(p)) {
            audit.record("REVEAL", null, token, p, actor, "DENIED", "purpose not allowed");
            throw new RevealDeniedException("Purpose '" + purpose + "' is not allowed to reveal PI");
        }
        return store.reveal(token, p, actor);
    }

    /** Bulk reveal used when detokenizing central responses on their way back to the bank's client module. */
    public Map<String, String> revealAll(Collection<String> tokens, String actor) {
        return tokens.isEmpty() ? Map.of() : store.revealForResponse(tokens, actor);
    }

    /** New key version and re-encryption (embedded store only). */
    public Map<String, Object> rotate(PiType type, String actor) {
        return store.rotate(type, actor);
    }
}
