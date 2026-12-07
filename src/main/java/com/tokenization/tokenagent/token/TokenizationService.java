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

    /**
     * Returns the stable token for a value: the same person/number always gets the same token, so central can keep using
     * it as an identifier. A value already stored keeps its token (no broker call). A new value of a type the broker
     * handles gets the broker's global token, so every bank sends the same token for the same person; other types get a
     * random bank-local token.
     *
     * @throws TokenErrors.UpstreamException when the vault or the broker cannot do its part: nothing is forwarded then
     */
    public String tokenize(PiType type, String value) {
        Optional<String> existing = store.lookup(type, value);
        if (existing.isPresent()) return existing.get();
        String global = broker.handles(type) ? broker.globalToken(type, type.normalize(value)) : null;
        return store.store(type, value, global).token();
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
