package com.tokenization.tokenagent.store;

import com.tokenization.tokenagent.token.PiType;

import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Where real values live: {@link EmbeddedPiStore} (H2 next to the agent, development) or {@link RemoteVaultStore}
 * (bank-vault: PostgreSQL, OpenBao keys, hash-chained audit; required in production).
 */
public interface PiStore {

    record StoreResult(String token, boolean created) { }

    /** The token already stored for this value, if any. Never creates one. */
    Optional<String> lookup(PiType type, String value);

    /**
     * Stores a value and returns its token. Idempotent: a value that is already stored keeps its token.
     * {@code suppliedToken} (the broker's global token) is used for a new value; null = generate a random one.
     *
     * @throws com.tokenization.tokenagent.token.TokenErrors.TokenInUseException when suppliedToken belongs to another value
     */
    StoreResult store(PiType type, String value, String suppliedToken);

    /** The real value, for a purpose the caller has already checked against the agent's own allow-list. */
    String reveal(String token, String purpose, String actor);

    /** Real values for the tokens in a central response. Unknown tokens are simply left out. */
    Map<String, String> revealForResponse(Collection<String> tokens, String actor);

    /** Adds a key version and re-encrypts. Only the embedded store can; the remote vault has its own admin API. */
    Map<String, Object> rotate(PiType type, String actor);

    // ---- backfill (move bank-local tokens to the broker's global tokens) ----

    /** Active tokens of a type in token order, after {@code after} (null = from the start). */
    List<String> activeTokens(PiType type, String after, int limit);

    /** The value for a token, for the backfill (purpose agent.vault.backfill-purpose in the remote vault). */
    String revealForBackfill(String token);

    /**
     * Moves a value to a new token. Returns false when nothing changed (already moved).
     *
     * @throws com.tokenization.tokenagent.token.TokenErrors.TokenInUseException when newToken belongs to another value
     */
    boolean retoken(String token, String newToken, String actor);
}
