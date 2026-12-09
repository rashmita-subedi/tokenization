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

    /** A stored value: this bank's token (central's customerNumber) and its cross-bank global customer ID, or null. */
    record Stored(String token, String globalId) { }

    record StoreResult(String token, boolean created, String globalId) { }

    /** The token and global customer ID already stored for this value, if any. Never creates anything. */
    Optional<Stored> lookup(PiType type, String value);

    /**
     * Stores a value under a new random bank token and returns it. Idempotent: a value already stored keeps its token.
     * {@code globalId} is the registry's global customer ID, kept beside the token (null = none). A value stored without
     * one gets it here; a different one for the same value, or one held by another value, is refused.
     *
     * @throws com.tokenization.tokenagent.token.TokenErrors.TokenInUseException when globalId conflicts
     */
    StoreResult store(PiType type, String value, String globalId);

    /** The real value, for a purpose the caller has already checked against the agent's own allow-list. */
    String reveal(String token, String purpose, String actor);

    /** Real values for the tokens in a central response. Unknown tokens are simply left out. */
    Map<String, String> revealForResponse(Collection<String> tokens, String actor);

    /** Adds a key version and re-encrypts. Only the embedded store can; the remote vault has its own admin API. */
    Map<String, Object> rotate(PiType type, String actor);

    // ---- backfill (give values stored before cross-bank matching their global customer ID) ----

    /** Active tokens of a type in token order, after {@code after} (null = from the start). */
    List<String> activeTokens(PiType type, String after, int limit);

    /** The value for a token, for the backfill (purpose agent.vault.backfill-purpose in the remote vault). */
    String revealForBackfill(String token);


}
