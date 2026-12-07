package com.tokenization.tokenbroker.broker;

import com.tokenization.tokenbroker.error.ApiException;
import com.tokenization.tokenbroker.types.IdentifierType;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;

import java.util.List;
import java.util.Map;

/**
 * Token registry: match token -> one random token, the same for every bank. Holds no PII and no keys.
 * Same schema as the Node broker, so its data/registry.db can be used as is. SQLite is enough for one node;
 * for two replicas point the DataSource at PostgreSQL (the unique constraints give the same guarantees;
 * change AUTOINCREMENT to an identity column in the audit table).
 */
public class TokenRegistry {

    public record Issued(String token, boolean created) { }

    private static final int MAX_ATTEMPTS = 50;
    private static final long DAY_MS = 86_400_000L;

    private final JdbcTemplate jdbc;

    public TokenRegistry(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
        jdbc.execute("""
                CREATE TABLE IF NOT EXISTS token_registry (
                  match_token TEXT PRIMARY KEY,
                  type        TEXT NOT NULL,
                  token       TEXT NOT NULL UNIQUE,
                  issued_by   TEXT NOT NULL,
                  created_at  INTEGER NOT NULL
                )""");
        jdbc.execute("CREATE INDEX IF NOT EXISTS ix_registry_issuer ON token_registry (issued_by, created_at)");
        jdbc.execute("""
                CREATE TABLE IF NOT EXISTS audit (
                  id     INTEGER PRIMARY KEY AUTOINCREMENT,
                  ts     INTEGER NOT NULL,
                  bank   TEXT,
                  action TEXT NOT NULL,
                  status INTEGER NOT NULL
                )""");
        // Extra table, ignored by the Node broker: lets the broker refuse to start with a different OPRF key.
        jdbc.execute("CREATE TABLE IF NOT EXISTS broker_meta (name TEXT PRIMARY KEY, value TEXT NOT NULL)");
    }

    public static final String KEY_FINGERPRINT = "oprf_key_fingerprint";

    /** Outcome of {@link #bindKeyFingerprint}. */
    public enum KeyBinding { MATCHED, RECORDED_NEW, RECORDED_LEGACY }

    /**
     * Ties this registry to one OPRF key. The first start records the key's public fingerprint; every later start must
     * present the same key, otherwise it fails: with another key every match token changes and every cross-bank link breaks.
     */
    public KeyBinding bindKeyFingerprint(String fingerprint) {
        String stored = meta(KEY_FINGERPRINT);
        if (stored == null) {
            boolean legacy = size() > 0;
            jdbc.update("INSERT INTO broker_meta (name, value) VALUES (?, ?)", KEY_FINGERPRINT, fingerprint);
            return legacy ? KeyBinding.RECORDED_LEGACY : KeyBinding.RECORDED_NEW;
        }
        if (!stored.equals(fingerprint)) {
            throw new IllegalStateException("The OPRF key does not match the key this registry was built with (registry key fingerprint "
                    + abbreviate(stored) + ", loaded key " + abbreviate(fingerprint) + "). Refusing to start: with another key every match "
                    + "token changes and every cross-bank link breaks. Restore the original key (KEY_FILE + MASTER_KEY or the OpenBao secret).");
        }
        return KeyBinding.MATCHED;
    }

    public String meta(String name) {
        List<String> rows = jdbc.queryForList("SELECT value FROM broker_meta WHERE name = ?", String.class, name);
        return rows.isEmpty() ? null : rows.get(0);
    }

    public static String abbreviate(String fingerprint) {
        return fingerprint == null || fingerprint.length() < 16 ? String.valueOf(fingerprint) : fingerprint.substring(0, 16) + "...";
    }

    /**
     * Returns the token for a match token, creating one if this is the first time any bank has seen it.
     * Idempotent and safe under concurrent calls: the unique constraints decide the winner, the loser re-reads.
     */
    public Issued issue(IdentifierType type, String matchToken, String bank, long dailyCap) {
        Map<String, Object> found = byMatch(matchToken);
        if (found != null) {
            if (!type.name().equals(found.get("type"))) throw new ApiException(409, "Match token already belongs to another identifier type.");
            return new Issued((String) found.get("token"), false);
        }
        Long issuedToday = jdbc.queryForObject("SELECT COUNT(*) FROM token_registry WHERE issued_by = ? AND created_at > ?",
                Long.class, bank, System.currentTimeMillis() - DAY_MS);
        if (issuedToday != null && issuedToday >= dailyCap) {
            throw new ApiException(429, "Daily token issue limit reached for this bank.").withHeader("Retry-After", "3600");
        }
        for (int attempt = 0; attempt < MAX_ATTEMPTS; attempt++) {
            String token = type.generate();
            try {
                jdbc.update("INSERT INTO token_registry (match_token, type, token, issued_by, created_at) VALUES (?, ?, ?, ?, ?)",
                        matchToken, type.name(), token, bank, System.currentTimeMillis());
                return new Issued(token, true);
            } catch (DataAccessException e) {
                // Decide by re-reading rather than by vendor error codes, so this works the same on SQLite and PostgreSQL.
                Map<String, Object> winner = byMatch(matchToken);
                if (winner != null) {                                   // another request won the race: reuse its token
                    if (!type.name().equals(winner.get("type"))) throw new ApiException(409, "Match token already belongs to another identifier type.");
                    return new Issued((String) winner.get("token"), false);
                }
                Integer clash = jdbc.queryForObject("SELECT COUNT(*) FROM token_registry WHERE token = ?", Integer.class, token);
                if (clash == null || clash == 0) throw e;                // not a token collision: a real fault
                // token collision: draw again
            }
        }
        throw new ApiException(503, "Could not allocate a unique token.");
    }

    private Map<String, Object> byMatch(String matchToken) {
        List<Map<String, Object>> rows = jdbc.queryForList("SELECT type, token FROM token_registry WHERE match_token = ?", matchToken);
        return rows.isEmpty() ? null : rows.get(0);
    }

    public long size() {
        Long n = jdbc.queryForObject("SELECT COUNT(*) FROM token_registry", Long.class);
        return n == null ? 0 : n;
    }

    public void audit(String bank, String action, int status) {
        jdbc.update("INSERT INTO audit (ts, bank, action, status) VALUES (?, ?, ?, ?)", System.currentTimeMillis(), bank, action, status);
    }

    public JdbcTemplate jdbc() {
        return jdbc;
    }
}
