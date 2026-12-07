package com.tokenization.tokenagent.vault;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import com.tokenization.tokenagent.token.PiType;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Repository;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.Collection;
import java.util.List;
import java.util.Optional;

/** Bank vault: token -> ciphertext, HMAC match index, key version. Never leaves the bank. */
@Repository
@ConditionalOnProperty(name = "agent.vault.mode", havingValue = "embedded", matchIfMissing = true)
public class VaultRepository {

    public record VaultEntry(String token, PiType type, String matchKey, byte[] iv, byte[] ciphertext, int keyVersion) {}

    private static final RowMapper<VaultEntry> MAPPER = (rs, i) -> new VaultEntry(
            rs.getString("token"), PiType.valueOf(rs.getString("pi_type")), rs.getString("match_key"),
            rs.getBytes("iv"), rs.getBytes("ciphertext"), rs.getInt("key_version"));

    private final NamedParameterJdbcTemplate jdbc;

    public VaultRepository(NamedParameterJdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    public Optional<VaultEntry> findByMatchKey(PiType type, String matchKey) {
        return jdbc.query("SELECT * FROM pi_vault WHERE pi_type = :t AND match_key = :m",
                new MapSqlParameterSource().addValue("t", type.name()).addValue("m", matchKey), MAPPER).stream().findFirst();
    }

    public Optional<VaultEntry> findByToken(String token) {
        return jdbc.query("SELECT * FROM pi_vault WHERE token = :t",
                new MapSqlParameterSource("t", token), MAPPER).stream().findFirst();
    }

    public List<VaultEntry> findByTokens(Collection<String> tokens) {
        if (tokens.isEmpty()) return List.of();
        return jdbc.query("SELECT * FROM pi_vault WHERE token IN (:t)", new MapSqlParameterSource("t", tokens), MAPPER);
    }

    public boolean tokenExists(String token) {
        Integer n = jdbc.queryForObject("SELECT COUNT(*) FROM pi_vault WHERE token = :t",
                new MapSqlParameterSource("t", token), Integer.class);
        return n != null && n > 0;
    }

    /** Throws DuplicateKeyException if the token or (type, match_key) already exists. */
    public void insert(VaultEntry e) {
        jdbc.update("""
                INSERT INTO pi_vault (token, pi_type, match_key, iv, ciphertext, key_version, created_at)
                VALUES (:token, :type, :match, :iv, :ct, :ver, :at)""",
                new MapSqlParameterSource()
                        .addValue("token", e.token()).addValue("type", e.type().name())
                        .addValue("match", e.matchKey()).addValue("iv", e.iv()).addValue("ct", e.ciphertext())
                        .addValue("ver", e.keyVersion()).addValue("at", Timestamp.from(Instant.now())));
    }

    /** Used by re-encryption after a key rotation. */
    public void updateCiphertext(String token, byte[] iv, byte[] ct, int version) {
        jdbc.update("UPDATE pi_vault SET iv = :iv, ciphertext = :ct, key_version = :v WHERE token = :t",
                new MapSqlParameterSource().addValue("iv", iv).addValue("ct", ct).addValue("v", version).addValue("t", token));
    }

    /** Tokens of a type in token order after {@code after} (keyset paging for the backfill). */
    public List<String> tokensAfter(PiType type, String after, int limit) {
        return jdbc.queryForList("SELECT token FROM pi_vault WHERE pi_type = :t AND token > :a ORDER BY token FETCH FIRST " + limit + " ROWS ONLY",
                new MapSqlParameterSource().addValue("t", type.name()).addValue("a", after == null ? "" : after), String.class);
    }

    /** Backfill: the row keeps its ciphertext (the embedded store does not bind it to the token). Returns rows changed. */
    public int retoken(String token, String newToken) {
        return jdbc.update("UPDATE pi_vault SET token = :n WHERE token = :t",
                new MapSqlParameterSource().addValue("n", newToken).addValue("t", token));
    }

    public List<VaultEntry> findOlderThanVersion(PiType type, int version, int limit) {
        return jdbc.query("SELECT * FROM pi_vault WHERE pi_type = :t AND key_version < :v FETCH FIRST " + limit + " ROWS ONLY",
                new MapSqlParameterSource().addValue("t", type.name()).addValue("v", version), MAPPER);
    }
}
