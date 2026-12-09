package com.tokenization.vault.store;

import com.tokenization.vault.domain.PiType;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Repository;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/** All SQL for the vault table. Plain JDBC, portable between PostgreSQL and H2. */
@Repository
public class VaultRepository {

    public enum Status { ACTIVE, PURGED }

    /** A purged row has no matchKey, iv, ciphertext or keyVersion (a database constraint enforces this). */
    public record Row(String token, PiType type, String matchKey, byte[] iv, byte[] ciphertext, Integer keyVersion,
                      Status status, Instant createdAt, Instant retentionUntil, String globalId) {}

    private static final RowMapper<Row> MAPPER = (rs, i) -> {
        OffsetDateTime created = rs.getObject("created_at", OffsetDateTime.class);
        OffsetDateTime retention = rs.getObject("retention_until", OffsetDateTime.class);
        int version = rs.getInt("key_version");
        return new Row(rs.getString("token"), PiType.valueOf(rs.getString("pi_type")), rs.getString("match_key"),
                rs.getBytes("iv"), rs.getBytes("ciphertext"), rs.wasNull() ? null : version,
                Status.valueOf(rs.getString("status")), created.toInstant(), retention == null ? null : retention.toInstant(), rs.getString("global_id"));
    };

    private final NamedParameterJdbcTemplate jdbc;

    public VaultRepository(NamedParameterJdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    private static OffsetDateTime utc(Instant t) {
        return t == null ? null : OffsetDateTime.ofInstant(t, ZoneOffset.UTC);
    }

    public Optional<Row> findByMatchKey(PiType type, String matchKey) {
        return jdbc.query("SELECT * FROM pi_vault WHERE pi_type = :t AND match_key = :m",
                new MapSqlParameterSource().addValue("t", type.name()).addValue("m", matchKey), MAPPER).stream().findFirst();
    }

    public Optional<Row> findByGlobalId(String globalId) {
        return jdbc.query("SELECT * FROM pi_vault WHERE global_id = :g", new MapSqlParameterSource("g", globalId), MAPPER).stream().findFirst();
    }

    /** Gives an active row its global customer ID, only if it has none yet. Returns rows changed. */
    public int setGlobalId(String token, String globalId) {
        return jdbc.update("UPDATE pi_vault SET global_id = :g WHERE token = :t AND status = 'ACTIVE' AND global_id IS NULL",
                new MapSqlParameterSource().addValue("g", globalId).addValue("t", token));
    }

    public Optional<Row> findByToken(String token) {
        return jdbc.query("SELECT * FROM pi_vault WHERE token = :t", new MapSqlParameterSource("t", token), MAPPER).stream().findFirst();
    }

    /** Same, but locks the row until the surrounding transaction ends, so concurrent reveals/updates of one token queue up. */
    public Optional<Row> lockByToken(String token) {
        return jdbc.query("SELECT * FROM pi_vault WHERE token = :t FOR UPDATE", new MapSqlParameterSource("t", token), MAPPER)
                .stream().findFirst();
    }

    /** Throws DuplicateKeyException when the token, or (type, match_key), already exists. */
    public void insert(Row r) {
        jdbc.update("""
                INSERT INTO pi_vault (token, pi_type, match_key, iv, ciphertext, key_version, status, created_at, retention_until, global_id)
                VALUES (:token, :type, :match, :iv, :ct, :ver, 'ACTIVE', :at, :ret, :gid)""",
                new MapSqlParameterSource()
                        .addValue("token", r.token()).addValue("type", r.type().name()).addValue("match", r.matchKey())
                        .addValue("iv", r.iv()).addValue("ct", r.ciphertext()).addValue("ver", r.keyVersion())
                        .addValue("at", utc(r.createdAt())).addValue("ret", utc(r.retentionUntil())).addValue("gid", r.globalId()));
    }

    /** Re-encryption. The version guard means a row that somebody else already moved is left alone. Returns rows changed. */
    public int updateCiphertext(String token, byte[] iv, byte[] ct, int newVersion, int expectedOldVersion) {
        return jdbc.update("""
                UPDATE pi_vault SET iv = :iv, ciphertext = :ct, key_version = :new
                WHERE token = :t AND status = 'ACTIVE' AND key_version = :old""",
                new MapSqlParameterSource().addValue("iv", iv).addValue("ct", ct).addValue("new", newVersion)
                        .addValue("t", token).addValue("old", expectedOldVersion));
    }

    /** Erasure: keeps the token as a tombstone and removes the ciphertext, the match key AND the global customer ID (both link the person). */
    public int purge(String token, Instant at) {
        return jdbc.update("""
                UPDATE pi_vault SET status = 'PURGED', match_key = NULL, global_id = NULL, iv = NULL, ciphertext = NULL, key_version = NULL, purged_at = :at
                WHERE token = :t AND status = 'ACTIVE'""",
                new MapSqlParameterSource().addValue("t", token).addValue("at", utc(at)));
    }

    /**
     * Moves an active row to a new token (the cross-bank backfill). The ciphertext is bound to the token, so the caller
     * passes the value re-encrypted under the new token. Returns rows changed (0 when the row is no longer active).
     */
    public int retoken(String oldToken, String newToken, byte[] iv, byte[] ct, int version) {
        return jdbc.update("""
                UPDATE pi_vault SET token = :new, iv = :iv, ciphertext = :ct, key_version = :v
                WHERE token = :old AND status = 'ACTIVE'""",
                new MapSqlParameterSource().addValue("new", newToken).addValue("iv", iv).addValue("ct", ct)
                        .addValue("v", version).addValue("old", oldToken));
    }

    /** Active tokens of a type in token order, after {@code after} (exclusive; null = from the start). Keyset paging. */
    public List<String> activeTokens(PiType type, String after, int limit) {
        return jdbc.queryForList("""
                SELECT token FROM pi_vault WHERE pi_type = :t AND status = 'ACTIVE' AND token > :after
                ORDER BY token FETCH FIRST %d ROWS ONLY""".formatted(limit),
                new MapSqlParameterSource().addValue("t", type.name()).addValue("after", after == null ? "" : after), String.class);
    }

    public List<String> tokensToReencrypt(PiType type, int belowVersion, int limit) {
        return jdbc.queryForList("""
                SELECT token FROM pi_vault WHERE pi_type = :t AND status = 'ACTIVE' AND key_version < :v
                ORDER BY token FETCH FIRST %d ROWS ONLY""".formatted(limit),
                new MapSqlParameterSource().addValue("t", type.name()).addValue("v", belowVersion), String.class);
    }

    public int countToReencrypt(PiType type, int belowVersion) {
        Integer n = jdbc.queryForObject("SELECT COUNT(*) FROM pi_vault WHERE pi_type = :t AND status = 'ACTIVE' AND key_version < :v",
                new MapSqlParameterSource().addValue("t", type.name()).addValue("v", belowVersion), Integer.class);
        return n == null ? 0 : n;
    }

    public List<String> expiredTokens(Instant now, int limit) {
        return jdbc.queryForList("""
                SELECT token FROM pi_vault WHERE status = 'ACTIVE' AND retention_until IS NOT NULL AND retention_until < :now
                ORDER BY retention_until FETCH FIRST %d ROWS ONLY""".formatted(limit),
                new MapSqlParameterSource("now", utc(now)), String.class);
    }

    /** Counts by type, status and key version. No values. */
    public List<Map<String, Object>> stats() {
        // Column-name case differs between H2 and PostgreSQL, so build the maps by position.
        return jdbc.getJdbcTemplate().query("""
                SELECT pi_type, status, key_version, COUNT(*)
                FROM pi_vault GROUP BY pi_type, status, key_version ORDER BY pi_type, status, key_version""",
                (rs, i) -> {
                    Map<String, Object> m = new java.util.LinkedHashMap<>();
                    m.put("type", rs.getString(1));
                    m.put("status", rs.getString(2));
                    int v = rs.getInt(3);
                    m.put("keyVersion", rs.wasNull() ? null : v);
                    m.put("count", rs.getLong(4));
                    return m;
                });
    }
}
