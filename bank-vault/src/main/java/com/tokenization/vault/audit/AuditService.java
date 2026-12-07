package com.tokenization.vault.audit;

import com.tokenization.vault.config.VaultProperties;
import com.tokenization.vault.domain.PiType;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Tamper-evident audit trail. Every row carries the hash of the row before it, so changing or deleting any row breaks
 * every hash after it, and {@link #verify()} reports exactly where. Records tokens, purposes and actors, never a value.
 *
 * Each entry commits in its OWN transaction, so a refused or failed request is still recorded even though the request's
 * own transaction rolls back. A reveal depends on its audit entry succeeding: no entry, no value (fail closed).
 */
@Service
public class AuditService {

    private static final Logger log = LoggerFactory.getLogger("AUDIT");
    private static final char SEP = '\u001f';
    private static final String GENESIS = "0".repeat(64);

    private final NamedParameterJdbcTemplate jdbc;
    private final TransactionTemplate tx;
    private final String bankCode;

    public AuditService(NamedParameterJdbcTemplate jdbc, PlatformTransactionManager txManager, VaultProperties props) {
        this.jdbc = jdbc;
        this.bankCode = props.bankCode();
        this.tx = new TransactionTemplate(txManager);
        this.tx.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
    }

    /** What happened. Strings are cleaned of separators and capped; none of them may carry a real value. */
    public record Event(String action, PiType type, String token, String purpose, String actor, String clientId,
                        String outcome, String detail) {}

    public void record(Event e) {
        tx.executeWithoutResult(status -> append(e));
        log.info("action={} type={} token={} purpose={} actor={} client={} outcome={}",
                e.action(), e.type(), e.token(), clean(e.purpose(), 64), clean(e.actor(), 128), e.clientId(), e.outcome());
    }

    private void append(Event e) {
        Map<String, Object> head = jdbc.getJdbcTemplate()
                .queryForMap("SELECT last_seq, last_hash FROM audit_head WHERE id = 1 FOR UPDATE");   // serializes appenders
        long seq = ((Number) head.get("last_seq")).longValue() + 1;
        String prev = (String) head.get("last_hash");
        Instant at = Instant.now().truncatedTo(ChronoUnit.MICROS);                                      // what the database keeps
        Row r = new Row(seq, at, bankCode, e.action(), e.type() == null ? null : e.type().name(), e.token(),
                clean(e.purpose(), 64), clean(e.actor(), 128), clean(e.clientId(), 64), e.outcome(), clean(e.detail(), 256));
        String hash = hash(prev, r);
        jdbc.update("""
                INSERT INTO audit_log (seq, event_time, bank_code, action, pi_type, token, purpose, actor, client_id, outcome, detail, prev_hash, row_hash)
                VALUES (:seq, :at, :bank, :action, :type, :token, :purpose, :actor, :client, :outcome, :detail, :prev, :hash)""",
                new MapSqlParameterSource().addValue("seq", seq).addValue("at", OffsetDateTime.ofInstant(at, ZoneOffset.UTC))
                        .addValue("bank", r.bank()).addValue("action", r.action()).addValue("type", r.type()).addValue("token", r.token())
                        .addValue("purpose", r.purpose()).addValue("actor", r.actor()).addValue("client", r.client())
                        .addValue("outcome", r.outcome()).addValue("detail", r.detail()).addValue("prev", prev).addValue("hash", hash));
        jdbc.update("UPDATE audit_head SET last_seq = :s, last_hash = :h WHERE id = 1",
                new MapSqlParameterSource().addValue("s", seq).addValue("h", hash));
    }

    /** Reveals of this token for this purpose that were allowed since {@code since}. Used to enforce usage limits. */
    public int countAllowedReveals(String token, String purpose, Instant since) {
        Integer n = jdbc.queryForObject("""
                SELECT COUNT(*) FROM audit_log WHERE token = :t AND purpose = :p AND action = 'REVEAL' AND outcome = 'OK' AND event_time > :since""",
                new MapSqlParameterSource().addValue("t", token).addValue("p", clean(purpose, 64))
                        .addValue("since", OffsetDateTime.ofInstant(since, ZoneOffset.UTC)), Integer.class);
        return n == null ? 0 : n;
    }

    /** Recomputes the whole chain. valid=false names the first row whose link or hash does not match. */
    public Map<String, Object> verify() {
        long[] checked = {0};
        long[] bad = {0};
        String[] reason = {null};
        String[] prev = {GENESIS};
        jdbc.getJdbcTemplate().query("""
                SELECT seq, event_time, bank_code, action, pi_type, token, purpose, actor, client_id, outcome, detail, prev_hash, row_hash
                FROM audit_log ORDER BY seq""", rs -> {
            if (bad[0] != 0) return;
            long seq = rs.getLong("seq");
            checked[0]++;
            Row r = new Row(seq, rs.getObject("event_time", OffsetDateTime.class).toInstant(), rs.getString("bank_code"),
                    rs.getString("action"), rs.getString("pi_type"), rs.getString("token"), rs.getString("purpose"),
                    rs.getString("actor"), rs.getString("client_id"), rs.getString("outcome"), rs.getString("detail"));
            if (seq != checked[0]) { bad[0] = checked[0]; reason[0] = "a row is missing before this sequence number"; return; }
            if (!prev[0].equals(rs.getString("prev_hash"))) { bad[0] = seq; reason[0] = "link to the previous row does not match"; return; }
            String expected = hash(prev[0], r);
            if (!expected.equals(rs.getString("row_hash"))) { bad[0] = seq; reason[0] = "row content does not match its hash"; return; }
            prev[0] = expected;
        });
        if (bad[0] == 0) {
            Map<String, Object> head = jdbc.getJdbcTemplate().queryForMap("SELECT last_seq, last_hash FROM audit_head WHERE id = 1");
            if (((Number) head.get("last_seq")).longValue() != checked[0] || !prev[0].equals(head.get("last_hash"))) {
                bad[0] = checked[0] + 1; reason[0] = "the newest rows were removed (the chain head does not match the last row)";
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("valid", bad[0] == 0);
        out.put("rowsChecked", checked[0]);
        if (bad[0] != 0) { out.put("firstBadSeq", bad[0]); out.put("reason", reason[0]); }
        return out;
    }

    private record Row(long seq, Instant at, String bank, String action, String type, String token, String purpose,
                       String actor, String client, String outcome, String detail) {}

    private static String hash(String prev, Row r) {
        StringBuilder sb = new StringBuilder(prev);
        for (Object part : new Object[]{r.seq(), r.at(), r.bank(), r.action(), r.type(), r.token(), r.purpose(), r.actor(),
                r.client(), r.outcome(), r.detail()}) {
            sb.append(SEP).append(part == null ? "" : part);
        }
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(sb.toString().getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Removes control characters (including the hash separator) and caps the length. */
    static String clean(String s, int max) {
        if (s == null) return null;
        String c = s.replaceAll("\\p{Cntrl}", " ").trim();
        return c.length() <= max ? c : c.substring(0, max);
    }
}
