package com.tokenization.tokenagent.audit;

import com.tokenization.tokenagent.token.PiType;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Service;

import java.sql.Timestamp;
import java.time.Instant;

/**
 * Audit trail. Records tokens, purposes and actors only, never the real PI value.
 * Embedded mode: the agent's audit_log table and the AUDIT log. Remote mode: the AUDIT log only (ship it to the SIEM);
 * the bank vault keeps the authoritative, hash-chained record of every store and reveal.
 */
@Service
public class AuditService {

    private static final Logger log = LoggerFactory.getLogger("AUDIT");

    private final NamedParameterJdbcTemplate jdbc;
    private final boolean toDatabase;

    public AuditService(NamedParameterJdbcTemplate jdbc, com.tokenization.tokenagent.config.AgentProperties props) {
        this.jdbc = jdbc;
        this.toDatabase = !props.vault().remote();
    }

    public void record(String action, PiType type, String token, String purpose, String actor, String outcome, String detail) {
        log.info("action={} type={} token={} purpose={} actor={} outcome={} detail={}",
                action, type, token, purpose, actor, outcome, detail);
        if (!toDatabase) return;
        jdbc.update("""
                INSERT INTO audit_log (event_time, action, pi_type, token, purpose, actor, outcome, detail)
                VALUES (:at, :action, :type, :token, :purpose, :actor, :outcome, :detail)""",
                new MapSqlParameterSource()
                        .addValue("at", Timestamp.from(Instant.now())).addValue("action", action)
                        .addValue("type", type == null ? null : type.name()).addValue("token", token)
                        .addValue("purpose", purpose).addValue("actor", actor)
                        .addValue("outcome", outcome).addValue("detail", truncate(detail)));
    }

    private static String truncate(String s) {
        return s == null || s.length() <= 512 ? s : s.substring(0, 512);
    }
}
