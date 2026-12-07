-- Append-only audit trail with a hash chain: each row's hash covers the previous row's hash, so editing or deleting a
-- row breaks every hash after it and GET /v1/admin/audit/verify reports where. Rows hold tokens, purposes and actors,
-- never a real value.
--
-- PRODUCTION: the application's database user must only be granted INSERT and SELECT on audit_log
-- (and SELECT, UPDATE on audit_head). See EXPLAIN.md, "Database accounts".
CREATE TABLE audit_log (
    seq         BIGINT       NOT NULL PRIMARY KEY,
    event_time  TIMESTAMP WITH TIME ZONE NOT NULL,
    bank_code   VARCHAR(20)  NOT NULL,
    action      VARCHAR(24)  NOT NULL,
    pi_type     VARCHAR(16),
    token       VARCHAR(64),
    purpose     VARCHAR(64),
    actor       VARCHAR(128),
    client_id   VARCHAR(64),
    outcome     VARCHAR(32)  NOT NULL,
    detail      VARCHAR(256),
    prev_hash   VARCHAR(64)  NOT NULL,
    row_hash    VARCHAR(64)  NOT NULL
);

-- Used to enforce "at most N reveals of this token for this purpose in this window".
CREATE INDEX ix_audit_usage ON audit_log (token, purpose, action, outcome, event_time);

-- One row, locked while appending, so two requests can never both extend the chain from the same hash.
CREATE TABLE audit_head (
    id        INT         NOT NULL PRIMARY KEY,
    last_seq  BIGINT      NOT NULL,
    last_hash VARCHAR(64) NOT NULL
);

INSERT INTO audit_head (id, last_seq, last_hash)
VALUES (1, 0, '0000000000000000000000000000000000000000000000000000000000000000');
