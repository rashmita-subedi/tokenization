CREATE TABLE IF NOT EXISTS pi_vault (
    token        VARCHAR(64)     NOT NULL PRIMARY KEY,
    pi_type      VARCHAR(16)     NOT NULL,
    match_key    VARCHAR(64)     NOT NULL,
    iv           VARBINARY(12)   NOT NULL,
    ciphertext   VARBINARY(4096) NOT NULL,
    key_version  INT             NOT NULL,
    created_at   TIMESTAMP       NOT NULL,
    global_id    VARCHAR(64),                 -- cross-bank global customer ID (NULL: none yet)
    CONSTRAINT uq_pi_vault_global UNIQUE (global_id),
    CONSTRAINT uq_pi_vault_match UNIQUE (pi_type, match_key)
);

CREATE TABLE IF NOT EXISTS audit_log (
    id          BIGINT AUTO_INCREMENT PRIMARY KEY,
    event_time  TIMESTAMP    NOT NULL,
    action      VARCHAR(32)  NOT NULL,
    pi_type     VARCHAR(16),
    token       VARCHAR(64),
    purpose     VARCHAR(64),
    actor       VARCHAR(128),
    outcome     VARCHAR(16)  NOT NULL,
    detail      VARCHAR(512)
);
