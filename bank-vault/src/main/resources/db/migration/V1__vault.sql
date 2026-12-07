-- The vault: one row per tokenized value. Portable between PostgreSQL (production) and H2 (dev/tests).
-- A purged row keeps its token as an inert tombstone but loses the ciphertext AND the match key
-- (a match key is a linkable fingerprint of the value, so erasure must remove it too).
CREATE TABLE pi_vault (
    token           VARCHAR(64)  NOT NULL PRIMARY KEY,
    pi_type         VARCHAR(16)  NOT NULL,
    match_key       VARCHAR(64),
    iv              BYTEA,
    ciphertext      BYTEA,
    key_version     INT,
    status          VARCHAR(8)   NOT NULL DEFAULT 'ACTIVE',
    created_at      TIMESTAMP WITH TIME ZONE NOT NULL,
    retention_until TIMESTAMP WITH TIME ZONE,
    purged_at       TIMESTAMP WITH TIME ZONE,
    CONSTRAINT uq_pi_vault_match UNIQUE (pi_type, match_key),
    CONSTRAINT ck_pi_vault_status CHECK (status IN ('ACTIVE', 'PURGED')),
    CONSTRAINT ck_pi_vault_shape CHECK (
        (status = 'ACTIVE' AND match_key IS NOT NULL AND iv IS NOT NULL AND ciphertext IS NOT NULL AND key_version IS NOT NULL)
        OR (status = 'PURGED' AND match_key IS NULL AND iv IS NULL AND ciphertext IS NULL AND key_version IS NULL))
);

CREATE INDEX ix_pi_vault_rotation  ON pi_vault (pi_type, key_version);
CREATE INDEX ix_pi_vault_retention ON pi_vault (retention_until);
