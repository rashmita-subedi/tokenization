-- The cross-bank global customer ID (from the token registry), stored beside the bank's own token.
-- The token stays this bank's identifier for the customer (central's customerNumber); global_id is the same for one
-- person at every bank (central's globalCustomerId). Within one bank's vault a person has one row, so it is unique here.
-- NULL until the value has one (other PI types, or mobiles stored before cross-bank matching: see the agent's backfill).
ALTER TABLE pi_vault ADD COLUMN global_id VARCHAR(64);
CREATE UNIQUE INDEX ux_pi_vault_global_id ON pi_vault (global_id);
