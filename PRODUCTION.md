# PI Tokenization: Production Deployment Runbook

How to deploy the whole system (all four services in this folder) in production, how to switch on cross-bank matching for a bank that already has customers, and what is still needed outside this folder.

Read [ARCHITECTURE.md](ARCHITECTURE.md) first for the design and the diagrams.

---

## 1. Status

| Part | Status |
|---|---|
| Token broker (`token-broker-java`) | Ready. Production mode enforces TLS, mTLS, OpenBao and pinned bank certificates. Runbook: its `SERVICE_GUIDE.md` §11.11. |
| Bank vault (`bank-vault`) | Ready. The `prod` profile enforces PostgreSQL, OpenBao over https, TLS with client certificates, and no development keys. |
| Tokenization agent (`tokenization-agent`) | Ready. The `prod` profile enforces the remote bank vault, the broker, TLS with client certificates, https to Central, and no development keys. |
| PI validation proxy (`pi-validation`) | Ready, **in front of the agent only** (`UPSTREAM=AGENT`). It refuses to forward real PI straight to Central unless that is explicitly allowed. |
| Whole system, in production mode | Verified end to end with `e2e/run-e2e.sh` (section 8). |
| **Central (`customer-be`)** | **Not in this folder.** Changes are needed there before go-live (section 7). |
| **Organisation** | Broker operator, legal basis for cross-bank matching, and an independent review of the OPRF code (section 9). |

Every service refuses to start in production with an unsafe configuration, and lists everything that is wrong in one message. For example:

```
Refusing to start in production mode:
  - TLS is off: set TLS_ENABLED=true and TLS_KEYSTORE (real PI would cross the bank network in clear)
  - the embedded vault is for development: set VAULT_MODE=remote with VAULT_URL of bank-vault
  - agent.clients 'client-module' uses a published development key: configure your own keys
```

---

## 2. What runs where

| Zone | Service | Port | Needs |
|---|---|---|---|
| Neutral (not Central, not a bank) | Token broker | 8095 | Its own OpenBao (OPRF key), a disk for `registry.db`, a server certificate, every bank's client certificate (pinned) |
| Each bank | Bank vault | 8093 | PostgreSQL, the bank's OpenBao (AES and HMAC keys), a server certificate, the bank CA (to check the agent's certificate) |
| Each bank | Tokenization agent | 8091 | A server certificate; a client certificate (for the vault and the broker, pinned at the broker); the broker API key; vault API keys |
| Each bank, optional | PI validation proxy | 8092 | A server certificate; a client certificate for the agent |
| Platform | Central | 8081 | A server certificate trusted by every bank's agent |

Build all four jars from the `Tokenization` folder:

```bash
token-broker-java/mvnw -f pom.xml package          # Windows: token-broker-java\mvnw.cmd -f pom.xml package
```

This also produces `token-broker-java/target/token-broker-client.jar`, the bank-side broker library that the agent uses.

Deployment order: **broker → each bank's vault → each bank's agent → (validation proxy) → point the client module at the agent**.

---

## 3. Certificates

One certificate per service. Each certificate needs `subjectAltName` set to the host name the callers use. The agent's certificate needs both `serverAuth` and `clientAuth`: it is a server for the client module and a client of the vault, the broker and Central.

| Certificate | Presented to | Must be trusted by |
|---|---|---|
| broker | banks' agents | each agent (`BROKER_TLS_TRUSTSTORE`) |
| bank vault | the agent | the agent (`VAULT_TLS_TRUSTSTORE`) |
| agent | the client module (server); the vault, the broker, Central (client) | client module; vault (`TLS_TRUSTSTORE`); broker (`TLS_TRUSTSTORE` **and** pinned with `add-bank --cert`); Central |
| client module | the agent | agent (`TLS_TRUSTSTORE`) |
| Central | agents | each agent (the `central` SSL bundle) |

PEM files work for `*_TLS_TRUSTSTORE` and `OPENBAO_CACERT` settings. Spring's own `TLS_TRUSTSTORE` needs a PKCS#12 file:

```bash
keytool -importcert -noprompt -alias bank-ca -file bank-ca.pem -keystore trust.p12 -storetype PKCS12 -storepass <pw>
```

`e2e/run-e2e.sh` (section "PKI") shows the complete set made with `openssl`.

---

## 4. Token broker

Follow `token-broker-java/SERVICE_GUIDE.md` §11.11. In short:

1. Put the OPRF key in the broker's OpenBao (`init-key --print-openbao`, then `bao kv put`), and give the broker a read-only AppRole.
2. For each bank: `java -jar token-broker.jar add-bank SCB --cert=scb-agent.pem`. Give the printed API key to the bank over a secure channel.
3. Start with `BROKER_PRODUCTION=true`, `TLS_CLIENT_AUTH=need` and `KEY_PROVIDER=openbao`.
4. Schedule `backup` and `verify-backup` (§11.12).

---

## 5. Bank vault (one per bank)

### 5.1 Keys in OpenBao

```bash
export OPENBAO_ADDR=https://openbao.bank.local:8200 OPENBAO_CACERT=/etc/vault/openbao-ca.pem BANK_CODE=SCB
OPENBAO_TOKEN=<operator token that may write secret/bank-vault/SCB> java -jar bank-vault-0.1.0.jar init-keys
```

This creates the first AES-256 and HMAC key of every PI type at `secret/bank-vault/SCB`. The keys go straight to OpenBao and are never printed. It refuses to overwrite an existing secret.

The running vault needs a token with `read` and `update` on `secret/data/bank-vault/SCB`; it needs `update` for key rotation. Give it `OPENBAO_TOKEN_FILE`, a file your platform keeps renewed, rather than a long-lived token in the environment.

### 5.2 Callers and purposes

Make a file, for example `/etc/vault/clients.yml`. **It replaces the development clients**, and the vault refuses to start in production if any client still uses a published development key.

```yaml
vault:
  clients:
    - id: agent                       # the tokenization agent
      key-sha256: <sha256 of the agent's vault key>      # printf '%s' "$KEY" | sha256sum
      roles: [TOKENIZE, REVEAL]
    - id: admin                       # operators: key rotation, erasure, backfill
      key-sha256: <sha256 of the admin key>
      roles: [ADMIN]
  purposes:                           # every purpose the agent allows (agent.reveal.allowed-purposes) must exist here too
    OTP:          { types: [MOBILE], clients: [agent], max-per-token: 10, window: 1h }
    SMS:          { types: [MOBILE], clients: [agent], max-per-token: 10, window: 1h }
    SUPPORT_VIEW: { types: [MOBILE, ACCOUNT, NAME, EMAIL], clients: [agent], max-per-token: 20, window: 1h }
```

`CLIENT_RESPONSE` (used by the agent to reveal Central's responses) and `BACKFILL` are already defined for the client id `agent` in the vault's `application.yml`.

### 5.3 Start

```bash
SPRING_PROFILES_ACTIVE=prod PORT=8093 BANK_CODE=SCB \
DB_URL=jdbc:postgresql://db.bank.local:5432/vault DB_USER=vault DB_PASSWORD=... \
OPENBAO_ADDR=https://openbao.bank.local:8200 OPENBAO_CACERT=/etc/vault/openbao-ca.pem OPENBAO_TOKEN_FILE=/run/secrets/bao-token \
TLS_ENABLED=true TLS_CLIENT_AUTH=need TLS_KEYSTORE=/etc/vault/vault.p12 TLS_KEYSTORE_PASSWORD=... \
TLS_TRUSTSTORE=/etc/vault/bank-trust.p12 TLS_TRUSTSTORE_PASSWORD=... \
java -jar bank-vault-0.1.0.jar --spring.config.additional-location=file:/etc/vault/clients.yml
```

Flyway creates the tables on first start. For the audit trail to be tamper-evident in practice, run the migrations with an owner account and the vault with an account that may only `INSERT` and `SELECT` on `audit_log` (and `SELECT`, `UPDATE` on `audit_head`), as `V2__audit.sql` says.

Back up PostgreSQL **and** the OpenBao secret, and store them apart: neither can reveal anything alone, and the values are lost if either is lost.

---

## 6. Tokenization agent (one per bank)

### 6.1 Callers of `/agent/**`

`/agent/**` needs an API key; the proxy paths (`/v1/**`, `/v4/**`, ...) are protected by mTLS (`TLS_CLIENT_AUTH=need`). Make `/etc/agent/clients.yml`; it replaces the development keys:

```yaml
agent:
  clients:
    - id: client-module      # may call POST /agent/tokenize
      key-sha256: <sha256>
      roles: [TOKENIZE]
    - id: sms-sender         # may call POST /agent/reveal (with X-Actor: who it is for)
      key-sha256: <sha256>
      roles: [REVEAL]
    - id: operator           # POST /agent/admin/** (embedded vault only; with the remote vault, rotate keys in the vault)
      key-sha256: <sha256>
      roles: [ADMIN]
```

### 6.2 Settings

| Variable | Meaning |
|---|---|
| `SPRING_PROFILES_ACTIVE=prod` | Production mode: remote vault, broker on, all checks enforced |
| `PORT` | Default 8091 |
| `TLS_ENABLED=true`, `TLS_KEYSTORE`, `TLS_KEYSTORE_PASSWORD` | The agent's server certificate |
| `TLS_CLIENT_AUTH=need`, `TLS_TRUSTSTORE`, `TLS_TRUSTSTORE_PASSWORD` | Who may connect (the client module, the validation proxy) |
| `CENTRAL_URL` | `https://...` of Central |
| `CENTRAL_SSL_BUNDLE` | Name of a Spring SSL bundle (trust store, plus a key store if Central requires client certificates) |
| `VAULT_URL`, `VAULT_API_KEY` | The bank vault and the agent's key there (roles TOKENIZE and REVEAL) |
| `VAULT_TLS_KEYSTORE`, `VAULT_TLS_KEYSTORE_PASSWORD`, `VAULT_TLS_TRUSTSTORE` | Client certificate for the vault; the vault's CA (PEM or PKCS#12) |
| `VAULT_ADMIN_API_KEY` | Only for the `backfill` command |
| `BROKER_URL`, `BROKER_API_KEY` | The broker (threshold mode: the token registry, which holds no key) and the key printed by `add-bank` |
| `BROKER_SHARES_FILE`, `BROKER_SHARE_API_KEYS` | Threshold mode: the share directory, and this bank's key at each share service (`SCB=tbk_…,NIC=tbk_…`). **Required in production** |
| `BROKER_ALLOW_SINGLE` | `true` accepts one broker holding the whole key (no `BROKER_SHARES_FILE`). Only for a broker run by a neutral party; **never when Central runs it**, since it would then hold the key and the registry |
| `BROKER_TLS_KEYSTORE`, `BROKER_TLS_KEYSTORE_PASSWORD`, `BROKER_TLS_TRUSTSTORE` | The certificate pinned at the broker; the broker's CA |

### 6.3 Start

```bash
SPRING_PROFILES_ACTIVE=prod PORT=8091 \
TLS_ENABLED=true TLS_CLIENT_AUTH=need TLS_KEYSTORE=/etc/agent/agent.p12 TLS_KEYSTORE_PASSWORD=... \
TLS_TRUSTSTORE=/etc/agent/bank-trust.p12 TLS_TRUSTSTORE_PASSWORD=... \
CENTRAL_URL=https://central.example.com CENTRAL_SSL_BUNDLE=central \
VAULT_URL=https://vault.bank.local:8093 VAULT_API_KEY=... \
VAULT_TLS_KEYSTORE=/etc/agent/agent.p12 VAULT_TLS_KEYSTORE_PASSWORD=... VAULT_TLS_TRUSTSTORE=/etc/agent/bank-ca.pem \
BROKER_URL=https://broker.example.net:8095 BROKER_API_KEY=tbk_... \
BROKER_TLS_KEYSTORE=/etc/agent/agent.p12 BROKER_TLS_KEYSTORE_PASSWORD=... BROKER_TLS_TRUSTSTORE=/etc/agent/broker-ca.pem \
java -jar tokenization-agent-0.1.0.jar \
  --spring.config.additional-location=file:/etc/agent/clients.yml \
  --spring.ssl.bundle.jks.central.truststore.location=file:/etc/agent/central-trust.p12 \
  --spring.ssl.bundle.jks.central.truststore.password=... --spring.ssl.bundle.jks.central.truststore.type=PKCS12
```

Expect `Production checks passed` and `Cross-bank matching on for [MOBILE] via https://...` in the log.

**What the proxy forwards to Central.** Every PI field in a JSON body, and every PI parameter in a query string, is validated and replaced by its token. That includes numbers and array elements under a PI field name. A request with a non-JSON body is refused with `415`, because PI inside it could not be found. If Central has file-upload endpoints, list them so their bodies pass unchanged:

```yaml
agent:
  non-json-paths: [/v4/documents/**]
```

Bodies over `agent.max-body-bytes` (1 MiB) get `413`.

### 6.4 What happens when something is down

| Down | New customer (mobile never seen by this bank) | Known customer | Responses from Central |
|---|---|---|---|
| Broker | `503`, **nothing sent to Central** | Works (vault lookup, no broker call) | Work |
| Bank vault | `503`, nothing sent to Central | `503`, nothing sent to Central | `503` (tokens are never shown to the client as if they were real values) |
| Central | `503`/`504` as before | same | |

---

## 7. Central (`customer-be`): required before go-live

These changes are in Central's code base, which is not in this folder.

1. **PKI envelope.** If `PKIAccessFilter` encrypts request bodies end to end, the agent can't see the PI to tokenize it. Either switch the envelope off for traffic that comes through the agent (mTLS replaces it), or have the agent terminate it.
2. **Trust the agents.** Accept the banks' agent certificates (mTLS) or keep Central's existing HMAC authentication; the agent passes `Authorization` headers through unchanged.
3. **Existing data.** Central's database holds real numbers today. Before go-live, every stored mobile must be replaced by the token the bank's agent gives it (`POST /agent/tokenize` at that bank, or the bank exports its mapping).
4. **The `globalCustomerId` column.** Requests carry the global customer ID in `globalCustomerId`, beside the bank's own token in `customerNumber`. Add the column, **not unique**: the same person at two banks is two rows with the same ID. Match customers across banks on it.
5. **Backfill files.** When a bank switches cross-bank matching on (section 8), it hands over a `bank_token,global_customer_id` file: set `globalCustomerId` on the customer whose `customerNumber` is `bank_token`. Order does not matter.

---

## 8. Switching on cross-bank matching for a bank with existing customers

A bank that already ran the agent has customers stored without a global customer ID. Their bank tokens (Central's `customerNumber`) do not change; each only needs its ID.

1. Deploy the vault and agent versions from this folder; set the `BROKER_*` settings. From now on a known customer without an ID gets it on its next request.
2. Count first:
   ```bash
   <agent env> VAULT_ADMIN_API_KEY=... java -jar tokenization-agent-0.1.0.jar backfill --dry-run <same --spring options as the agent>
   ```
3. Assign the rest:
   ```bash
   <agent env> VAULT_ADMIN_API_KEY=... java -jar tokenization-agent-0.1.0.jar backfill --out=scb-mapping.csv <same options>
   ```
   Exit code `0` means every mobile has its global customer ID. Exit code `1` means a conflict (a global customer ID already held by another value at this bank: investigate) or an error. It is safe to stop and re-run: values that have an ID are skipped, and the file is only appended to.
4. Give `scb-mapping.csv` (`bank_token,global_customer_id`) to Central (section 7, item 5).

Every assignment is also in the vault's hash-chained audit (`action = GLOBAL_ID`, `detail = "global id <ID>"`), so a lost file can be rebuilt with:

```sql
SELECT token AS bank_token, substring(detail from 11) AS global_customer_id FROM audit_log WHERE action = 'GLOBAL_ID' ORDER BY seq;
```
Customers stored with their ID from the start are in `pi_vault.global_id`.

---

## 9. Validation proxy (optional)

`pi-validation` forwards **real** PI unchanged. In this system it may only sit **in front of the agent**:

```bash
PI_VALIDATION_PRODUCTION=true UPSTREAM=AGENT CENTRAL_BASE_URL=https://agent.bank.local:8091 CENTRAL_SSL_BUNDLE=agent \
TLS_ENABLED=true TLS_KEYSTORE=... TLS_KEYSTORE_PASSWORD=... \
java -jar pi-validation-0.1.0.jar --spring.ssl.bundle.jks.agent.keystore.location=file:... (client certificate for the agent) ...
```

`UPSTREAM=CENTRAL` (straight to Central) is refused in production unless `ALLOW_REAL_PI_TO_CENTRAL=true` is set deliberately, which is only correct for a system that does not tokenize at all. The agent validates PI with the same rules, so the proxy is optional.

---

## 10. Verifying a deployment

`e2e/run-e2e.sh` runs the whole system in production mode on one machine: OpenBao and PostgreSQL in Docker, a test CA, the broker with pinned certificates, two banks (each with a vault and an agent), the validation proxy, and a recording stand-in for Central. It then checks:

* the same person registered at two banks reaches Central with **one** token, and Central never receives the number;
* each bank's client module gets the real number back;
* `/agent/**` needs the right key and role, and reveals go through the vault with the actor;
* callers without a certificate, or with a certificate from another CA, are refused by the agent, the vault and the broker;
* the validation proxy stops invalid input and passes valid input through the agent;
* the backfill moves a pre-existing customer to the global customer ID on PostgreSQL, and the other bank then matches it;
* the production guards refuse an agent without TLS, an agent with the embedded vault, a vault with development keys, and a validation proxy aimed straight at Central.

```bash
token-broker-java/mvnw -f pom.xml package -DskipTests
bash e2e/run-e2e.sh            # about 2 minutes; prints PASS/FAIL per check; logs in e2e/work/logs
```

Run it before every release. Then repeat its checks on the real servers with the real certificates.

---

## 11. Operations

| Task | How |
|---|---|
| Health | `GET /actuator/health` on every service (open, no PI) |
| Rotate a bank's keys | Vault: `POST /v1/admin/keys/{type}/rotate`, then `POST /v1/admin/keys/{type}/reencrypt` until `remaining` is 0 (ADMIN key) |
| Erase a customer | Vault: `POST /v1/admin/purge {token, reason}` |
| Check the vault audit chain | Vault: `GET /v1/admin/audit/verify` |
| Broker backups | `backup` and `verify-backup` (broker `SERVICE_GUIDE.md` §11.12) |
| Vault backups | PostgreSQL backup + OpenBao snapshot, stored apart |
| Audit trail | The vault's `audit_log` (hash-chained). The agent writes an `AUDIT` log line per reveal decision; ship it to your SIEM. |
| Add a bank | Broker: `add-bank CODE --cert=...`, restart the broker; the bank deploys its vault and agent (sections 5 and 6). |
