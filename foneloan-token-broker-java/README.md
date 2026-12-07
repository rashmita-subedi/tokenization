# foneloan-token-broker (Java / Spring Boot)

Java 21 / Spring Boot 3.4 port of `foneloan-token-broker` (Node). Same design, same API, same wire format, same files:

**The same mobile number gets the same token in Central, whichever bank registered it, and nobody but the owning bank can read the number.**

```
Bank agent (real mobile, BrokerClient) ──blinded point──►  TOKEN BROKER  (neutral, separate from Central)
  own vault, own keys                       mTLS/API key      secret OPRF key, token registry (no PII)
        │                                                              │
        │◄─────────────────── global token (same for every bank) ──────┘
        ▼
  stores token + AES-GCM(mobile) in ITS OWN vault ──► Central receives the token only and matches on it
```

* **Broker**: applies a secret key to a *blinded* value (RFC 9497 OPRF, P256-SHA256), so it never sees the number. It keeps one random token per match token. It holds no PII and no bank vault key.
* **BrokerClient**: plain Java class used inside each bank's tokenization agent. It blinds the real value, calls the broker, unblinds and returns the global token. The number never leaves the bank.
* **Central**: unchanged apart from matching on the token across banks.

## Compatibility with the Node broker

* The OPRF (`oprf/P256Oprf.java`) is implemented on BouncyCastle's P-256 and checked against the **RFC 9380 and RFC 9497 test vectors**. Its wire format is the one `@cloudflare/voprf-ts` uses (35-byte request, 36-byte evaluation), so Java and Node brokers and clients can be mixed.
* `data/oprf-key.wrapped.json`, `config/banks.json`, `config/types.json` and the SQLite `data/registry.db` use the same formats and schema. Point the Java broker at the Node broker's files and every existing token stays the same.
* The broker's environment variables are the same (`PORT HOST BANKS_FILE DB_FILE TYPES_FILE KEY_PROVIDER KEY_FILE MASTER_KEY BAO_*`). There is no sidecar: Java agents use `BrokerClient` directly.

## Quick start

Requires JDK 21.

```bash
./mvnw package                                   # runs the tests, then target/token-broker.jar
export MASTER_KEY=$(openssl rand -hex 32)        # from KMS/OpenBao in real use
java -jar target/token-broker.jar init-key       # creates data/oprf-key.wrapped.json (refuses to overwrite)
java -jar target/token-broker.jar add-bank SCB   # prints SCB's API key once; stores only its SHA-256 in config/banks.json
java -jar target/token-broker.jar add-bank NIC
java -jar target/token-broker.jar                # broker on 127.0.0.1:8095
```

In each bank's agent (the key is the one printed by `add-bank`):

```java
BrokerClient client = new BrokerClient("http://<broker>:8095", "tbk_...", IdentifierTypes.load(null));
client.globalToken("MOBILE", "9812345678");
// GlobalToken[token=9663901280, created=true]   <- the same call from NIC returns the same token, created=false
```

Commands: `broker` (default), `init-key [--print-openbao]`, `add-bank CODE [ratePerMinute] [dailyIssueCap] [--cert=FILE]`, `backup DIR`, `verify-backup DIR`. Spring options can be added after the command, e.g. `java -jar token-broker.jar broker --server.port=9000`.

**Full explanation, run instructions and operations: [SERVICE_GUIDE.md](SERVICE_GUIDE.md). Step-by-step testing: [TESTING_GUIDE.md](TESTING_GUIDE.md).**

## Production mode

`BROKER_PRODUCTION=true` makes the broker refuse to start unless TLS is on with client certificates required (`TLS_ENABLED`, `TLS_KEYSTORE*`, `TLS_TRUSTSTORE*`, `TLS_CLIENT_AUTH=need`), the key comes from OpenBao over https (AppRole via `BAO_ROLE_ID` + `BAO_SECRET_ID_FILE`, or `BAO_TOKEN_FILE`; `BAO_CACERT` for a private CA), and every bank's client certificate is pinned (`add-bank CODE --cert=bank.pem`, stored as `certSha256`). In every mode:

* plain HTTP is refused on a network interface (loopback only) unless `ALLOW_PLAIN_HTTP=true`;
* the registry is bound to its OPRF key's public fingerprint, and the broker refuses to start with a different key;
* `BrokerClient` refuses `http://` to anything but localhost; use `new BrokerClient(url, key, types, Tls.mutual(bank.p12, pw, brokerCa.pem, null))`.

Step-by-step: SERVICE_GUIDE.md sections 11.11 (deployment) and 11.12 (backup and restore).

## API

Broker (needs `Authorization: Bearer <bank api key>`; the bank is taken from the key, never from the body):

| Call | Body | Answer |
|---|---|---|
| `POST /oprf/evaluate` | `{type, blinded}` (base64, 35 bytes) | `{evaluation, type}` |
| `POST /token/issue` | `{type, matchToken}` (`mt_` + 32 hex) | `{token, created}` |
| `GET /health` | | `{status, registrySize}` |

Errors use the tokenization agent's `ServerResponse` envelope (`statusCode`, `code` 41 for validation, `error.apiErrors[{field, message}]`) and **never include `rejectedValue`**. `401` bad key, `413` body too large, `429` over limit (with `Retry-After`), `503` broker unreachable (the agent should queue and retry), `502` bank/broker integration fault. Every broker call writes an audit row (time, bank, `METHOD /path`, status), never request data.

Types are configured in `config/types.json` (bundled; override with `TYPES_FILE`). Only `MOBILE` (`^9[6-8][0-9]{8}$`) is enabled. The **whole** value must match the pattern; nothing is trimmed or fixed.

## Code map

| Package | What |
|---|---|
| `oprf` | `P256Oprf` (RFC 9497 + RFC 9380 hash-to-curve), `MatchTokens` |
| `broker` | `BrokerController`, `TokenRegistry` (JDBC, SQLite), `BankDirectory` (API keys), `RateLimiter`, `AuditFilter`, `BrokerConfig` |
| `client` | `BrokerClient`: bank side, plain Java (no Spring) |
| `keys` | `KeyProvider`: `WrappedFileKeyProvider` (dev), `OpenBaoKeyProvider` |
| `error` | `ServerResponses` envelope, `ApiException`, `RestExceptionHandler` |
| `tools` | `init-key`, `add-bank` |

## Hooking it into the tokenization agent

The agent uses `BrokerClient` **directly** (copy the `oprf`, `client`, `types`, `error` classes or depend on this jar). `BrokerClient` throws `ApiException`; its `status()` is 400 (bad value), 429/503 (retry later) or 502 (integration fault):

```java
// today: a random bank-local token for every new value
String token = generator.generate(type);
// with the broker, for MOBILE only:
String token = type == PiType.MOBILE ? brokerClient.globalToken("MOBILE", type.normalize(value)).token() : generator.generate(type);
```

Keep the existing order: the agent's own vault lookup by its HMAC match key runs **first**; only on a miss does it call the broker, so repeat customers never touch the broker. A `503` means queue the registration and retry (do not invent a bank-local token; it would not match across banks).

## Key custody

* `file` (dev/test): the key encrypted with AES-256-GCM under `MASTER_KEY`.
* `openbao`: reads `oprf_private_key_hex` from KV v2 (`KEY_PROVIDER=openbao BAO_ADDR BAO_TOKEN BAO_MOUNT BAO_PATH`). Provision with `java -jar token-broker.jar init-key --print-openbao`.

A cloud KMS **cannot** evaluate this OPRF (it needs the full point `k·P`; KMS ECDH returns only the x-coordinate). Use OpenBao (key in broker memory only) or an HSM that returns the full point. **Never regenerate the key on a live system**: every cross-bank link would change. The broker refuses to start without a key.

## Not done / production checklist

Same as the Node broker, plus:

* [x] **mTLS per bank**: built in (see Production mode).
* [ ] **High availability.** For two replicas, replace the SQLite `DataSource` in `BrokerConfig` with PostgreSQL (`TokenRegistry` uses only portable SQL apart from `AUTOINCREMENT` in the audit table) and move `RateLimiter` to a shared store.
* [ ] **Constant-time hash-to-curve.** `P256Oprf` uses `BigInteger` arithmetic, which is not constant time. That only matters on the bank side (it hashes the real value), where an attacker would need precise local timing. Review before production.
* [ ] HSM/OpenBao in production, key-rotation and backup/restore drills, capacity alerting, legal sign-off (see the Node README).
