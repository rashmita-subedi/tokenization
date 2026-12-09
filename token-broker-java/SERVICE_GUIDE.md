# Token Broker: Complete Service Guide

This guide explains what the token broker is, why it exists, how it works internally, every situation it can end up in, and how to build, run, test, operate and integrate it.

> Short version: when any bank registers mobile number `98XXXXXXXX`, it gets back the **same token** that every other bank gets for that number. Central matches customers across banks using that token. **No one except the bank that holds the customer sees the real number**, and that includes the broker and Central.

---

## Table of contents

1. [The problem it solves](#1-the-problem-it-solves)
2. [Glossary](#2-glossary)
3. [Architecture and who knows what](#3-architecture-and-who-knows-what)
4. [How a token is produced, step by step](#4-how-a-token-is-produced-step-by-step)
5. [Why this design (and why not something simpler)](#5-why-this-design-and-why-not-something-simpler)
6. [Code walkthrough](#6-code-walkthrough)
7. [Data the broker stores](#7-data-the-broker-stores)
8. [HTTP API reference](#8-http-api-reference)
9. [Configuration reference](#9-configuration-reference)
10. [Key management](#10-key-management)
11. [How to run it (step by step)](#11-how-to-run-it-step-by-step)
12. [Using it from a bank (BrokerClient)](#12-using-it-from-a-bank-brokerclient)
13. [Every scenario and what happens](#13-every-scenario-and-what-happens)
14. [Security properties and limits](#14-security-properties-and-limits)
15. [Operations: backup, inspection, monitoring](#15-operations-backup-inspection-monitoring)
16. [Troubleshooting](#16-troubleshooting)
17. [Tests](#17-tests)
18. [Production checklist](#18-production-checklist)
19. [FAQ](#19-faq)

---

## 1. The problem it solves

The platform works with several banks (for example SCB and NIC). Each bank runs its own **tokenization agent**, which replaces sensitive customer identifiers (such as mobile numbers) with tokens before anything is sent to **Central**. The real value is kept, encrypted, in the bank's own vault.

Without the broker, each bank creates its **own random token** for a number:

| Bank | Real mobile | Token sent to Central |
|---|---|---|
| SCB | 9812345678 | 9701111111 |
| NIC | 9812345678 | 9665555555 |

Central sees two unrelated customers and cannot tell they are the same person (for example, to spot someone borrowing from several banks at once).

The obvious fixes all leak the number:

* Sending the real number to Central: Central then holds PII from every bank.
* Hashing the number (`SHA-256("9812345678")`): there are only about 300 million valid mobiles (`96/97/98` + 8 digits), so anyone can hash them all in seconds and reverse every hash.
* Every bank using a shared secret (HMAC with one key): every bank then holds a key that can reverse the whole system, and one leak at any bank exposes everyone.

**The broker solves it** with an *Oblivious Pseudo-Random Function* (OPRF). The broker holds one secret key. A bank can compute "secret-keyed function of the number" **with the broker's help**, but:

* the bank never learns the broker's key, and
* the broker never learns the number (it only ever sees a randomly *blinded* version).

The result is the same for every bank, so the broker can hand out **one random global customer ID per customer**, and every bank gets the same one.

---

## 2. Glossary

| Term | Meaning |
|---|---|
| **Broker** | This service. Neutral, run separately from Central. Holds the OPRF key and the token registry. |
| **Bank agent / tokenization agent** | The bank's own service that knows the real value and talks to the broker using `BrokerClient`. |
| **Central** | The platform's central system. Only ever sees tokens. |
| **OPRF** | Oblivious Pseudo-Random Function, standardised in **RFC 9497**. This service uses mode 0 (plain OPRF, no proof), suite **P256-SHA256**. |
| **Blinding** | The bank multiplies the hashed value by a random number `r` before sending it. The broker sees a random-looking curve point. |
| **Evaluation** | The broker multiplies the blinded point by its secret key `k`. |
| **Unblinding / finalize** | The bank divides out `r` and hashes the result. That gives the OPRF output, the same at every bank. |
| **Match token** | `mt_` + first 128 bits (32 hex chars) of the OPRF output. Deterministic: same number + same broker key means the same match token. Example: `mt_bac4c98cea2200a6595195897d349be7`. |
| **Global customer ID** | The token given to Central. **Random**, created the first time any bank presents a given match token, stored in the registry. Example: `9692479851`. |
| **Registry** | SQLite table mapping `match token → global customer ID`. Contains no PII and no keys. |
| **API key** | `tbk_...` secret given to each bank. The broker stores only its SHA-256. |
| **MASTER_KEY** | 256-bit key that encrypts the OPRF key on disk (file key provider only). |
| **Identifier type** | Kind of value being tokenized (`MOBILE` today). Configured in `config/types.json`. |

---

## 3. Architecture and who knows what

```
 ┌───────────────────────────── BANK (SCB) ─────────────────────────────┐
 │  Tokenization agent                                                  │
 │   ├─ own vault: token + AES-GCM(real mobile)                         │
 │   └─ BrokerClient ──(1) blinded point────────────────┐               │
 │         ▲         ◄─(2) evaluated point──────────────┤               │
 │         │         ──(3) match token ─────────────────┤               │
 │         │         ◄─(4) global customer ID ────────────────┤               │
 └─────────┼────────────────────────────────────────────┼───────────────┘
           │                                            ▼
           │                         ┌──────────── TOKEN BROKER ────────────┐
           │                         │ OPRF secret key k (memory only)      │
           │                         │ banks.json (API key hashes, limits)  │
           │                         │ registry.db: match token → token     │
           │                         │ audit table: time, bank, call, status│
           │                         └──────────────────────────────────────┘
           ▼
 ┌──────── CENTRAL ────────┐
 │ receives token only;    │      NIC does exactly the same for the same
 │ matches across banks    │      number and receives the SAME token.
 └─────────────────────────┘
```

### Who knows what

| Party | Real number | OPRF key `k` | Match token | Global customer ID |
|---|---|---|---|---|
| Bank agent | **Yes** (its own customers) | No | Yes | Yes |
| Broker | **No** (sees only blinded points) | **Yes** | Yes | Yes |
| Central | **No** | No | No | Yes |
| Someone who steals `registry.db` alone | No | No | Yes | Yes |
| Network eavesdropper (TLS assumed) | No | No | No | No |

The global customer ID is random, so Central and anyone who has only the registry have nothing to reverse. See [section 14](#14-security-properties-and-limits) for what the broker operator could do with the key.

---

## 4. How a token is produced, step by step

A single call, `brokerClient.globalToken("MOBILE", "9812345678")`, does the following:

```mermaid
sequenceDiagram
    participant A as Bank agent (BrokerClient)
    participant B as Token broker
    participant DB as registry.db

    A->>A: validate value against ^9[6-8][0-9]{8}$ (no trimming, no fixing)
    A->>A: input = "MOBILE" + 0x1F + "9812345678"
    A->>A: P = HashToCurve(input)  (RFC 9380)
    A->>A: pick random r; blinded = r·P
    A->>B: POST /oprf/evaluate {type:"MOBILE", blinded: base64(35 bytes)}
    B->>B: authenticate API key, check size/type/rate limit, validate point
    B->>A: {evaluation: base64(k·r·P, 36 bytes), type:"MOBILE"}
    A->>A: unblind: (1/r)·(k·r·P) = k·P
    A->>A: output = SHA-256(input, k·P, "Finalize")
    A->>A: matchToken = "mt_" + hex(output[0..16])
    A->>B: POST /token/issue {type:"MOBILE", matchToken}
    B->>DB: SELECT token WHERE match_token = ?
    alt first time any bank has seen it
        B->>DB: INSERT random token (retry on collision)
        B->>A: {token:"9692479851", created:true}
    else already registered
        B->>A: {token:"9692479851", created:false}
    end
```

Key points:

1. **The type is part of the input** (`"MOBILE" \u001F value`). A future `NATIONAL_ID` with the same digits can never collide with a mobile.
2. **`r` is fresh and random every time**, so the broker sees a different blinded point even when the same bank asks for the same number twice. It cannot tell repeat requests apart at the OPRF step.
3. **The output does not depend on `r`**: `(1/r)·k·r·P = k·P`. That is why every bank gets the same match token (tested in `matchTokenDoesNotDependOnTheRandomBlinding`).
4. **The global customer ID is random**, not derived from the number. It is only *linked* to the match token through the registry.
5. For `MOBILE`, the global customer ID is shaped like a mobile number (`9[6-8]` + 8 digits) so Central's existing `@Pattern` validation keeps working.

### Wire format (compatible with the Node broker and `@cloudflare/voprf-ts`)

| Item | Size | Layout |
|---|---|---|
| Evaluation request (`blinded`) | 35 bytes | `u16 count = 1` + 33-byte compressed P-256 point |
| Evaluation (`evaluation`) | 36 bytes | `u16 count = 1` + 33-byte compressed point + mode byte `0x00` |
| Private key | 32 bytes | big-endian scalar, `1 ≤ k < n` |

---

## 5. Why this design (and why not something simpler)

| Alternative | Problem |
|---|---|
| Each bank makes its own random token (the current situation) | No cross-bank matching. |
| Send the number to Central | Central becomes a PII store for every bank. |
| Plain hash of the number | Only about 3×10⁸ possible mobiles, so it can be reversed by brute force in seconds. |
| Shared HMAC key at every bank | Every bank holds a master secret, and one leak exposes all banks. |
| Broker receives the number and returns HMAC | The broker sees all PII. |
| **OPRF (this service)** | The broker never sees the number, banks never see the key, and the result is consistent across banks. |
| Cloud KMS holds `k` | Not possible: OPRF needs the full point `k·P`, and KMS ECDH APIs return only the x-coordinate. Use OpenBao or an HSM that returns the full point. |

Why random global customer IDs rather than using the match token itself? The global customer ID keeps the format Central already expects (a 10-digit mobile shape), and it keeps Central fully separated from the OPRF output. Even if the OPRF key leaked, Central's data would hold no OPRF values to test guesses against.

---

## 6. Code walkthrough

```
src/main/java/com/tokenization/tokenbroker/
├── TokenBrokerApplication.java   entry point: one jar, three commands (broker / init-key / add-bank)
├── oprf/
│   ├── P256Oprf.java             RFC 9497 OPRF + RFC 9380 hash-to-curve on BouncyCastle P-256
│   └── MatchTokens.java          OPRF input format, "mt_" + 32 hex, validation
├── broker/                       (server side)
│   ├── BrokerController.java     /oprf/evaluate, /token/issue, /health
│   ├── TokenRegistry.java        SQLite schema, idempotent race-safe issue, daily cap, audit insert
│   ├── BankDirectory.java        loads banks.json, constant-time API key check
│   ├── RateLimiter.java          in-memory sliding 60s window per (bank, action)
│   ├── AuditFilter.java          one audit row per call (except GET /health)
│   ├── ProductionGuard.java      start-up refusal of unsafe setups (plain HTTP on a network, production mode checks)
│   └── BrokerConfig.java         Spring wiring: guard, key provider, OPRF server, SQLite (WAL, 1 connection), key binding
├── client/
│   ├── BrokerClient.java         bank side, plain Java with no Spring: validate, blind, call, unblind, issue
│   └── Tls.java                  mTLS contexts, certificate fingerprints (shared by banks and broker)
├── keys/
│   ├── KeyProvider.java          interface: byte[] privateKey()
│   ├── KeyProviders.java         chooses by KEY_PROVIDER (file | openbao)
│   ├── WrappedFileKeyProvider.java  AES-256-GCM wrapped key file under MASTER_KEY (dev/test)
│   └── OpenBaoKeyProvider.java   reads oprf_private_key_hex from OpenBao/Vault KV v2
├── types/
│   ├── IdentifierType.java       name, pattern, error message, token generator
│   └── IdentifierTypes.java      loads config/types.json; token formats "mobile" and "opaque"
├── error/
│   ├── ApiException.java         status + message + optional field errors + headers
│   ├── ServerResponses.java      the agent's ServerResponse envelope (never rejectedValue)
│   └── RestExceptionHandler.java maps exceptions to the envelope; 404 for unknown routes
├── web/
│   ├── JsonBodies.java           bounded manual body reading (max 4096 bytes)
│   └── NoStoreFilter.java        Cache-Control: no-store on every response
├── config/
│   ├── BrokerProperties.java     broker.* settings
│   └── CommonConfig.java         IdentifierTypes bean
└── tools/
    ├── InitKeyCommand.java       creates the OPRF key (refuses to overwrite)
    ├── AddBankCommand.java       creates a bank API key, stores only its hash, optionally pins its certificate
    └── BackupCommands.java       backup (live snapshot) and verify-backup (restore drill)
src/main/resources/
├── application.yml               env var → property mapping
└── config/types.json             bundled identifier types (MOBILE only)
```

### Notable implementation details

* **Order of checks on every POST** (exact and intentional; `JsonBodies` reads the body by hand to guarantee it):
  `route (404)` → `API key (401)` → `body size (413)` → `JSON syntax (400)` → `type (400)` → `rate limit (429)` → `blinded / matchToken format (400)` → (issue only) `daily cap (429)`.
  An unauthenticated caller therefore learns nothing about bodies or types.
* **API key check is constant time**: it compares SHA-256 hashes with `MessageDigest.isEqual` against **every** bank without exiting early.
* **Race safety in `TokenRegistry.issue`**: two banks registering the same new customer at the same moment both try to `INSERT`. The `PRIMARY KEY(match_token)` constraint lets only one win, and the loser re-reads and returns the winner's token with `created=false`. If the insert failed because the *random token* already exists (`UNIQUE(token)`), it draws again, up to 50 times, and then returns `503`.
* **SQLite** runs in WAL mode with a 10 s busy timeout behind a single pooled connection, so all writes are serialised.
* **No PII in logs**: the error handler logs only the exception class name, and audit rows hold only time, bank, `METHOD /path` and status.
* **No stack traces for expected errors**: `ApiException` disables stack capture.
* **Key binding**: on its first start a registry records the public fingerprint of the OPRF key (`SHA-256` of `k·G`, which reveals nothing about `k`). Every later start must load the same key or the broker refuses to start.
* **Unsafe setups fail at start-up** (`ProductionGuard`), before any key is loaded. See [section 11.11](#1111-production-deployment).

---

## 7. Data the broker stores

| File | Default path | Contents | Sensitivity |
|---|---|---|---|
| OPRF key (file provider) | `data/oprf-key.wrapped.json` | `{v, iv, tag, ct}` hex: the key encrypted with AES-256-GCM under `MASTER_KEY` | **Critical.** Back it up. Losing it breaks all cross-bank links. |
| Banks | `config/banks.json` | `{"SCB": {"keySha256", "ratePerMinute", "dailyIssueCap"}}` | Medium (hashes only) |
| Registry | `data/registry.db` (+ `-wal`, `-shm`) | `token_registry` and `audit` tables | Medium: no PII, but links tokens |
| Types | bundled `config/types.json` or `TYPES_FILE` | patterns and token formats | Low |

`data/` and `config/banks.json` are git-ignored.

### Registry schema

```sql
CREATE TABLE token_registry (
  match_token TEXT PRIMARY KEY,     -- mt_ + 32 hex
  type        TEXT NOT NULL,        -- MOBILE
  token       TEXT NOT NULL UNIQUE, -- the global customer ID
  issued_by   TEXT NOT NULL,        -- bank that registered it FIRST
  created_at  INTEGER NOT NULL      -- epoch milliseconds
);
CREATE INDEX ix_registry_issuer ON token_registry (issued_by, created_at);

CREATE TABLE audit (
  id     INTEGER PRIMARY KEY AUTOINCREMENT,
  ts     INTEGER NOT NULL,          -- epoch milliseconds
  bank   TEXT,                      -- NULL when authentication failed
  action TEXT NOT NULL,             -- e.g. "POST /token/issue"
  status INTEGER NOT NULL           -- HTTP status returned
);

-- Java broker only (the Node broker ignores it)
CREATE TABLE broker_meta (
  name  TEXT PRIMARY KEY,           -- 'oprf_key_fingerprint'
  value TEXT NOT NULL               -- public fingerprint of the OPRF key this registry is bound to
);
```

Example content, taken from a real local run:

```
token_registry:
mt_bac4c98cea2200a6595195897d349be7|MOBILE|9692479851|SCB|1796356179206
mt_64bdd45c6851a9673d3b35c5ee001c92|MOBILE|9898789865|NIC|1796356179263
audit:
12|1796356179314||POST /oprf/evaluate|401
11|1796356179269|NIC|POST /token/issue|200
```

The same files and schema as the Node broker are used, so the Java broker can take over an existing Node deployment's `data/` and `config/` unchanged.

---

## 8. HTTP API reference

Base URL: `http://<host>:8095` by default. Every response carries `Cache-Control: no-store`.

Authentication: `Authorization: Bearer tbk_...`. **The bank is always taken from the key, never from the request body.**

### `POST /oprf/evaluate`

Applies the secret key to a blinded point.

```json
// request (body ≤ 4096 bytes)
{ "type": "MOBILE", "blinded": "AAEC...base64 of 35 bytes..." }
// 200
{ "evaluation": "AAED...base64 of 36 bytes...", "type": "MOBILE" }
```

### `POST /token/issue`

Returns the global customer ID for a match token, creating it on first sight.

```json
// request
{ "type": "MOBILE", "matchToken": "mt_0123456789abcdef0123456789abcdef" }
// 200, first time any bank presents it
{ "token": "9661654742", "created": true }
// 200, any later call from any bank
{ "token": "9661654742", "created": false }
```

### `GET /health`

No authentication and no audit row.

```json
{ "status": "UP", "registrySize": 3 }
```

### Error envelope

Errors use the same `ServerResponse` shape as the tokenization agent, so banks parse broker, agent and Central errors the same way. **`rejectedValue` is never included.**

```json
{
  "status": "BAD_REQUEST",
  "statusCode": 400,
  "series": "CLIENT_ERROR",
  "code": 41,
  "phrase": "Validation error",
  "message": "Request body is invalid.",
  "error": {
    "title": "ERROR",
    "message": "Request body is invalid.",
    "apiErrors": [ { "field": "type", "message": "type must be one of MOBILE" } ]
  },
  "timestamp": "04-12-2026 09:34:10 AM"
}
```

`code` is `41` for any status below 500 and `50` for 5xx. The `error` object is present only when there are field errors.

### Status codes

| Status | When | What the caller should do |
|---|---|---|
| 200 | Success | Use the result. |
| 400 `Malformed JSON request` | Body is not valid JSON | Fix the client. |
| 400 field `type` | Unknown or missing type | Fix the client or types config. |
| 400 field `blinded` | Not base64, not 35 bytes, or not a valid curve point | Client bug. |
| 400 field `matchToken` | Not `mt_` + 32 lowercase hex | Client bug. |
| 401 | Missing, malformed or unknown API key | Check the key. |
| 404 | Unknown path **or wrong method** (checked before auth) | Fix the URL. |
| 409 | Match token already registered under a different type | Should never happen in practice (the type is in the OPRF input), so treat it as an integration fault. |
| 413 | Body over 4096 bytes | Client bug. |
| 429 + `Retry-After: N` | Over `ratePerMinute` for this bank and action | Wait `N` seconds and retry. |
| 429 + `Retry-After: 3600` | Bank created `dailyIssueCap` new tokens in the last 24 h | Queue and retry later; raise the cap if it is legitimate. |
| 500 | Unexpected error (only the class name is logged) | Check broker logs. |
| 503 | Could not allocate a unique token after 50 draws (token space exhausted) | Operational alert. |

---

## 9. Configuration reference

Environment variables (identical to the Node broker). They map to Spring properties in `application.yml`, so either form works.

| Env var | Spring property | Default | Meaning |
|---|---|---|---|
| `PORT` | `server.port` | `8095` | HTTP port |
| `HOST` | `server.address` | `127.0.0.1` | Bind address. **Loopback by default**: set `0.0.0.0` (or a specific interface) to accept remote banks. |
| `BANKS_FILE` | `broker.banks-file` | `config/banks.json` | Bank keys and limits. Also used by `add-bank`. |
| `DB_FILE` | `broker.db-file` | `data/registry.db` | SQLite registry (parent directory is created) |
| `TYPES_FILE` | `types.file` | *(bundled)* | Override identifier types |
| `KEY_PROVIDER` | `broker.key-provider` | `file` | `file` or `openbao` |
| `KEY_FILE` | `broker.key-file` | `data/oprf-key.wrapped.json` | Wrapped key (file provider). Also used by `init-key`. |
| `MASTER_KEY` | `broker.master-key` | *(none)* | 64 hex chars (file provider). **Must be the same value every start.** |
| `BAO_ADDR` | `broker.openbao.addr` | *(none)* | e.g. `https://bao.internal:8200` (must be https in production) |
| `BAO_TOKEN` | `broker.openbao.token` | *(none)* | OpenBao token with read access (simplest; avoid in production) |
| `BAO_TOKEN_FILE` | `broker.openbao.token-file` | *(none)* | File holding the token, e.g. written by an OpenBao agent |
| `BAO_ROLE_ID` | `broker.openbao.role-id` | *(none)* | AppRole role id (login at `auth/approle`) |
| `BAO_SECRET_ID` / `BAO_SECRET_ID_FILE` | `broker.openbao.secret-id` / `secret-id-file` | *(none)* | AppRole secret id, preferably from a file |
| `BAO_CACERT` | `broker.openbao.ca-cert` | *(JVM default)* | PEM file of the CA that signed OpenBao's certificate |
| `BAO_MOUNT` | `broker.openbao.mount` | `secret` | KV v2 mount |
| `BAO_PATH` | `broker.openbao.path` | `token-broker` | Secret path |
| `TLS_ENABLED` | `server.ssl.enabled` | `false` | Serve HTTPS |
| `TLS_KEYSTORE` / `TLS_KEYSTORE_PASSWORD` | `server.ssl.key-store` / `key-store-password` | *(none)* | Broker's certificate and key (PKCS#12) |
| `TLS_TRUSTSTORE` / `TLS_TRUSTSTORE_PASSWORD` | `server.ssl.trust-store` / `trust-store-password` | *(none)* | CA or certificates of the banks' client certificates (PKCS#12) |
| `TLS_KEYSTORE_TYPE` / `TLS_TRUSTSTORE_TYPE` | `server.ssl.*-type` | `PKCS12` | |
| `TLS_CLIENT_AUTH` | `server.ssl.client-auth` | `none` | `need` = mTLS: every bank must present a trusted certificate |
| `BROKER_PRODUCTION` | `broker.production` | `false` | `true` = refuse to start without TLS, mTLS, OpenBao over https and a pinned certificate for every bank |
| `ALLOW_PLAIN_HTTP` | `broker.allow-plain-http` | `false` | `true` = allow plain HTTP on a network interface. Only for a TLS proxy on the same host; refused in production mode. |

Relative paths are resolved against the **current working directory** when the process starts.

**Plain HTTP is never served on a network interface by accident.** With TLS off, the broker only starts when bound to loopback (`127.0.0.1`, the default) or when `ALLOW_PLAIN_HTTP=true` is set on purpose.

Any Spring option can be appended after the command:

```bash
java -jar target/token-broker.jar broker --server.port=9000 --server.address=0.0.0.0
```

### Per-bank limits (`config/banks.json`)

```json
{
  "SCB": { "keySha256": "e2e0...ab91", "ratePerMinute": 60,  "dailyIssueCap": 100000, "certSha256": "7a1c...09fe" },
  "NIC": { "keySha256": "3c36...e188", "ratePerMinute": 120, "dailyIssueCap": 5000,   "certSha256": "d44b...71aa" }
}
```

* `certSha256` (optional, **required in production mode**) pins the bank's mTLS client certificate (SHA-256 of its DER encoding; set it with `add-bank <CODE> --cert=<file>`). The bank's API key is then accepted **only** on a connection presenting that exact certificate, so a stolen API key alone is useless, and one bank's certificate cannot be used with another bank's key.
* `ratePerMinute` (default 60) applies **separately** to `evaluate` and `issue`. One `globalToken()` call uses one of each, so 60 means about 60 new customer lookups per minute per bank.
* `dailyIssueCap` (default 100000) counts tokens **created** (`created=true`) by that bank in the last rolling 24 h. Lookups of existing tokens do not count. This stops a compromised bank from exhausting the token space.
* Banks are loaded **at start-up**: restart the broker after `add-bank` or after editing the file.

### Identifier types (`config/types.json`)

```json
{
  "MOBILE": {
    "pattern": "^9[6-8][0-9]{8}$",
    "message": "Please enter a valid mobile number.",
    "tokenFormat": "mobile"
  }
}
```

* `pattern`: the **whole** value must match. Nothing is trimmed or corrected (`" 9812345678"` is rejected), because silently fixing input would create two different match tokens for the "same" number.
* `tokenFormat`: `mobile` gives `9[6-8]` + 8 digits (about 3×10⁸ possible tokens), and `opaque` gives `TK` + 16 characters from a 32-letter alphabet.
* To add a type (for example `NATIONAL_ID`), add an entry, set `TYPES_FILE` on the broker **and** give the banks the same file (`IdentifierTypes.load(path)`). Never change the normalisation of an existing type: it would change every match token for it.

---

## 10. Key management

The OPRF key `k` is the root of the whole system. **Same key = same match tokens forever. New key = every cross-bank link breaks** (the registry would treat every customer as new).

**Safety net:** the registry is bound to its key's public fingerprint. If the broker is started with any other key (a regenerated file, a wrong OpenBao path, a different `MASTER_KEY` that happens to unwrap another file), it refuses to start with `The OPRF key does not match the key this registry was built with`. A registry created by the Node broker or by an older Java version has no fingerprint yet: it is bound to the key loaded on the first start, with a warning in the log, so check one known customer's token after that first start.

### Option A: `file` provider (development and test)

* `init-key` generates `k` and stores it AES-256-GCM encrypted under `MASTER_KEY` in `KEY_FILE`.
* It **refuses to overwrite** an existing file.
* The broker **refuses to start** if the file is missing. It never creates a key on its own.
* On POSIX systems the file is created `rw-------`. On Windows, protect the folder with ACLs.
* Back up the key file and `MASTER_KEY` **separately**.

### Option B: `openbao` provider (recommended for real use)

1. Generate a key and the command to store it:
   ```bash
   java -jar target/token-broker.jar init-key --print-openbao
   # Run on the OpenBao host (then clear your terminal history):
   #   bao kv put secret/token-broker oprf_private_key_hex=<64 hex>
   ```
2. Run that command on the OpenBao host.
3. Give the broker read-only access with an AppRole (recommended over a long-lived token):
   ```bash
   bao policy write token-broker - <<'EOF'
   path "secret/data/token-broker" { capabilities = ["read"] }
   EOF
   bao auth enable approle                                   # once per OpenBao
   bao write auth/approle/role/token-broker token_policies=token-broker token_ttl=15m secret_id_num_uses=0
   bao read  -field=role_id auth/approle/role/token-broker/role-id          # → BAO_ROLE_ID
   bao write -f -field=secret_id auth/approle/role/token-broker/secret-id   # → store in a 0600 file for BAO_SECRET_ID_FILE
   ```
4. Start the broker with:
   ```bash
   export KEY_PROVIDER=openbao
   export BAO_ADDR=https://bao.internal:8200
   export BAO_CACERT=/etc/token-broker/bao-ca.pem          # if OpenBao uses a private CA
   export BAO_ROLE_ID=<role id>
   export BAO_SECRET_ID_FILE=/etc/token-broker/bao-secret-id
   java -jar target/token-broker.jar
   ```
   Instead of AppRole you can use `BAO_TOKEN_FILE` (for example the token sink of an OpenBao agent) or, for testing only, `BAO_TOKEN`.
   The broker logs in, reads `GET {BAO_ADDR}/v1/{mount}/data/{path}` once at start-up, and the key then lives in memory only.

### Option C: HSM (future)

Implement `KeyProvider` (or a variant of `P256Oprf.Server`) against an HSM that can return the **full point** `k·P`. A standard cloud KMS cannot do this.

### Migrating from the Node broker

Point the Java broker at the same `KEY_FILE` + `MASTER_KEY` (or the same OpenBao secret), the same `BANKS_FILE` and the same `DB_FILE`. Every existing token and every bank API key keep working. Java and Node clients and brokers can be mixed.

---

## 11. How to run it (step by step)

### 11.1 Prerequisites

| Need | Version | Check |
|---|---|---|
| JDK | **21** | `java -version` |
| Maven | not needed: the wrapper (`mvnw` / `mvnw.cmd`) downloads it | |
| Internet on first build | to download dependencies | |
| Optional: `curl`, `sqlite3`, `openssl` | any | for testing and inspection |

### 11.2 Build

**Linux / macOS / Git Bash**

```bash
cd token-broker-java
./mvnw package                    # compiles, runs ALL tests, produces target/token-broker.jar
./mvnw package -DskipTests        # faster, skips tests
```

**Windows PowerShell**

```powershell
cd token-broker-java
.\mvnw.cmd package
.\mvnw.cmd package -DskipTests
```

The output is `target/token-broker.jar` (about 45 MB, self-contained).

### 11.3 Create a master key (file provider only)

`MASTER_KEY` must be 64 hex characters and **must be the same on every start**. Save it somewhere safe; in production it comes from KMS/OpenBao, never from a shell history.

**Bash**

```bash
export MASTER_KEY=$(openssl rand -hex 32)
echo "$MASTER_KEY"     # store it safely (dev only)
```

**PowerShell**

```powershell
$b = New-Object byte[] 32
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
$env:MASTER_KEY = -join ($b | ForEach-Object { $_.ToString('x2') })
$env:MASTER_KEY        # store it safely (dev only)
```

To reuse a saved key in a new terminal, set it again: `export MASTER_KEY=<hex>` or `$env:MASTER_KEY = '<hex>'`.

### 11.4 Create the OPRF key (once, ever)

Run from the directory the broker will run in (relative paths are resolved against it):

```bash
java -jar target/token-broker.jar init-key
# OPRF key created at data/oprf-key.wrapped.json (encrypted under MASTER_KEY). Back up the file and the master key separately.
```

Running it again prints `... already exists; refusing to overwrite the OPRF key.` and exits with code 1. That is the intended safety check.

### 11.5 Register banks

```bash
java -jar target/token-broker.jar add-bank SCB                 # defaults: 60/min, 100000/day
java -jar target/token-broker.jar add-bank NIC 120 5000        # 120/min, 5000 new tokens/day
# Bank SCB saved in config/banks.json (hash only).
# API key for SCB (shown once, give it to the bank over a secure channel): tbk_Ex1V...
```

* Bank codes must match `[A-Z0-9_]{2,20}`.
* **The API key is printed once.** Only its SHA-256 is stored. If it is lost, run `add-bank` again with the same code: this **replaces** the key (the old one stops working after a broker restart).
* Running `add-bank` for an existing code also resets its limits (and certificate pin) to the given or default values.
* Add `--cert=<bank-cert.pem>` to pin the bank's mTLS client certificate (required in production mode, see 11.11).
* Restart the broker afterwards: banks are read at start-up.

### 11.6 Start the broker

```bash
java -jar target/token-broker.jar                 # same as: java -jar target/token-broker.jar broker
```

It listens on `127.0.0.1:8095`. Variants:

```bash
PORT=9000 HOST=0.0.0.0 java -jar target/token-broker.jar          # bash: reachable from other machines
java -jar target/token-broker.jar broker --server.port=9000        # Spring option form
```

```powershell
$env:PORT = '9000'; $env:HOST = '0.0.0.0'; java -jar target\token-broker.jar
```

At start-up it, in order:
1. loads identifier types,
2. loads and unwraps the OPRF key (and **fails** if it is missing or `MASTER_KEY` is wrong),
3. loads banks (and **fails** if `banks.json` is missing) and logs `token broker banks: SCB, NIC`,
4. opens or creates `data/registry.db`,
5. starts Tomcat.

Stop it with `Ctrl+C`.

### 11.7 Check it is working

**Bash / Git Bash**

```bash
curl -s localhost:8095/health
# {"status":"UP","registrySize":0}

KEY=tbk_...   # from add-bank
curl -s -X POST localhost:8095/token/issue \
  -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  -d '{"type":"MOBILE","matchToken":"mt_0123456789abcdef0123456789abcdef"}'
# {"token":"9661654742","created":true}     (run it again: same token, created:false)

curl -s -X POST localhost:8095/token/issue -d '{}'
# 401 envelope: "Missing or invalid credentials."
```

**PowerShell**

```powershell
Invoke-RestMethod http://localhost:8095/health

$key = 'tbk_...'
Invoke-RestMethod -Method Post -Uri http://localhost:8095/token/issue `
  -Headers @{ Authorization = "Bearer $key" } -ContentType 'application/json' `
  -Body '{"type":"MOBILE","matchToken":"mt_0123456789abcdef0123456789abcdef"}'
```

> The `matchToken` above is made up, so this only checks the HTTP side. `/oprf/evaluate` needs a real blinded curve point, which is what `BrokerClient` produces. For a full end-to-end check, use 11.8.

### 11.8 Full end-to-end check with `BrokerClient` (two banks, same mobile)

With the broker running and the jar built:

```bash
# 1. runtime classpath (once)
./mvnw -q dependency:build-classpath -Dmdep.outputFile=cp.txt -Dmdep.includeScope=runtime
```

Create `Demo.java` anywhere:

```java
import com.tokenization.tokenbroker.client.BrokerClient;
import com.tokenization.tokenbroker.error.ApiException;
import com.tokenization.tokenbroker.types.IdentifierTypes;

public class Demo {
    public static void main(String[] a) {
        var types = IdentifierTypes.load(null);
        var scb = new BrokerClient("http://127.0.0.1:8095", "tbk_<SCB key>", types);
        var nic = new BrokerClient("http://127.0.0.1:8095", "tbk_<NIC key>", types);
        System.out.println(scb.globalToken("MOBILE", "9812345678"));
        System.out.println(nic.globalToken("MOBILE", "9812345678"));
        try { scb.globalToken("MOBILE", " 9812345678"); }
        catch (ApiException e) { System.out.println(e.status() + " " + e.toBody()); }
    }
}
```

Run it (Java 21 runs a single source file directly; use `;` as the classpath separator on Windows and `:` on Linux/macOS):

```bash
java -cp "target/classes;$(cat cp.txt)" Demo.java
```

Output from a real run:

```
GlobalToken[token=9692479851, created=true]      <- SCB registers first
GlobalToken[token=9692479851, created=false]     <- NIC gets the SAME token
400 {... apiErrors=[FieldError[field=value, message=Please enter a valid mobile number.]] ...}
```

### 11.9 Run the tests only

```bash
./mvnw test                                   # all tests
./mvnw test -Dtest=BrokerTest                 # one class
./mvnw test -Dtest=BrokerTest#sameMobileAtTwoBanksGetsTheSameToken
```

Tests start real brokers on random ports in temporary folders, so they need no setup and touch nothing in `data/` or `config/`.

### 11.10 Running it as a long-lived service (example)

There is no Dockerfile or service unit in the repository. A systemd unit for the production setup of 11.11 could look like this:

```ini
[Unit]
Description=Token broker
After=network-online.target

[Service]
User=tokenbroker
WorkingDirectory=/opt/token-broker                 # data/ and config/ live here
EnvironmentFile=/etc/token-broker/broker.env       # the variables of 11.11 step 5 (mode 0600, owner tokenbroker)
ExecStart=/usr/bin/java -jar /opt/token-broker/token-broker.jar
Restart=on-failure
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/opt/token-broker/data

[Install]
WantedBy=multi-user.target
```

Run **exactly one** instance: the rate limiter is in memory and SQLite is single-node (see [section 18](#18-production-checklist)).

### 11.11 Production deployment

Production mode (`BROKER_PRODUCTION=true`) makes the broker **refuse to start** unless all of these hold, and it lists every missing item:

* TLS is on (`TLS_ENABLED=true`) and client certificates are required (`TLS_CLIENT_AUTH=need`);
* the key comes from OpenBao (`KEY_PROVIDER=openbao`) over `https://`;
* every bank in `banks.json` has a pinned client certificate (`certSha256`);
* `ALLOW_PLAIN_HTTP` is not set.

**Step 1: certificates.** You need:

| Certificate | Held by | Used for |
|---|---|---|
| Broker server certificate + key (`broker.p12`) | Broker | HTTPS. Its name or IP must match the URL the banks use. |
| Broker CA (`broker-ca.pem`) | Each bank | Banks trust the broker. |
| One client certificate + key per bank (`scb.p12`, `nic.p12`) | That bank only | mTLS: proves which bank is connecting. |
| Bank CA or the bank certificates (`banks-trust.p12`) | Broker | Broker trusts the banks. |

Use your organisation's PKI where possible. For a pilot, the JDK's `keytool` is enough:

```bash
PW=<a strong password>
# broker server certificate (use the real DNS name and IP the banks will use)
keytool -genkeypair -alias broker -keyalg EC -groupname secp256r1 -validity 825 \
  -dname "CN=broker.internal" -ext "SAN=dns:broker.internal,ip:10.0.0.5" \
  -keystore broker.p12 -storetype PKCS12 -storepass "$PW"
keytool -exportcert -rfc -alias broker -keystore broker.p12 -storepass "$PW" -file broker-ca.pem   # give to every bank

# each bank creates its own key pair ON ITS SIDE and sends only the certificate (scb.pem)
keytool -genkeypair -alias scb -keyalg EC -groupname secp256r1 -validity 825 -dname "CN=SCB" \
  -keystore scb.p12 -storetype PKCS12 -storepass "$BANK_PW"
keytool -exportcert -rfc -alias scb -keystore scb.p12 -storepass "$BANK_PW" -file scb.pem

# broker trust store with the bank certificates it receives
keytool -importcert -noprompt -alias scb -file scb.pem -keystore banks-trust.p12 -storetype PKCS12 -storepass "$PW"
keytool -importcert -noprompt -alias nic -file nic.pem -keystore banks-trust.p12 -storetype PKCS12 -storepass "$PW"
```

**Step 2: the OPRF key in OpenBao**, with an AppRole for the broker ([section 10, option B](#option-b-openbao-provider-recommended-for-real-use)).

**Step 3: register banks with their pinned certificates:**

```bash
java -jar token-broker.jar add-bank SCB 60 100000 --cert=scb.pem
java -jar token-broker.jar add-bank NIC 60 100000 --cert=nic.pem
# Bank SCB saved in config/banks.json (hash only), client certificate pinned: 7a1c...
# API key for SCB (shown once, give it to the bank over a secure channel): tbk_...
```

**Step 4: lock down files.** `broker.p12`, `banks-trust.p12`, the AppRole secret-id file and the env file are readable only by the broker's user (`chmod 600`). The `data/` folder is writable only by it.

**Step 5: environment** (for example `/etc/token-broker/broker.env`):

```bash
BROKER_PRODUCTION=true
HOST=10.0.0.5
PORT=8095
TLS_ENABLED=true
TLS_KEYSTORE=/etc/token-broker/broker.p12
TLS_KEYSTORE_PASSWORD=<PW>
TLS_TRUSTSTORE=/etc/token-broker/banks-trust.p12
TLS_TRUSTSTORE_PASSWORD=<PW>
TLS_CLIENT_AUTH=need
KEY_PROVIDER=openbao
BAO_ADDR=https://bao.internal:8200
BAO_CACERT=/etc/token-broker/bao-ca.pem
BAO_ROLE_ID=<role id>
BAO_SECRET_ID_FILE=/etc/token-broker/bao-secret-id
```

**Step 6: start and check the log.** It should show:

```
token broker banks: SCB, NIC
token broker: production mode checks passed (TLS, mTLS, OpenBao, pinned bank certificates)
token broker: new registry bound to OPRF key fingerprint 9edac537598f2f26...
```

Record that fingerprint in your runbook: every later start and every backup must show the same one.

**Step 7: check from a bank host:**

```bash
curl --cert-type P12 --cert scb.p12:"$BANK_PW" --cacert broker-ca.pem https://broker.internal:8095/health
# {"status":"UP","registrySize":0}
curl --cacert broker-ca.pem https://broker.internal:8095/health     # without a client certificate: TLS handshake fails
```

Then run one `globalToken` from each bank's agent (section 12) and confirm both get the same token for a test number.

### 11.12 Backup and restore

```bash
java -jar token-broker.jar backup /backups/token-broker
# Backup written to /backups/token-broker/token-broker-backup-20261204-075923Z (3 tokens).
# The OPRF key is NOT included: back it up separately and never store it next to this backup.
```

* It is safe **while the broker runs**: it takes one consistent SQLite snapshot (`VACUUM INTO`), copies `banks.json`, and writes `manifest.json` with SHA-256 hashes, the token count and the key fingerprint.
* It uses the same `DB_FILE` and `BANKS_FILE` variables as the broker, so run it from the same folder or environment.
* **The OPRF key is deliberately not included.** Back it up separately (OpenBao snapshot, or the key file and `MASTER_KEY` in different places), so one stolen backup never holds both the registry and the key.
* Schedule it (cron, systemd timer or Windows Task Scheduler), copy backups off the host, and prune old ones.

**Restore drill** (do this regularly, not only on the bad day):

```bash
# with the production key configured (KEY_PROVIDER=openbao + BAO_*, or KEY_FILE + MASTER_KEY):
java -jar token-broker.jar verify-backup /backups/token-broker/token-broker-backup-20261204-075923Z
# OK    registry.db hash matches
# OK    banks.json hash matches
# OK    SQLite integrity check: ok
# OK    registry has 3 tokens (manifest: 3)
# OK    configured OPRF key is the key this backup was made with (f27b827e7d66482a...)
# Backup verified.
```

Exit code is `0` only when everything matches, so it can run in a scheduled job.

**Restore:**

1. Stop the broker.
2. Copy `registry.db` from the backup to `DB_FILE`, and **delete** any `registry.db-wal` and `registry.db-shm` next to it.
3. Copy `banks.json` to `BANKS_FILE`.
4. Make sure the original key is configured.
5. Start the broker. The key-binding check confirms the key matches; then check a known customer's token.

Tokens issued after the backup was taken are lost on restore. The banks still hold them, but the broker would issue different ones for those customers. Back up often enough that this window is acceptable (for example hourly), and tell the banks the restore time so they can re-register customers created after it.

---

## 12. Using it from a bank (BrokerClient)

`BrokerClient` is plain Java (JDK `HttpClient` + Jackson + BouncyCastle, no Spring). The tokenization agent either depends on this jar or copies the `oprf`, `client`, `types` and `error` packages.

```java
BrokerClient broker = new BrokerClient("https://broker.internal:8095", System.getenv("BROKER_API_KEY"),
                                       IdentifierTypes.load(null));
BrokerClient.GlobalToken t = broker.globalToken("MOBILE", normalizedMobile);
t.token();    // "9692479851": store in the bank vault with AES-GCM(mobile), send to Central
t.created();  // true if this bank was the first ever to register this customer
```

Timeouts: 5 s to connect and 10 s per request.

**Over mTLS (production):** the bank presents its own certificate and trusts the broker's CA:

```java
SSLContext tls = Tls.mutual(Path.of("/etc/agent/scb.p12"), bankP12Password,   // this bank's certificate + key
                            Path.of("/etc/agent/broker-ca.pem"), null);       // CA of the broker's certificate
BrokerClient broker = new BrokerClient("https://broker.internal:8095", System.getenv("BROKER_API_KEY"),
                                       IdentifierTypes.load(null), tls);
```

`BrokerClient` refuses a plain `http://` URL to any host other than localhost, so the API key can never be sent unencrypted by a configuration mistake.

### Recommended agent flow

```
register(value):
  1. look up the agent's OWN vault by its HMAC match key   ← repeat customers stop here (no broker call)
  2. miss → token = broker.globalToken("MOBILE", value)   (MOBILE only; other types keep the local generator)
  3. store token + AES-GCM(value) in the vault
  4. send token to Central
```

```java
String token = type == PiType.MOBILE
        ? brokerClient.globalToken("MOBILE", type.normalize(value)).token()
        : generator.generate(type);
```

### Handling `ApiException` from `BrokerClient`

| `status()` | Meaning | Agent action |
|---|---|---|
| 400 (field `value` or `type`) | The customer value or type is invalid. Thrown **before any network call**, and the value is never echoed. | Return a validation error to the user. |
| 429 (+ `Retry-After`) | Rate limit or daily cap | Queue and retry after the delay. |
| 503 | Broker unreachable or timed out (or token space exhausted) | **Queue and retry.** Do **not** fall back to a bank-local random token: it would never match across banks. |
| 502 | Integration fault: wrong API key or certificate (401), TLS handshake failure (untrusted certificate), bad request (400), 404, 409, 5xx, or an unreadable or invalid answer from the broker | Alert ops; this is configuration, not customer input. |

Broker 4xx errors other than 429 are mapped to **502** on purpose, so a misconfigured key is never shown to a customer as "invalid mobile number".

---

## 13. Every scenario and what happens

| # | Scenario | Result |
|---|---|---|
| 1 | SCB registers a new mobile | `created=true`; registry row with `issued_by=SCB`. |
| 2 | NIC later registers the same mobile | Same token, `created=false`. Central now sees the same customer at both banks. |
| 3 | SCB registers the same mobile again | If the agent checks its vault first, there is no broker call. Otherwise the same token with `created=false`. |
| 4 | SCB and NIC register the same new mobile at the same instant | One `INSERT` wins and the other re-reads. Both get the same token, exactly one with `created=true`. |
| 5 | The random token clashes with an existing one | Drawn again (up to 50 times), invisibly to the caller. |
| 6 | Value with a space, `+977` prefix, wrong prefix (`95…`), or wrong length | `400` from `BrokerClient` with field `value`, before any network call. Normalise in the agent before calling. |
| 7 | Unknown type (`EMAIL`) | `400`, field `type`, "type must be one of MOBILE". |
| 8 | Broker down, unreachable, or slow (>10 s) | `503` from `BrokerClient`. Queue and retry. |
| 9 | Bank exceeds `ratePerMinute` | `429` with `Retry-After` in seconds. Other banks are unaffected. |
| 10 | Bank creates more than `dailyIssueCap` new tokens in 24 h | `429`, `Retry-After: 3600`. Existing tokens can still be looked up. |
| 11 | Wrong, revoked or missing API key | Broker `401`, which `BrokerClient` reports as `502`. Audit row with an empty bank. |
| 12 | Body over 4 KB | `413`. |
| 13 | Garbage JSON | `400 Malformed JSON request`. |
| 14 | Invalid curve point or identity point in `blinded` | `400`, field `blinded`. |
| 15 | Wrong URL or method (`GET /token/issue`) | `404`, before authentication. |
| 16 | Broker restarts | Same key and same DB, so the same tokens (tested). |
| 17 | Broker starts without a key file | Refuses to start: "OPRF key file not found … Run init-key first". |
| 18 | Wrong `MASTER_KEY` | Refuses to start: "Cannot unwrap the OPRF key … (wrong MASTER_KEY or damaged file)". |
| 19 | `banks.json` missing | Refuses to start: "No banks file at … Create one with add-bank". |
| 20 | **OPRF key lost, regenerated or wrong** | The broker **refuses to start** ("does not match the key this registry was built with") instead of silently issuing new tokens. If the key is truly lost there is no recovery: every number would produce a new match token, so every cross-bank link breaks. **Back up the key.** |
| 21 | `registry.db` lost, key intact | Restore it from the latest `backup` (11.12). Without a backup, the global customer IDs are re-drawn and no longer equal what banks and Central already hold. |
| 21a | Broker started with `HOST=0.0.0.0` and no TLS | Refuses to start ("plain HTTP on 0.0.0.0"), unless `ALLOW_PLAIN_HTTP=true` is set for a local TLS proxy. |
| 21b | `BROKER_PRODUCTION=true` with any missing safeguard | Refuses to start and lists every missing item. |
| 21c | A bank's API key is stolen, but not its certificate's private key | `401`: the key only works on a connection with that bank's pinned certificate. |
| 21d | Bank connects without a client certificate, or with one the broker doesn't trust | TLS handshake fails; `BrokerClient` reports `502` (configuration fault). |
| 21e | Agent configured with `http://` to a remote broker | `BrokerClient` constructor throws; nothing is sent. |
| 22 | Same digits registered under a future second type | No collision, because the type is part of the OPRF input. A `409` exists only as a safety net. |
| 23 | Token space nearly full (`mobile` format, about 3×10⁸) | Collision retries rise, then `503 Could not allocate a unique token`. The daily cap guards against deliberate exhaustion. |
| 24 | Two broker instances on the same SQLite file or behind a load balancer | **Not supported.** Rate limits would be per instance and SQLite is single-node. See [section 18](#18-production-checklist). |
| 25 | A Node broker client talks to the Java broker, or the other way round | Works, because the wire format is identical. |

---

## 14. Security properties and limits

**Guaranteed by design**

* The broker never receives a real value; it sees only `r·P` for a fresh random `r`.
* The broker cannot link two evaluate calls for the same value (different `r` each time).
* Banks never learn `k`.
* Central and anyone holding only `registry.db` cannot reverse anything: global customer IDs are random.
* No PII in responses, errors (`rejectedValue` is never returned) or logs (only exception class names are logged).
* API keys are stored only as SHA-256 hashes and checked in constant time.
* Tokens are never cached (`Cache-Control: no-store`).
* Every call except `/health` is audited without request data.
* With production mode: TLS 1.2/1.3 only, every bank authenticated by **both** its client certificate and its API key (pinned to each other), the key only ever in memory (from OpenBao), and the registry refuses any other key.

**Honest limits: understand these**

* **The key holder could brute-force mobiles.** Mobiles have low entropy (about 3×10⁸ values). Whoever holds `k` (the broker operator, or anyone who steals the key) can compute the match token for every possible mobile and so map `match token → number` for the whole registry. Protect `k` (OpenBao/HSM, never next to the DB, access-controlled) and keep the broker operated **separately from Central**.
* **A bank can query any number** (by design, since it must be able to register any customer). Rate limits are what stop a bank from enumerating: at 60 per minute, all 3×10⁸ mobiles would take years. Keep limits tight and watch the audit table.
* **The broker learns linkage metadata**: which bank first registered a match token (`issued_by`), and, while it runs, that two banks asked for the same match token. It does not learn who the person is.
* Global customer IDs for `MOBILE` **look like real mobile numbers**. Downstream systems must never treat them as dialable.
* `P256Oprf` uses `BigInteger` arithmetic, which is not constant time. This matters mainly on the bank side (which hashes the real value) against an attacker with precise local timing. Review it before production.
* TLS/mTLS is built in but **off by default** for local development. Production mode enforces it.
* `GET /health` needs no authentication and reveals the registry size (the number of distinct customers). Under mTLS only holders of a trusted certificate can reach it at all.

---

## 15. Operations: backup, inspection, monitoring

### Backup

| What | How | Note |
|---|---|---|
| Registry + `banks.json` | `java -jar token-broker.jar backup <dir>` (safe while running; see 11.12) | Never copy only the `.db` file of a running broker: it can miss WAL data. |
| OPRF key | OpenBao snapshot / backup of `secret/token-broker`, or copy `data/oprf-key.wrapped.json` | Store **separately** from the registry backups and from `MASTER_KEY`. |
| `MASTER_KEY` (file provider) | In your secret store | Never in the same place as the key file. |
| Certificates and trust stores | Your PKI / secret store | Needed to rebuild the host. |

Run restore drills with `verify-backup` (11.12), and now and then a full restore into a new folder, checking that a known customer keeps its token.

### Inspecting

```bash
sqlite3 data/registry.db "SELECT COUNT(*) FROM token_registry;"
sqlite3 data/registry.db "SELECT issued_by, COUNT(*) FROM token_registry GROUP BY issued_by;"
# tokens created per bank in the last 24h (what the daily cap counts)
sqlite3 data/registry.db "SELECT issued_by, COUNT(*) FROM token_registry
  WHERE created_at > (strftime('%s','now')*1000 - 86400000) GROUP BY issued_by;"
# recent failures
sqlite3 data/registry.db "SELECT datetime(ts/1000,'unixepoch'), bank, action, status
  FROM audit WHERE status >= 400 ORDER BY id DESC LIMIT 20;"
```

### What to monitor

* `GET /health` returns 200 (use it for liveness).
* Audit rows with `status = 401` (stolen or misconfigured keys), `429` (abuse or capacity) and `5xx`.
* `registrySize` growth against the token space (alert well before it is nearly full).
* The audit table grows forever; archive or prune it on a schedule.

### Rotating a bank's API key or certificate

`add-bank SCB <rate> <cap> --cert=<new or current scb.pem>` (this replaces the key hash and pin) → add the new certificate to the broker trust store if it changed → give the new key to SCB → restart the broker. Restart is required because banks and trust stores are loaded at start-up. Plan certificate renewals before expiry: an expired certificate fails the TLS handshake (`502` at the bank).

### Removing a bank

Delete its entry from `banks.json` and restart. Its existing tokens stay valid for everyone else.

---

## 16. Troubleshooting

| Symptom / message | Cause | Fix |
|---|---|---|
| `MASTER_KEY must be 64 hex characters` | `MASTER_KEY` not set in this shell, or the wrong length | Set it (11.3). In PowerShell use `$env:MASTER_KEY`, not `$MASTER_KEY`. |
| `OPRF key file not found ... Run init-key first` | No key, or the broker was started from a different folder | Run `init-key`, or `cd` to the folder that has `data/`, or set `KEY_FILE`. |
| `Cannot unwrap the OPRF key ... wrong MASTER_KEY or damaged file` | Different `MASTER_KEY` from the one used at `init-key` | Use the original key. **Do not** delete the file and re-init on a live system. |
| `... already exists; refusing to overwrite` | `init-key` run twice | Expected. |
| `No banks file at config/banks.json` | No bank added yet, or the wrong working folder | `add-bank <CODE>`, or set `BANKS_FILE`. |
| `Unknown KEY_PROVIDER` | Typo | Use `file` or `openbao`. |
| `The openbao key provider needs BAO_ADDR and one of ...` | No OpenBao authentication configured | Set `BAO_ROLE_ID` + `BAO_SECRET_ID_FILE`, or `BAO_TOKEN_FILE`. |
| `OpenBao returned 403` / `AppRole login returned 400` | OpenBao policy, role id or secret id | Check the policy on `<mount>/data/<path>` and the AppRole credentials. |
| `OpenBao is unreachable ... PKIX path building failed` | OpenBao's certificate is from a private CA | Set `BAO_CACERT` to that CA's PEM file. |
| `The OPRF key does not match the key this registry was built with` | A different key than the one the registry was created with | Restore the original key. **Never** delete `broker_meta` to get past this: every cross-bank link would break. |
| `Refusing to start: plain HTTP on 0.0.0.0` | Bound to a network interface without TLS | Enable TLS (11.11), or `ALLOW_PLAIN_HTTP=true` only behind a local TLS proxy. |
| `Refusing to start in production mode: ...` | A safeguard is missing | Fix each listed item (11.11). |
| `certSha256 must be the SHA-256 fingerprint ...` | Malformed pin in `banks.json` | Re-run `add-bank <CODE> --cert=<file>`. |
| `Broker URL must be https://` (in the bank agent) | `http://` URL to a remote broker | Use `https://` and an `SSLContext` (section 12). |
| Bank gets `502 TLS handshake with the token broker failed` | Bank certificate not in the broker trust store, expired, or the bank doesn't trust the broker's CA | Check both trust stores and certificate dates. |
| Bank gets `502 ... answered 401` over mTLS | API key and certificate don't belong to the same bank (pin mismatch) | Re-run `add-bank` with the right `--cert`, restart. |
| `Port 8095 was already in use` | Another broker is running | Stop it or set `PORT`. |
| Other machines cannot connect | Default `HOST=127.0.0.1` | Set `HOST` to the server's interface **and** enable TLS (11.11). |
| `401` with a key that just worked | `add-bank` replaced the key, or the broker was restarted with another `banks.json` | Re-issue the key and restart. |
| New bank gets `401` | The broker was not restarted after `add-bank` | Restart. |
| Client always gets `502` | Wrong API key, wrong URL path, or a type mismatch between bank and broker | Check the broker audit row for the status it returned. |
| Client gets `503` | Broker down or slow, or firewall | Check `/health`, the network and the broker logs. |
| `Unknown command "..."` | Bad first argument | Use `broker`, `init-key` or `add-bank`. |
| Build fails: `release version 21 not supported` | Older JDK | Install JDK 21 and set `JAVA_HOME`. |

---

## 17. Tests

`./mvnw test` runs them all. For manual, step-by-step testing (curl, mTLS, OpenBao, backup and restore) see [TESTING_GUIDE.md](TESTING_GUIDE.md). The automated tests cover:

| Class | What is proven |
|---|---|
| `P256OprfTest` | Hash-to-curve matches the **RFC 9380** vectors; the OPRF matches the **RFC 9497** vectors; the output does not depend on the blind; malformed requests and keys are rejected; match token = first 128 bits. |
| `BrokerTest` | Same mobile at two banks gives the same token; stable across restart; concurrent issues give one token; 401 for missing, wrong or unknown keys; validation envelope never echoes values; client rejects bad mobiles before any network call; 429 + `Retry-After` per bank; daily cap; unreachable gives 503; wrong key gives 502; registry holds no real value; `/health` needs no auth; every call is audited without data. |
| `TokenRegistryTest` | Token collision draws again; match token of another type gives 409; rate limiter window slides. |
| `KeyProviderTest` | File provider never silently creates a key; wrong master key fails; master key must be 256-bit hex; OpenBao KV v2 read with the token header; OpenBao failures are loud; provider factory. |
| `ProductionReadinessTest` | Broker refuses a different key than the registry's, and works again with the original; plain HTTP on a network interface refused; client refuses `http://` to a remote host; production mode lists every missing safeguard; **full production start** (TLS, mTLS, https OpenBao with private CA and AppRole) with the same token across banks, a stolen API key on another bank's certificate rejected, missing or untrusted certificates rejected as `502`; `add-bank --cert` pins; backup while running, verify, wrong key detected, tampering detected, and a restore that gives the same tokens. |

---

## 18. Production checklist

Built in and enforced by `BROKER_PRODUCTION=true` (you still have to do the setup in 11.11):

* [x] **TLS and mTLS per bank**, with each bank's certificate pinned to its API key.
* [x] **Key from OpenBao** over https (AppRole or token file, private CA supported); the dev key file is refused.
* [x] **No plain HTTP on a network interface** by accident (also outside production mode).
* [x] **Wrong-key protection**: the registry is bound to its key's fingerprint.
* [x] **Backup and verify commands**, safe on a running broker.
* [x] **Version control** (git).

Still to do before go-live:

* [ ] Create the certificates, OpenBao policy and AppRole, and run 11.11 end to end on the target host.
* [ ] Schedule `backup`, copy backups off the host, schedule `verify-backup`, and back up the OpenBao secret separately. Do one full restore drill.
* [ ] **Never regenerate the key** on a live system; make this a documented operational rule.
* [ ] **Bank side**: `BrokerClient` over mTLS in each agent, a retry queue for `503`/`429`, the one-time backfill of existing customers, and matching in Central.
* [ ] **Governance**: who runs the broker and holds the key (separate from Central), and the legal basis for cross-bank matching.
* [ ] **Independent security review** of `P256Oprf`, including the non-constant-time hash-to-curve (bank side).
* [ ] Bind to a private interface (`HOST`) and firewall it to the bank agents only.
* [ ] Tight `ratePerMinute` and `dailyIssueCap` per bank.

Should have for the pilot or soon after:

* [ ] Monitoring and alerting on `/health`, 401/429/5xx audit rates, certificate expiry, and token-space usage.
* [ ] Audit table retention policy.

Before rolling out to all banks:

* [ ] **High availability**: for more than one replica, replace the SQLite `DataSource` in `BrokerConfig` with PostgreSQL (change `AUTOINCREMENT` in the audit table to an identity column) and move `RateLimiter` to a shared store such as Redis.

---

## 19. FAQ

**Does the broker ever see a mobile number?**
No. It sees only random-looking curve points (`r·P`) and match tokens.

**Can Central find out the number from the token?**
No. The global customer ID is random, and its only link to the number is through the registry and the broker's key, neither of which Central has.

**Why do banks call `/oprf/evaluate` and then `/token/issue` separately?**
The broker can compute only on blinded data. The bank must unblind locally to get the match token, and only then can the broker look it up.

**Why does the same bank get a different `blinded` value each time for the same number?**
A fresh random `r` is used every time, so the broker cannot tell repeat queries apart. The final match token is still identical.

**What does `created: true` mean for my bank?**
Your bank was the first ever to register this customer. `false` means the customer already exists, possibly at another bank. Treat it as informational; don't expose it to end users.

**Can I add national IDs, emails, and so on?**
Yes: add a type to `types.json` (with `tokenFormat: "opaque"` for non-mobile shapes) and share the same file with the banks. Decide on normalisation up front and never change it later.

**Can I run two brokers for availability?**
Not as-is. See the HA item in [section 18](#18-production-checklist).

**What if I lose the API key printed by `add-bank`?**
Run `add-bank <CODE>` again for a new key, and restart the broker. Nothing else changes.

**Is it compatible with the Node broker?**
Yes: same API, wire format, key file format, `banks.json`, `types.json` and database schema. You can switch implementations without changing any token.
