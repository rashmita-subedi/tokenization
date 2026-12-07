# tokenization-agent

Bank-side **tokenization agent** that sits in front of the unchanged `foneloan-customer-be` (the central module).
Real PI, keys and the vault stay at the bank; central only ever sees tokens.

```
Client module â”€â”€(1) real PIâ”€â”€â–¶ Tokenization agent â”€â”€(3) tokens only (mTLS)â”€â”€â–¶ foneloan-customer-be (central)
 (bank app)                     â”‚  validate PI                                   business logic on tokens
                                â”‚  tokenize (AES-256-GCM + HMAC match key)
                                â”œâ”€(2) storeâ”€â”€â–¶ Bank vault (pi_vault table)
                                â”œâ”€ key â”€â”€â”€â”€â”€â”€â–¶ Key store (local file / OpenBao)
                                â””â”€(5/6) /agent/reveal {token, purpose} â”€â”€ policy + audit â”€â”€â–¶ bank-side services
```

## How it works

1. The client module calls the agent on **the same paths** it used for central (`POST /v4/customer/registration`, `/v4/dashboard/detail`, ...). Everything under `/v*/**` is proxied.
2. The agent finds PI fields in the JSON body at any depth (`agent.pi-fields` in `application.yml`) and **validates the real values**. Mobile uses a per-bank regex, plus account and email formats. An invalid request gets a `400` in the same `ServerResponse` shape and never reaches central.
3. Each PI value becomes a **stable random token**. The same mobile number always maps to the same token (looked up through the HMAC-SHA256 match key), so central can keep using it as the customer identifier.
4. Token formats are chosen so central's existing `@Pattern` / `@ValidMobileNumber` checks still pass:

   | Type    | Example token                    |
   |---------|----------------------------------|
   | MOBILE  | `9741029384` (matches `^9[6-8]\d{8}$`) |
   | ACCOUNT | `TK8F3K2Q9ZL0M1XA`               |
   | NAME    | `TKNQWERTYUIO`                   |
   | EMAIL   | `tk3k9x...@token.invalid`        |
   | TEXT    | `TKT-9F2K...`                    |

5. Central's JSON response comes back through the agent. Tokens in it are **revealed** before it returns to the on-prem client (`agent.reveal.on-responses`).

## Run

```bash
./mvnw spring-boot:run            # agent on :8091, central expected on :8081
./mvnw test                       # end-to-end test with a fake central
```

Point the bank client / mobile app at `http://<agent-host>:8091` instead of central.

For step-by-step manual testing from the terminal (validation, tokens at central, reveal, vault), see [TESTING.md](TESTING.md).

## Bank-internal API (do not expose to central)

| Endpoint | Purpose |
|---|---|
| `POST /agent/tokenize` `{type, value, bankCode}` | tokenize one value |
| `POST /agent/reveal` `{token, purpose}` + header `X-Actor` | reveal for OTP/SMS, support, reporting; purpose must be in `agent.reveal.allowed-purposes` |
| `POST /agent/admin/rotate/{type}` | new AES key version, re-encrypts vault rows |

Every tokenize/reveal is written to `audit_log`, which holds tokens only, never real values.

## Production checklist

- **Keys**: set `agent.keys.provider: openbao` and seed the secret (see `OpenBaoKeyProvider`). The local key file is for dev only.
- **Vault DB**: switch `spring.datasource` from H2 to the bank's database.
- **mTLS to central**: configure `spring.ssl.bundle` and set `agent.central.ssl-bundle`.
- **Lock down `/agent/**`** to the bank network (firewall or an auth filter).

## Integration notes (things central still needs; no code change, but configuration/ops)

- **PKI envelope**: central's `PKIAccessFilter` expects an encrypted envelope unless `pki-enabled=N`. The agent must see plaintext JSON to tokenize, so either:
  - run central with `pki-enabled: N` behind mTLS, or
  - add PKI decrypt/re-encrypt in the agent (clientâ†’agent and agentâ†’central).
- **Existing customers**: central's DB already holds real mobile and account numbers. Run a one-time migration that tokenizes those columns through `/agent/tokenize`; otherwise existing customers will appear as new customers.
- **Outbound calls from central that need real PI** (SMS/OTP, CBS account calls) will now carry tokens. Route them through a bank-side service that calls `/agent/reveal` with purpose `OTP`/`SMS`/`CBS_POSTING`. You can do this by changing the SMS/CBS base URL in central's config to point at a small bank-side relay.
