# FoneLoan PI Tokenization: Whole-System Architecture

How the four services in this folder, plus Central, fit together; a data-flow diagram (DFD); one end-to-end sequence diagram; and an honest production-readiness verdict.

> Diagrams are Mermaid. They render on GitHub, GitLab, VS Code (Markdown preview with Mermaid support) and in most wikis.
> **Solid arrows are built and verified. Dashed arrows are outside this folder (Central's side) and still to be built.**
>
> How to deploy it: [PRODUCTION.md](PRODUCTION.md).

---

## 1. Production readiness: the short answer

**The four services in this folder are production-ready as one system.** All of them run with their production checks on in `e2e/run-e2e.sh`: TLS and client certificates on every connection, keys in OpenBao, the vaults on PostgreSQL, and two banks. In that run, the same person registered at two banks reaches Central as one token, and Central never receives the number.

**Go-live still needs work outside this folder:** Central's changes (item 5) and the organisational items (item 8).

| # | Blocker (December 2026) | Status | How it was fixed / what is left |
|---|---|---|---|
| 1 | Agent → broker integration | **Fixed** | A new mobile number gets the broker's global token through the blinded exchange (`broker/BrokerGateway`). A known one comes from the vault, without calling the broker. If the broker is down, a new customer gets `503` and nothing is sent to Central. |
| 2 | Agent → bank-vault integration | **Fixed** | `agent.vault.mode=remote` stores, looks up and reveals through `foneloan-bank-vault` (`store/RemoteVaultStore`). The `prod` profile requires it; the agent then holds no PI and no keys. |
| 3 | `/agent/**` had no authentication | **Fixed** | API keys with roles (TOKENIZE, REVEAL, ADMIN). A reveal requires `X-Actor`, and the audit records the client and the actor. Production refuses the published development keys. |
| 4 | No inbound TLS on the agent | **Fixed** | TLS with client certificates on the agent, vault and validation proxy. https is required to the vault, the broker and Central; plain http is refused unless it stays on the machine. |
| 5 | Central integration | **Open (Central's code)** | PKI envelope, migrating existing real PI to tokens, applying backfill mappings, and an SMS/OTP relay per bank. Checklist in PRODUCTION.md §7. |
| 6 | Backfill of bank-local tokens | **Fixed** | `tokenization-agent.jar backfill` moves stored mobiles to global tokens (vault `POST /v1/admin/retoken`) and writes the `old,new` mapping for Central. It can be re-run safely and resolves token collisions. Each move is also in the vault's audit chain. |
| 7 | pi-validation forwarded real PI to Central | **Fixed** | `UPSTREAM=AGENT` puts it in front of the agent. In production, `UPSTREAM=CENTRAL` is refused unless explicitly allowed. |
| 8 | Governance and review | **Open (organisation)** | Who operates the broker and holds its key (not Central); the legal basis for cross-bank matching; an independent review of the OPRF code. |

Also fixed while verifying: the bank vault could not start with OpenBao at all. Its key provider had two constructors and Spring could not choose, so its `prod` profile never worked. The vault can now also trust a private OpenBao CA, read its token from a file, and create its own keys (`init-keys`).

---

## 2. Components

| Service | Folder | Runs at | Port | Holds | Sees real PI? |
|---|---|---|---|---|---|
| **Tokenization agent** | `foneloan-tokenization-agent` | Each bank | 8091 | nothing in production (the embedded vault is for development) | **Yes**, its own customers, in memory |
| **Bank vault** | `foneloan-bank-vault` | Each bank | 8093 | `pi_vault` (AES-256-GCM ciphertext + HMAC match key), hash-chained `audit_log`; keys in the bank's OpenBao | **Yes**, its own customers |
| **Token broker** | `foneloan-token-broker-java` | Neutral zone (one for all banks) | 8095 | OPRF key `k` (from its own OpenBao), `registry.db` (match token → global token) | **No** (only blinded points) |
| **PI validation proxy** (optional) | `foneloan-pi-validation` | Each bank, in front of the agent | 8092 | nothing | **Yes**, and forwards it to the agent unchanged |
| **Central** | `foneloan-customer-be` (not in this folder) | FoneLoan | 8081 | business data keyed by tokens | **No** (in the tokenized design) |
| SMS/OTP relay | *to build, per bank's SMS gateway* | Each bank | | nothing | Yes, briefly, to send the message (via the agent's `/agent/reveal`) |

---

## 3. Data-flow diagram (DFD, level 1)

Processes are rounded, data stores are cylinders, external entities are rectangles, and each grey box is a trust boundary. NIC (and every other bank) has an identical copy of the SCB box.

```mermaid
flowchart LR
    subgraph SCB["Trust boundary: Bank SCB network  (every bank has an identical copy)"]
        direction TB
        CLIENT["Bank client module / app backend<br/>(external entity)"]
        AGENT(["P1 Tokenization agent :8091<br/>validate · tokenize · reveal responses"])
        VAULT(["P2 Bank vault :8093<br/>lookup · store · reveal · purge"])
        RELAY(["P3 SMS / OTP relay<br/>(to build)"])
        VDB[("D1 pi_vault + audit_log<br/>PostgreSQL")]
        BAO1[("D2 Bank OpenBao<br/>AES + HMAC keys per PI type")]
        GW["SMS gateway / CBS<br/>(external entity)"]
    end

    subgraph NEUTRAL["Trust boundary: Neutral broker zone  (not operated by Central)"]
        direction TB
        BROKER(["P4 Token broker :8095<br/>OPRF evaluate · token issue"])
        REG[("D3 registry.db<br/>match token → global token · audit")]
        BAO2[("D4 Broker OpenBao<br/>OPRF key k")]
    end

    subgraph CENTRAL["Trust boundary: FoneLoan Central"]
        direction TB
        CBE(["P5 Central (foneloan-customer-be) :8081<br/>business logic and cross-bank matching on tokens"])
        CDB[("D5 Central DB<br/>tokens only")]
    end

    CLIENT -->|"1 request with REAL PI  (mTLS)"| AGENT
    AGENT -->|"2 lookup / store real value (+ global token)  (mTLS + API key)"| VAULT
    VAULT -->|"3 bank token or 404"| AGENT
    VAULT <-->|"ciphertext + HMAC match key"| VDB
    BAO1 -->|"keys, memory only"| VAULT

    AGENT -->|"4 blinded point, then match token  (mTLS + API key)"| BROKER
    BROKER -->|"5 evaluation, then GLOBAL token"| AGENT
    BROKER <-->|"match token ↔ global token"| REG
    BAO2 -->|"k, memory only"| BROKER

    AGENT -->|"6 same request, TOKENS only  (TLS)"| CBE
    CBE <-->|"tokens"| CDB
    CBE -->|"7 response with tokens"| AGENT
    AGENT -->|"8 reveal batch, purpose CLIENT_RESPONSE"| VAULT
    AGENT -->|"9 response with REAL PI"| CLIENT

    CBE -.->|"10 send SMS / OTP to TOKEN"| RELAY
    RELAY -.->|"11 reveal, purpose SMS_NOTIFICATION"| VAULT
    RELAY -.->|"12 real mobile + message"| GW
```

**What crosses each trust boundary**

| Boundary crossing | Flows | Contains real PI? |
|---|---|---|
| Bank → Neutral broker | 4, 5 | **No.** A randomly blinded curve point, a match token, a global token. |
| Bank → Central | 6, 10 (back) | **No.** Tokens only. |
| Central → Bank | 7, 10 | **No.** Tokens only. |
| Inside the bank | 1, 2, 3, 8, 9, 11, 12 | Yes, never leaves the bank. |

**As built:** flows 1 to 9 exist and are verified end to end in production mode by `e2e/run-e2e.sh`. Flows 10 to 12 (Central asking a bank to send an SMS) need a small bank-side relay in front of each bank's SMS gateway, which calls the agent's authenticated `POST /agent/reveal`; see PRODUCTION.md §7.

**Data stores**

| Store | Contents | Can it reveal a mobile number on its own? |
|---|---|---|
| D1 `pi_vault` | token, AES-GCM ciphertext, HMAC match key, key version, retention; audit with hash chain | No, needs D2 |
| D2 Bank OpenBao | per-type AES and HMAC keys | No, needs D1 |
| D3 `registry.db` | match token → global token, issuing bank, audit | No. Even with D4, only by brute-forcing all ~3×10⁸ mobiles, so keep D3 and D4 apart. |
| D4 Broker OpenBao | OPRF key `k` | Not alone |
| D5 Central DB | business data with tokens | No |

---

## 4. End-to-end sequence (target design)

One diagram, five scenarios: (A) new customer at SCB, (B) same person at NIC, (C) repeat request, (D) Central sends an OTP, (E) broker unavailable.

```mermaid
sequenceDiagram
    autonumber
    box rgb(232,241,252) Bank SCB network
        participant C as Client module
        participant A as Tokenization agent
        participant V as Bank vault
        participant R as SMS relay (to build)
        participant G as SMS gateway
    end
    box rgb(240,240,240) Neutral zone
        participant B as Token broker
    end
    box rgb(253,241,228) FoneLoan Central
        participant CE as Central (customer-be)
    end
    box rgb(232,247,236) Bank NIC network
        participant N as NIC agent + vault
    end

    rect rgba(66,133,244,0.08)
        Note over C,CE: A. New customer registers at SCB
        C->>A: POST /v4/customer/registration {mobileNumber 9812345678, ...}
        A->>A: validate with SCB mobile regex, normalize
        A->>V: POST /v1/lookup {MOBILE, 9812345678}
        V-->>A: 404 NOT_STORED
        A->>A: P = HashToCurve("MOBILE" 0x1F value), random r, blinded = r·P
        A->>B: POST /oprf/evaluate {blinded}  (mTLS + SCB API key)
        B-->>A: {evaluation = k·r·P}
        A->>A: unblind to k·P, match token mt_bac4…
        A->>B: POST /token/issue {matchToken}
        B->>B: registry: first time seen, draw random token
        B-->>A: {token 9692479851, created true}
        A->>V: POST /v1/tokens {MOBILE, 9812345678, token 9692479851}
        V->>V: AES-GCM encrypt, HMAC match key, audit row
        V-->>A: 201 {token 9692479851}
        A->>CE: POST /v4/customer/registration {mobileNumber 9692479851}  (mTLS)
        CE->>CE: store customer under token
        CE-->>A: 200 {..., customerNumber 9692479851}
        A->>V: POST /v1/reveal/batch {[9692479851], LOAN_PROCESSING}
        V-->>A: 9692479851 = 9812345678
        A-->>C: 200 {..., customerNumber 9812345678}
    end

    rect rgba(52,168,83,0.08)
        Note over B,N: B. The same person registers at NIC
        N->>N: validate, vault lookup misses, blind with NIC's own random r
        N->>B: evaluate + issue  (mTLS + NIC API key)
        B-->>N: {token 9692479851, created false}
        N->>N: store token + NIC's own ciphertext
        N->>CE: POST /v4/customer/registration {mobileNumber 9692479851}
        CE->>CE: token already known from SCB, so cross-bank match
        Note over CE: Central knows this is one person at two banks<br/>but never learns the number
    end

    rect rgba(251,188,4,0.10)
        Note over C,CE: C. Any later request for the same customer at SCB
        C->>A: request with 9812345678
        A->>V: POST /v1/lookup
        V-->>A: 9692479851  (no broker call)
        A->>CE: request with 9692479851
    end

    rect rgba(171,71,188,0.08)
        Note over R,CE: D. Central needs to send an OTP
        CE->>R: send OTP to 9692479851
        R->>V: POST /v1/reveal {9692479851, SMS_NOTIFICATION}
        V->>V: check purpose, client and per-token limit, audit
        V-->>R: 9812345678
        R->>G: SMS to 9812345678
    end

    rect rgba(234,67,53,0.08)
        Note over C,B: E. Broker unavailable during a new registration
        C->>A: registration with a new mobile
        A->>V: lookup misses
        A->>B: POST /oprf/evaluate
        B--xA: timeout or 503
        A-->>C: 503, retry later. The registration is NOT sent to Central and NO bank-local token is made.
    end
```

---

## 5. Who can learn what

| Party | Real mobile | Which bank(s) a customer uses | Notes |
|---|---|---|---|
| Bank SCB | Its own customers | Only its own | Cannot query other banks' vaults. |
| Token broker operator | No | Which bank first registered a match token, and when banks re-ask | Holds `k`. With `k` and the registry it could brute-force mobiles, so it must be separate from Central. |
| Central | No | Yes, that is the purpose | Sees tokens only. |
| Network attacker | No | No | Everything between zones is mTLS. |

---

## 6. Where `foneloan-pi-validation` fits

It is a **validation-only** proxy: it checks PI in requests and forwards valid ones **byte for byte, with the real PI**. It does not tokenize.

* It is **optional**: the agent validates PI with the same rules before tokenizing.
* If a bank wants it, it sits **in front of that bank's agent**: client → pi-validation → agent → Central. Configure `UPSTREAM=AGENT` with the agent's URL as its base URL.
* In production it refuses to start with `UPSTREAM` unset, or with `UPSTREAM=CENTRAL`, unless `ALLOW_REAL_PI_TO_CENTRAL=true` is set on purpose (a deployment where Central may see real PI).
* The agent itself now also covers the leaks pi-validation was built to stop:
  * PI in query strings is validated and tokenized.
  * Numbers and arrays under PI field names are tokenized.
  * Non-JSON bodies are refused with 415, except on paths listed in `agent.non-json-paths`.
  * Bodies are size-limited.
  * Validation errors never echo the value.
  * Redirects are not followed.

---

## 7. Build status

| Step | Change | Service | Status |
|---|---|---|---|
| 1 | Authenticate `/agent/**`: API keys with roles, `X-Actor` on reveal | agent | **Done** |
| 2 | TLS inbound with client certificates; https and mTLS to the vault and broker; https to Central | agent, vault, validation | **Done** |
| 3 | Remote vault mode: `/v1/lookup`, `/v1/tokens` (with `token`), `/v1/reveal/batch` | agent | **Done** |
| 4 | On a lookup miss for MOBILE, get the broker's global token; on 429 or 503, answer 503 and send nothing to Central | agent | **Done** |
| 5 | Backfill: `backfill --out=mapping.csv`, vault `POST /v1/admin/retoken` and `GET /v1/admin/tokens/{type}` | agent, vault | **Done** (Central applies the file) |
| 6 | Agent closes the remaining leak paths: PI in query strings, numbers and arrays, non-JSON bodies | agent | **Done** |
| 7 | Production guards that refuse unsafe configuration, and an end-to-end test of the production setup (`e2e/run-e2e.sh`) | all | **Done** |
| 8 | SMS/OTP/CBS reveal relay; point Central's SMS and CBS base URLs at it | new, bank side | Open |
| 9 | Central: PKI envelope decision; migrate existing real PI to tokens; apply backfill mapping files | Central | Open |
| 10 | Deploy the broker per SERVICE_GUIDE §11.11; legal sign-off; crypto review | ops / org | Open |
