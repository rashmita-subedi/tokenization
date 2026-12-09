# PI Tokenization: Whole-System Architecture

How the four services in this folder, plus Central, fit together; a data-flow diagram (DFD); one end-to-end sequence diagram; and an honest production-readiness verdict.

> Diagrams are Mermaid. They render on GitHub, GitLab, VS Code (Markdown preview with Mermaid support) and in most wikis.
> **All arrows shown are built and verified.** SMS/OTP delivery is handled by each bank's existing production SMS system and is not part of this design.
>
> How to deploy it: [PRODUCTION.md](PRODUCTION.md).

---

## 1. Production readiness: the short answer

**The four services in this folder are production-ready as one system.** All of them run with their production checks on in `e2e/run-e2e.sh`: TLS and client certificates on every connection, keys in OpenBao, the vaults on PostgreSQL, and two banks. In that run, the same person registered at two banks reaches Central as one token, and Central never receives the number.

**Go-live still needs work outside this folder:** Central's changes (item 5) and the organisational items (item 8).

| # | Blocker (December 2026) | Status | How it was fixed / what is left |
|---|---|---|---|
| 1 | Agent → broker integration | **Fixed** | A new mobile number gets the broker's global customer ID through the blinded exchange (`broker/BrokerGateway`). A known one comes from the vault, without calling the broker. If the broker is down, a new customer gets `503` and nothing is sent to Central. |
| 2 | Agent → bank-vault integration | **Fixed** | `agent.vault.mode=remote` stores, looks up and reveals through `bank-vault` (`store/RemoteVaultStore`). The `prod` profile requires it; the agent then holds no PI and no keys. |
| 3 | `/agent/**` had no authentication | **Fixed** | API keys with roles (TOKENIZE, REVEAL, ADMIN). A reveal requires `X-Actor`, and the audit records the client and the actor. Production refuses the published development keys. |
| 4 | No inbound TLS on the agent | **Fixed** | TLS with client certificates on the agent, vault and validation proxy. https is required to the vault, the broker and Central; plain http is refused unless it stays on the machine. |
| 5 | Central integration | **Open (Central's code)** | PKI envelope, migrating existing real PI to tokens, applying backfill mappings. Checklist in PRODUCTION.md §7. |
| 6 | Backfill of customers stored before matching | **Fixed** | `tokenization-agent.jar backfill` gives stored mobiles their global customer ID (vault `POST /v1/tokens` with `globalId`; bank tokens stay) and writes `bank_token,global_customer_id` for Central's `globalCustomerId` column. It can be re-run safely and resolves token collisions. Each move is also in the vault's audit chain. |
| 7 | pi-validation forwarded real PI to Central | **Fixed** | `UPSTREAM=AGENT` puts it in front of the agent. In production, `UPSTREAM=CENTRAL` is refused unless explicitly allowed. |
| 8 | Governance and review | **Open (organisation)** | The banks' governance charter (Central runs no share service; the threshold t); the legal basis for cross-bank matching; an independent review of the OPRF, threshold and DKG code. |

Also fixed while verifying: the bank vault could not start with OpenBao at all. Its key provider had two constructors and Spring could not choose, so its `prod` profile never worked. The vault can now also trust a private OpenBao CA, read its token from a file, and create its own keys (`init-keys`).

---

## 2. Components

| Service | Folder | Runs at | Port | Holds | Sees real PI? |
|---|---|---|---|---|---|
| **Tokenization agent** | `tokenization-agent` | Each bank | 8091 | nothing in production (the embedded vault is for development) | **Yes**, its own customers, in memory |
| **Bank vault** | `bank-vault` | Each bank | 8093 | `pi_vault` (AES-256-GCM ciphertext + HMAC match key), hash-chained `audit_log`; keys in the bank's OpenBao | **Yes**, its own customers |
| **Token broker**, single mode | `token-broker-java` | Neutral zone (one for all banks) | 8095 | OPRF key `k` (from its own OpenBao), `registry.db` (match token → global customer ID) | **No** (only blinded points) |
| **Token registry** (threshold mode, the production design) | `token-broker-java`, `BROKER_MODE=registry` | Central (separate segment) | 8095 | `registry.db` only, **no key** | **No** (only match tokens) |
| **Share service** (threshold mode) | `token-broker-java`, `BROKER_MODE=share` | Each bank, one each | 8096 | this bank's key share `k_i` (bank's OpenBao), an audit log | **No** (only blinded points) |
| **PI validation proxy** (optional) | `pi-validation` | Each bank, in front of the agent | 8092 | nothing | **Yes**, and forwards it to the agent unchanged |
| **Central** | `customer-be` (not in this folder) | Platform | 8081 | business data keyed by tokens | **No** (in the tokenized design) |

### 2a. Production design: threshold mode, registry at Central, key shares at the banks

The diagrams below show the single neutral broker, which is simpler to read. **The production design splits it in two**:

```
SCB agent ──B (blinded)──► SCB share service (k₁) ┐
          ──B──────────────► NIC share service (k₂) ├─ any t of n answer k_i·B + a proof; the agent checks each proof
          ──B──────────────► B3  share service (k₃) ┘   and combines t answers into k·B, then unblinds → match token
SCB agent ──match token──► token registry at Central (NO key) ──► random global customer ID
SCB agent ──tokens only──► Central customer-be
```

* **The key is generated by the banks with a distributed key generation** (`token-broker.jar dkg`, after Gennaro,
  Jarecki, Krawczyk and Rabin). Each bank only ever holds its own share; the whole key k is never computed, anywhere.
* **Central hosts the registry, which holds no key.** It can see that two banks sent the same match token (that's the
  cross-bank match), but it can't compute a match token for any guess, so it can't brute-force numbers.
* **Enforced in code:**
  - the registry loads no key and refuses `/oprf/evaluate`;
  - the share services accept only the banks' pinned agent certificates;
  - in production a bank's agent refuses to start without the share directory, unless `BROKER_ALLOW_SINGLE=true` is
    set for a neutral operator. So it can't silently send blinded points to one broker that holds the whole key;
  - the agent refuses a share service on the same host as the registry.
* Design, papers and review questions: [THRESHOLD_OPRF_DESIGN.md](THRESHOLD_OPRF_DESIGN.md). Go-live checklist per party:
  [PRODUCTION_ROLLOUT.md](PRODUCTION_ROLLOUT.md). Test: `e2e/run-e2e.sh --threshold` and [e2e/THRESHOLD_TESTING.md](e2e/THRESHOLD_TESTING.md).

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
        VDB[("D1 pi_vault + audit_log<br/>PostgreSQL")]
        BAO1[("D2 Bank OpenBao<br/>AES + HMAC keys per PI type")]
    end

    subgraph NEUTRAL["Trust boundary: Neutral broker zone  (not operated by Central)"]
        direction TB
        BROKER(["P4 Token broker :8095<br/>OPRF evaluate · token issue"])
        REG[("D3 registry.db<br/>match token → global customer ID · audit")]
        BAO2[("D4 Broker OpenBao<br/>OPRF key k")]
    end

    subgraph CENTRAL["Trust boundary: Central"]
        direction TB
        CBE(["P5 Central (customer-be) :8081<br/>business logic and cross-bank matching on tokens"])
        CDB[("D5 Central DB<br/>tokens only")]
    end

    CLIENT -->|"1 request with REAL PI  (mTLS)"| AGENT
    AGENT -->|"2 lookup / store real value (+ global customer ID)  (mTLS + API key)"| VAULT
    VAULT -->|"3 bank token or 404"| AGENT
    VAULT <-->|"ciphertext + HMAC match key"| VDB
    BAO1 -->|"keys, memory only"| VAULT

    AGENT -->|"4 blinded point, then match token  (mTLS + API key)"| BROKER
    BROKER -->|"5 evaluation, then GLOBAL customer ID"| AGENT
    BROKER <-->|"match token ↔ global customer ID"| REG
    BAO2 -->|"k, memory only"| BROKER

    AGENT -->|"6 same request, TOKENS only  (TLS)"| CBE
    CBE <-->|"tokens"| CDB
    CBE -->|"7 response with tokens"| AGENT
    AGENT -->|"8 reveal batch, purpose CLIENT_RESPONSE"| VAULT
    AGENT -->|"9 response with REAL PI"| CLIENT
```

**What crosses each trust boundary**

| Boundary crossing | Flows | Contains real PI? |
|---|---|---|
| Bank → Neutral broker | 4, 5 | **No.** A randomly blinded curve point, a match token, a global customer ID. |
| Bank → Central | 6 | **No.** Tokens only. |
| Central → Bank | 7 | **No.** Tokens only. |
| Inside the bank | 1, 2, 3, 8, 9 | Yes, never leaves the bank. |

**As built:** flows 1 to 9 exist and are verified end to end in production mode by `e2e/run-e2e.sh`. SMS/OTP sending is out of scope: each bank's existing SMS system already handles it in production.

**Data stores**

| Store | Contents | Can it reveal a mobile number on its own? |
|---|---|---|
| D1 `pi_vault` | token, AES-GCM ciphertext, HMAC match key, key version, retention; audit with hash chain | No, needs D2 |
| D2 Bank OpenBao | per-type AES and HMAC keys | No, needs D1 |
| D3 `registry.db` | match token → global customer ID, issuing bank, audit | No. Even with D4, only by brute-forcing all ~3×10⁸ mobiles, so keep D3 and D4 apart. |
| D4 Broker OpenBao | OPRF key `k` | Not alone |
| D5 Central DB | business data with tokens | No |

---

## 4. End-to-end sequence (target design)

One diagram, four scenarios: (A) new customer at SCB, (B) same person at NIC, (C) repeat request, (D) broker unavailable.

```mermaid
sequenceDiagram
    autonumber
    box rgb(232,241,252) Bank SCB network
        participant C as Client module
        participant A as Tokenization agent
        participant V as Bank vault
    end
    box rgb(240,240,240) Neutral zone
        participant B as Token broker
    end
    box rgb(253,241,228) Central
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
        B->>B: registry: first time seen, draw a random global customer ID
        B-->>A: {token 9692479851, created true}
        A->>V: POST /v1/tokens {MOBILE, 9812345678, globalId 9692479851}
        V->>V: random bank token 9761043388, AES-GCM encrypt, HMAC match key, audit row
        V-->>A: 201 {token 9761043388, globalId 9692479851}
        A->>CE: POST /v4/customer/registration {customerNumber 9761043388, globalCustomerId 9692479851}  (mTLS)
        CE->>CE: store customer: bank token + global customer ID
        CE-->>A: 200 {..., customerNumber 9761043388, globalCustomerId 9692479851}
        A->>V: POST /v1/reveal/batch {[9761043388], LOAN_PROCESSING}
        V-->>A: 9761043388 = 9812345678
        A-->>C: 200 {..., customerNumber 9812345678, globalCustomerId 9692479851}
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

    rect rgba(234,67,53,0.08)
        Note over C,B: D. Broker unavailable during a new registration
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
| Token broker operator (single mode) | No | Which bank first registered a match token, and when banks re-ask | Holds `k`. With `k` and the registry it could brute-force mobiles, so it must be separate from Central. |
| A share service's bank (threshold mode) | Only its own customers | Which banks ask, not for whom | Holds one share. Below t shares it learns nothing about `k`. |
| Central, also running the registry (threshold mode) | **No** | Yes, that is the purpose | Holds no key and no share: it can't compute a match token for a guess. Only t banks colluding could rebuild `k`. |
| Central | No | Yes, that is the purpose | Sees tokens only. |
| Network attacker | No | No | Everything between zones is mTLS. |

---

## 6. Where `pi-validation` fits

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
| 4 | On a lookup miss for MOBILE, get the broker's global customer ID; on 429 or 503, answer 503 and send nothing to Central | agent | **Done** |
| 5 | Backfill: `backfill --out=mapping.csv`, vault `POST /v1/tokens` with `globalId` and `GET /v1/admin/tokens/{type}` | agent, vault | **Done** (Central applies the file) |
| 6 | Agent closes the remaining leak paths: PI in query strings, numbers and arrays, non-JSON bodies | agent | **Done** |
| 7 | Production guards that refuse unsafe configuration, and an end-to-end test of the production setup (`e2e/run-e2e.sh`) | all | **Done** |
| 8 | Central: PKI envelope decision; migrate existing real PI to tokens; add the `globalCustomerId` column (not unique) and apply backfill files | Central | Open |
| 9 | Deploy per PRODUCTION_ROLLOUT.md: registry at Central, share services at the banks; legal sign-off; crypto review | ops / org | Open |
| 10 | Threshold OPRF: share services with proofs, keyless registry, agent combining t answers | broker, agent | **Done** |
| 11 | Distributed key generation ceremony (`dkg`): nobody ever holds `k`; cheaters named publicly | broker | **Done** |
| 12 | Agent refuses a single whole-key broker in production (unless `BROKER_ALLOW_SINGLE`) and a share service on the registry's host | agent | **Done** |
