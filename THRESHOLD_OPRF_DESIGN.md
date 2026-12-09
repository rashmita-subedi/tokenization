# Cross-bank global customer ID: the threshold OPRF design

Why the cross-bank global customer ID is built on a **threshold OPRF**, which published work it implements, why it fits this
system better than the alternatives, and the questions reviewers are likely to ask, with answers.

> **Key generation: distributed (DKG), so nobody ever holds the whole key.**
> The banks generate the OPRF key together with a GJKR-style distributed key generation ceremony
> (`token-broker.jar dkg`, §2.4). Each bank ends up with only its own share k_i; the key k = Σ a_j0 is never computed
> by anyone, at any moment, on any machine. The older trusted-dealer tool (`split-key`) is kept only to migrate an
> already-running single broker without changing its tokens.

---

## 1. The problem in one paragraph

Several banks must give the **same person the same identifier** (the global customer ID), so Central can link a customer
across banks. Meanwhile:
- no bank may send the mobile number out;
- Central must never be able to recover it;
- no single operator, broker or bank may hold the power to recover it either.

The hard part is that mobile numbers are a tiny set: about 300 million values (`96xxxxxxxx`–`98xxxxxxxx`). Any scheme
where one party can compute "number → identifier" on its own can be brute-forced in hours. Measured on a 16-core
laptop with this project's code: 0.675 ms per guess, 3.5 hours for all numbers. The design therefore has to make
sure **no single party can compute that function**.

## 2. The algorithms used, and the papers behind them

The system combines six published building blocks. Each line in the table points to the code that implements it.

| # | Building block | What it does here | Code |
|---|---|---|---|
| 1 | OPRF, the 2HashDH construction, standardised as **RFC 9497** (P256-SHA256, OPRF mode) | the bank gets F_k(number) without the key holder learning the number, and without the bank learning k | `oprf/P256Oprf.java` |
| 2 | **Hash-to-curve, RFC 9380** (P256_XMD:SHA-256_SSWU_RO_) | maps the number to a curve point P with no known discrete log | `P256Oprf.hashToCurve` |
| 3 | **Shamir secret sharing** | k is shared among n banks; any t of them can evaluate, fewer than t learn nothing | `ThresholdOprf.combine` (and `split` for migration only) |
| 4 | **Threshold OPRF** (TOPPSS) | each share service returns k_i·B; the bank combines t answers with Lagrange coefficients into k·B | `ThresholdOprf.combine`, `client/BrokerClient.java` |
| 5 | **Chaum–Pedersen DLEQ proof** + Feldman-style public shares | each share service proves it used its real share; a cheating or broken bank is detected | `ThresholdOprf.prove`, `verify`, `consistent` |
| 6 | **DKG** after GJKR (Pedersen VSS commitments, then Feldman values) | the banks generate the shares jointly, so k never exists in one place | `oprf/Dkg.java`, `tools/DkgCommand.java` |

### 2.1 The protocol, step by step

```
Bank (SCB)                                         Share services i = 1..n (one per bank)      Registry (no key)
x  = "MOBILE" 0x1F "9841234567"
P  = HashToCurve(x)                       RFC 9380
r  = random scalar (fresh every request)
B  = r·P                                  ──B──▶    Z_i = k_i·B,  proof π_i that
                                                    log_G(Y_i) = log_B(Z_i)
                                          ◀─Z_i,π_i─
verify each π_i against Y_i (shares.json)
k·B = Σ λ_i·Z_i over any t valid answers  (Lagrange at 0)
k·P = r⁻¹·(k·B)
out = SHA-256(x ‖ k·P ‖ "Finalize")       RFC 9497 Finalize
mt  = "mt_" + first 128 bits of out       ──mt──────────────────────────────────────────────▶  mt → random 10-digit
                                          ◀──────────────────────────────────────── token ──   global customer ID
Central receives only the token.
```

What each party learns:
- **Share service:** only B, a uniformly random point. It learns nothing about the number, and B from SCB and B′ from
  NIC for the same number cannot be linked.
- **Bank:** only k·P for its own input. It learns nothing about k or about any k_i.
- **Registry:** only mt, a pseudorandom value. It holds no key, so it cannot test guesses.
- **Central:** only a random token, which is not a function of the number.

### 2.2 Reference list

Use these when citing the design.

**Standards (what the code follows byte-for-byte)**
1. A. Davidson, A. Faz-Hernández, N. Sullivan, C. A. Wood. *Oblivious Pseudorandom Functions (OPRFs) Using
   Prime-Order Groups.* **RFC 9497**, IRTF CFRG, December 2023. The code passes its P256-SHA256 test vectors.
2. A. Faz-Hernández, S. Scott, N. Sullivan, R. S. Wahby, C. A. Wood. *Hashing to Elliptic Curves.* **RFC 9380**,
   IRTF CFRG, August 2023.

**Core papers**

3. M. J. Freedman, Y. Ishai, B. Pinkas, O. Reingold. *Keyword Search and Oblivious Pseudorandom Functions.* TCC
   2005. Defines the OPRF.
4. S. Jarecki, A. Kiayias, H. Krawczyk. *Round-Optimal Password-Protected Secret Sharing and T-PAKE in the
   Password-Only Model.* ASIACRYPT 2014. The 2HashDH OPRF F_k(x) = H₂(x, H₁(x)^k) and its threshold use.
5. S. Jarecki, A. Kiayias, H. Krawczyk, J. Xu. *TOPPSS: Cost-Minimal Password-Protected Secret Sharing Based on
   Threshold OPRF.* ACNS 2017. **The threshold OPRF exactly as implemented**: Shamir-shared k, partial evaluations
   k_i·B, Lagrange combination, security proof.
6. A. Shamir. *How to Share a Secret.* Communications of the ACM 22(11), 1979.
7. D. Chaum, T. P. Pedersen. *Wallet Databases with Observers.* CRYPTO 1992. The DLEQ proof each share service
   attaches.
8. P. Feldman. *A Practical Scheme for Non-interactive Verifiable Secret Sharing.* FOCS 1987. The public shares
   Y_i = k_i·G and the check that they lie on one polynomial (`ThresholdOprf.consistent`).

**Distributed key generation (the key ceremony as implemented)**

9. T. P. Pedersen. *A Threshold Cryptosystem without a Trusted Party.* EUROCRYPT 1991. The original DKG.
10. R. Gennaro, S. Jarecki, H. Krawczyk, T. Rabin. *Secure Distributed Key Generation for Discrete-Log Based
    Cryptosystems.* EUROCRYPT 1999; Journal of Cryptology 20(1), 2007. GJKR: fixes the key-bias problem of Pedersen's
    DKG.
11. R. Gennaro, S. Jarecki, H. Krawczyk, T. Rabin. *Secure Applications of Pedersen's Distributed Key Generation
    Protocol.* CT-RSA 2003. Shows when the simpler Pedersen DKG is enough.

**Surveys and related systems, for comparison**

12. S. Casacuberta, J. Hesse, A. Lehmann. *SoK: Oblivious Pseudorandom Functions.* IEEE EuroS&P 2022.
13. A. Everspaugh, R. Chatterjee, S. Scott, A. Juels, T. Ristenpart. *The Pythia PRF Service.* USENIX Security 2015.
    A PRF service with rate limiting and key rotation; the same "the key holder must not see inputs" idea.
14. M. Ion et al. *On Deploying Secure Computing: Private Intersection-Sum-with-Cardinality.* IEEE EuroS&P 2020
    (Google's Private Join and Compute). A PSI alternative.
15. R. Schnell, T. Bachteler, J. Reiher. *Privacy-Preserving Record Linkage Using Bloom Filters.* BMC Medical
    Informatics and Decision Making 9:41, 2009. A record-linkage alternative with known re-identification attacks.
16. C. Komlo, I. Goldberg. *FROST: Flexible Round-Optimized Schnorr Threshold Signatures.* SAC 2020; **RFC 9591**,
    2024. A deployed threshold scheme over the same kind of group, with a DKG; useful as a precedent.

### 2.3 Why the proofs were added

The TOPPSS paper assumes share holders return correct answers. In a banking consortium a share service can be buggy,
misconfigured or dishonest. A wrong k_i·B would silently give a customer a *different* match token, which splits one
person into two identities and nobody notices. With the DLEQ proof, the agent checks every answer against the
public share in `shares.json` and drops an invalid one. Test 6.0, step 11, shows a one-bit change being caught.

RFC 9497's VOPRF mode was deliberately **not** used: it changes the hash-to-curve context string, which would change
every existing match token. The custom proof keeps tokens identical when an existing single-broker key is split.

### 2.4 The DKG ceremony as implemented

`java -jar token-broker.jar dkg …` runs the ceremony as a sequence of steps. Each bank runs its steps on its own
machine with a **private folder that never leaves the bank**. The banks exchange **public ceremony files** (any channel
will do: they are signed, and the secret parts are encrypted to their recipient).

| Step | Who | What happens | Paper |
|---|---|---|---|
| `init` | coordinator | `ceremony.json`: random session id, threshold t, members and their share-service URLs | |
| `keys` | each bank | a transport key (ECDH, for receiving shares) and a signing key (Schnorr, for signing its round files); publishes `key-BANK.json` | |
| `round1 --confirm=FP` | each bank | **every bank first confirms the key-set fingerprint over a separate channel** (phone, in the room). Then: random polynomials f_j, f′_j of degree t-1; publishes **Pedersen commitments** C_jk = a_jk·G + b_jk·H; sends (f_j(i), f′_j(i)) to every bank i, **encrypted to i** (ECDH + HKDF + AES-256-GCM, bound to session, sender, recipient) | GJKR step 1; Pedersen VSS |
| `round2` | each bank | decrypts and checks every received share against its dealer's commitments. All good → publishes **Feldman values** A_jk = a_jk·G. Bad → publishes a complaint | GJKR step 1(b), 4 |
| `round3` | each bank | checks every received share against the dealers' Feldman values. All good → computes its own share k_i = Σ_j f_j(i), writes it to its private folder, and publishes its public share Y_i and the group key it computed, as a signed confirmation | GJKR step 4 |
| `finish` | anyone (each bank, the registry, an auditor) | re-verifies every signature, commitment and confirmation from the public files, and writes `shares.json`. Re-running it later is a full audit of the ceremony | |

The resulting `shares.json` and share files have exactly the format the share services, the agent and the registry
already use, so nothing else in the system changed.

**Why Pedersen commitments first (GJKR), not Feldman values straight away (Pedersen 1991).** If banks published
A_j0 = a_j0·G in the first round, a dishonest bank could wait for the others' values and then choose whether to
complain or to be excluded, steering the final key. GJKR fixes this: round 1 commitments are *hiding* (they reveal
nothing about a_j0 because of the random b_j0·H term) and *binding* (nobody knows log_G(H), since H comes from
hash-to-curve). The set of qualified banks is settled before anyone learns anything about the key.

**Complaints: abort and name the cheater.** A complaint carries the complainer's transport private key for this
ceremony. That key only ever protected this ceremony's shares, and the ceremony is abandoned, so revealing it costs
nothing. With it, anyone decrypts the disputed share and checks it publicly:
- share doesn't match the dealer's commitments (or its Feldman values) → **the dealer cheated**;
- share matches → **the complainer lied**.

`finish` prints the verdict and the ceremony restarts in a new folder without the named bank. This simplifies GJKR,
which instead reconstructs a cheater's contribution and continues. The consequence: a cheating bank can force *one*
restart (choosing between two random keys, so at most one bit of influence), and it is then identified and
excluded. For a ceremony among a handful of known, contractually bound banks, this is the simpler and more auditable
choice.

**Other protections**
- **Every round file is signed** with the bank's signing key, and the signature covers session id, round and key-set
  fingerprint. Whoever carries the files cannot change or replay them (`finish` and every round reject a changed file).
- **The key-set fingerprint must be confirmed** before anyone deals. That's what stops whoever carries the files from
  swapping in their own transport keys (a man in the middle).
- **No bank can deal twice:** `round1` refuses if it already ran, so a bank can't try several polynomials.
- **Private folders:** the polynomials are deleted after round 3, and the share file is deleted once loaded into the
  bank's OpenBao.

**Migration note.** A DKG produces a *new* key, so its match tokens differ from those of any earlier key. For a fresh
deployment this costs nothing. An existing single-broker deployment either re-tokenises with the backfill command, or
migrates with `split-key` (dealer) and accepts that the dealer once held k.

## 3. Why this design fits our system

| Requirement | How the threshold OPRF meets it |
|---|---|
| The same person gets the same token at every bank | deterministic: same number → same P → same k·P → same mt → same token |
| The number never leaves the bank | only B = r·P leaves; it is uniformly random and different every time |
| Central cannot recover numbers | Central gets random tokens; it holds no k_i and runs no share service |
| No single party can brute-force the numbers | computing F_k needs t share services; each is rate-limited, cert-pinned and audited |
| A bank cannot impersonate the system | a bank can only evaluate through the share services' API, so its guessing is rate-limited and logged |
| A dishonest or broken bank cannot corrupt tokens | DLEQ proofs; invalid answers are dropped |
| Survives a bank being offline | any t of n; tested with one share service down |
| One new column at Central | `globalCustomerId`, a 10-digit mobile-shaped value beside the bank's own `customerNumber` |
| Standard, reviewable cryptography | RFC 9497 + RFC 9380 with official test vectors; threshold layer from a peer-reviewed paper |
| Cheap | one round trip to the share services in parallel; a few elliptic-curve operations per new customer; returning customers make no call at all |

## 4. Comparison with the alternatives

"Best" here means best fit for *these* requirements: small input space, many banks, a central party that must not
learn PI, real-time onboarding. It is not universally best; each alternative wins somewhere.

| Approach | Same token across banks? | Who can brute-force 300 M numbers? | Main problem for us |
|---|---|---|---|
| Plain hash (SHA-256 of the number) | yes | **anyone** who sees a hash, in hours | no secret at all |
| Salted / peppered hash, HMAC with one shared key | yes | **every bank** that holds the key, and whoever leaks it | a single leaked key exposes everything; keys can't be rotated without re-tokenising |
| Deterministic encryption (AES-SIV, FPE) with a shared key | yes | every key holder, and the key *decrypts* directly | worse than HMAC: reversible |
| Central tokenisation service (Central sees the number, issues a token) | yes | Central, trivially | Central holds PI: the thing we want to avoid |
| Single-key OPRF broker (our single mode) | yes | **the broker operator** (k + registry), in hours | one operator must be trusted |
| HSM holding the OPRF key | yes | HSM admins, at the HSM's rate | needs an HSM that does raw EC scalar multiplication; one vendor/operator still trusted |
| TEE / SGX enclave | yes | anyone who breaks the enclave | side-channel history; trust in one hardware vendor |
| Bloom-filter record linkage (ref. 15) | approximate | linkage unit, via published frequency attacks | probabilistic; known re-identification attacks |
| Private set intersection (ref. 14) | per query, not a stable ID | nobody | gives pairwise one-off matches, not a persistent global ID; cost grows with set sizes; every pair of banks must run it |
| Full MPC / homomorphic encryption | yes | nobody below the threshold | orders of magnitude more compute and engineering; hard to audit |
| Threshold OPRF with a trusted dealer (`split-key`) | yes | t colluding banks, **or whoever kept a copy of k at the ceremony** | the dealer's moment of holding k can't be proven away |
| **Threshold OPRF + DKG (this design)** | **yes** | **only t colluding banks**, and only online (rate-limited and audited); nobody ever held k | needs coordination between banks for the ceremony |

Summary: the threshold OPRF is the cheapest construction that gives a **stable, cross-bank identifier** while making
**brute force require collusion of several banks plus going through rate-limited, audited services**. Every cheaper
option lets one party brute-force the numbers. Every stronger option (PSI, MPC, FHE) either doesn't produce a
persistent identifier or costs far more.

## 5. Likely cross-questions, with answers

### Cryptography

**Q1. Mobile numbers are only 300 million values. Isn't any deterministic token brute-forceable?**
Yes, by anyone who can compute the function. That's the whole point of the design. Computing F_k needs k, and k exists
only as shares held by different banks. A brute force needs t banks to collude, or must go through the share services'
API one guess at a time. At the default 60 requests a minute that is about 9.5 years per bank key, and every request
is in each share service's audit log. Measured offline cost *with* k: 3.5 hours on a laptop. That's why nobody
may hold k.

**Q2. Can the share service learn the number from B?**
No. B = r·P with r uniformly random, so B is a uniformly random point, independent of the number. This is
information-theoretic, not just computational. Two requests for the same number (B from SCB, B′ from NIC) can't be
linked.

**Q3. Can a bank learn k by sending chosen points?**
No. It only sees k·B for points it chose. Recovering k from (B, k·B) is the elliptic-curve discrete-log problem on
P-256. The one-more-Gap-DH assumption (refs. 4, 5) bounds what it can do: it gets exactly one PRF value per query,
which is why the per-bank rate limits matter.

**Q4. Why P-256 and not Ristretto255 or Curve25519?**
P-256 is FIPS-approved and supported by banking HSMs and auditors. RFC 9497 defines a P256-SHA256 suite with test
vectors. Ristretto255 would be faster and equally fine cryptographically, but less familiar to bank compliance.

**Q5. Why is the match token only 128 bits?**
128 bits of a PRF output gives collision probability around n²/2¹²⁹. For 300 million values that's about 10⁻²² —
negligible. It also keeps registry keys short.

**Q6. Why not use RFC 9497's VOPRF mode instead of your own proof?**
VOPRF mode changes the hash-to-curve context, so every match token would change. Our Chaum–Pedersen DLEQ proof is
the same proof VOPRF uses (ref. 7), applied per share against the published public share, and keeps tokens stable
when splitting an existing key. The proof code still needs the independent review listed in PRODUCTION.md.

**Q7. Is the threshold scheme proven secure?**
The threshold OPRF with Shamir sharing is proven in TOPPSS (ref. 5) under one-more-Gap-DH in the random oracle model.
The DLEQ proof is standard (ref. 7). What is *not* proven or reviewed is our *implementation*; an external review is a
listed go-live requirement.

### DKG and key management

**Q8. Who generated the key? Did anyone ever see it?**
Nobody generated it alone, and nobody ever saw it. Each bank dealt a random polynomial; the key is the sum of their
constant terms, which no one computes. Each bank only ever holds its own share k_i. The public `finish` step shows the
group public key k·G and each Y_i = k_i·G, which reveal nothing about k.

**Q9. How do we know a bank didn't cheat during the ceremony?**
Every share is checked against the dealer's Pedersen commitments (round 2) and Feldman values (round 3). A bad share
leads to a complaint that anyone can judge publicly from the signed files, so the cheater is named. Afterwards, the
DLEQ proofs check every single evaluation against the published public shares, so a bank can't later deviate from
its share either.

**Q10. Pedersen's 1991 DKG lets an attacker bias the key. Does yours?**
No. That attack needs the attacker to see the others' a_j0·G before the set of qualified banks is fixed. Here round 1
publishes only hiding Pedersen commitments, as in GJKR. The one deviation from GJKR is abort-and-restart instead of
reconstructing a cheater's share. That lets a cheater force one restart, giving at most one bit of influence, after
which it is named and excluded.

**Q11. What happens when a bank joins or leaves?**
Proactive *re-sharing*: the current share holders deal new shares of the *same* k to the new set (epoch +1 in
`shares.json`). Tokens don't change. This is not built yet. Until it is, a membership change means a new DKG and a
re-tokenisation.

**Q12. What if one bank's share is stolen?**
Below the threshold, a share reveals nothing about k (Shamir is information-theoretically secure). Re-sharing then
makes the stolen share useless. With 2 of 3, a thief would still need a second bank's share.

**Q13. Why 2 of 3? Isn't that weak?**
It's the test setup. In production choose t from the number of banks: e.g. 3 of 5, or a majority. Higher t means more
banks must collude, but more banks must be online for onboarding. That's a governance decision, not a code change.

**Q13a. Whoever carries the ceremony files could swap them. Isn't that a weak point?**
No. Every round file is signed by its bank, and the private shares are encrypted to their recipient. The only thing
the carrier could swap is the keys themselves, and that is caught because every bank confirms the key-set fingerprint
over a separate channel before dealing.

### System and operations

**Q14. What does Central see, and can it link customers?**
Central sees only the global customer ID (in `globalCustomerId`) and each bank's own tokens. Yes, it can link the same person across banks; that's the
purpose. It can't learn who the person is or their number.

**Q15. Can Central run the registry?**
Yes. The registry holds no key; it only maps mt → random token. Central must never run a share service or hold a bank's
share credentials. Then even Central plus the registry can't compute a single match token.
The code enforces this, not just policy:
- in registry mode the broker loads no key and refuses `/oprf/evaluate`;
- a bank's agent in production refuses to start without the share directory, so it can't silently send blinded
  points to one broker holding the whole key (`BROKER_ALLOW_SINGLE=true` overrides that, only for a neutral operator);
- the agent refuses a share service on the same host as the registry;
- share services accept only the banks' pinned agent certificates, which Central doesn't have.

**Q16. What if the share services are down?**
Only new customers are affected: the agent returns 503 and forwards nothing (fail-safe, nothing leaks). Returning
customers are served from the bank's vault without any broker call. Any t of n share services are enough.

**Q17. A bank could send other people's numbers to learn their tokens. How is that stopped?**
It can only learn the token of a number it already knows, and only the same token Central would see. It can't reverse
a token. Bulk lookups hit the per-bank rate limit and daily cap at every share service and appear in their audit logs.
Set limits near each bank's real onboarding volume and alert on hits.

**Q18. Why not just have all banks share one HMAC key? It's much simpler.**
Then every bank, and every admin at every bank who can read that key, can brute-force all numbers offline in hours,
undetected. One leak exposes the whole country's mapping, permanently. The threshold OPRF makes the same attack need
several banks colluding *and* going through audited, rate-limited services.

**Q19. Why not PSI?**
PSI answers "which records do two banks have in common?" once. It doesn't give a stable identifier that Central can
store, and every pair of banks would have to run it. Our requirement is a persistent global customer ID.

**Q20. Performance?**
A new customer costs one parallel round trip to the share services plus a few P-256 operations: milliseconds.
Returning customers cost nothing extra (vault lookup). The full e2e and threshold suites run on a
laptop.

**Q21. How did you test it?**
- Unit tests: RFC 9497 test vectors, split/combine with every subset of shares, proof accept/reject, directory
  consistency (`P256OprfTest`, `ThresholdOprfTest`, `ThresholdBrokerTest`).
- DKG: shares from the ceremony fit the group key and give the same match token with every subset, with valid proofs
  (`DkgTest`); whole ceremonies through the command, including a dealer sending a bad share, a false complaint, a
  dealer publishing round-2 values of another polynomial, a forged round file, a wrong fingerprint and dealing twice.
  Each cheater is named correctly (`DkgCommandTest`).
- End-to-end: `run-e2e.sh --threshold` runs a real three-bank DKG, then checks the system, including a share service down, a rogue share caught by its proof,
  the registry starting with no key, and the number found 0 times in Central's, the registry's and the share services'
  data and logs.
- Manual: `Oprf-Walkthrough` (MANUAL_TEST_PLAN.md 6.0) prints every intermediate value: P, r, B, each Z_i with its
  proof check, every pair combining to the same k·B, the match token, and SCB and NIC getting the same token.

**Q22. What are the open weaknesses?**
- The DKG aborts on a complaint instead of reconstructing (a cheater can force one restart).
- Re-sharing for banks joining or leaving isn't built.
- The cryptographic code has not been independently reviewed.
- Security depends on governance: Central runs no share service, and t banks don't collude.
- Rate limits need tuning to real volumes.

These are listed in PRODUCTION.md and THRESHOLD_TESTING.md.

## 6. One-slide summary

- **Goal:** one global customer ID across banks, without any bank, the broker or Central being able to recover the
  mobile number.
- **Method:** threshold OPRF (RFC 9497 + TOPPSS). The bank blinds the number, t of n bank-run share services evaluate
  with key shares and prove their answers, and the bank unblinds the result into a match token. A keyless registry
  maps it to a random token, which goes to Central.
- **Why:** the only practical way to get a stable identifier for a tiny input space where brute force needs several
  banks to collude through audited, rate-limited services.
- **Key generation:** GJKR-style DKG among the banks; nobody, ever, holds the whole key.
- **Status:** built and tested (unit tests plus end-to-end with a real three-bank DKG). Next: re-sharing, external crypto review.
