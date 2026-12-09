# Testing the whole system by hand

`run-e2e.sh` runs the end-to-end checks automatically and stops. To try each step yourself, start the same system with `--keep`. It starts everything in production mode, runs no checks, and keeps running until you press Ctrl+C. Then send the requests below from a second window and look inside the vaults and the broker.

Every command and result below was run on 2026-12-07 (Windows 11, Git Bash, JDK 21, Docker 29). Tokens and keys will differ on your machine.

**Why not curl?** Every service requires a client certificate. Git Bash's curl on Windows uses Schannel, which cannot complete the client-certificate handshake with these services (`SEC_E_INTERNAL_ERROR` or `SEC_E_ALGORITHM_MISMATCH`). The `c` helper therefore calls `e2e/Call.java`: the same idea as curl, using Java's TLS. On Linux or macOS, `curl --cert e2e/work/pki/client-module.pem --key e2e/work/pki/client-module.key --cacert e2e/work/pki/ca.pem` works too.

**Threshold mode** (the banks generate the OPRF key shares by DKG, one per share service, any 2 of 3 needed): start with `e2e/run-e2e.sh --threshold --keep` and follow [THRESHOLD_TESTING.md](THRESHOLD_TESTING.md) instead.

---

## 1. Start everything

Window 1 (Git Bash, Docker running), from the `Tokenization` folder:

```bash
token-broker-java/mvnw -f pom.xml package -DskipTests   # build all four jars
e2e/run-e2e.sh --keep
```

Expected after about a minute:

```
=== Manual mode: everything is running
  Services:  SCB agent :18091  NIC agent :18191  validation :18092  broker :18095
             SCB vault :18093  NIC vault :18193  central :18081  PostgreSQL :15432
  In another Git Bash window:  source e2e/work/manual.env   then follow e2e/MANUAL_TESTING.md
  Logs: .../e2e/work/logs.   Press Ctrl+C here to stop everything.
```

Window 2 (Git Bash), from the `Tokenization` folder:

```bash
source e2e/work/manual.env
```

This loads:
- the URLs `$SCB`, `$NIC`, `$VALIDATION`, `$CENTRAL`, `$VAULT_SCB`, `$VAULT_NIC` and `$BROKER`
- every API key the script generated
- two helpers:
  - `c URL [json] ['Header: value']...` sends a request as the bank's client module. With a body it POSTs; without one it GETs. To use another identity, put `AS=agent-nic`, `AS=rogue` or `AS=none` (no certificate) in front.
  - `reg MOBILE` prints a registration body with that mobile number.

Keep `tail -f e2e/work/logs/agent-scb.log` (or any other log) open in a third window if you want to watch the services.

---

## 2. One person at two banks becomes one token at Central

```bash
c "$SCB/v4/customer/registration" "$(reg 9841234567)"
c "$NIC/v4/customer/registration" "$(reg '+977 984-123-4567')"
c "$CENTRAL/__received"
```

Expected:
* Both registrations: `[HTTP 200]`, and the body shows `"customerNumber":"9841234567"` (the bank's client gets the real number back).
* `__received` (everything the Central stand-in was sent) shows two **different** 10-digit `customerNumber` values (each bank's own token) and the **same** `globalCustomerId` twice, such as `9837128470`, and never `9841234567`. Names, account and email arrive as tokens (`TKN…`, `TK…`, `…@token.invalid`).

Note the token. The examples below use `T=9837128470`; set yours:

```bash
T=9837128470
```

A different person gets a different token:

```bash
c "$SCB/v4/customer/registration" "$(reg 9847654321)" > /dev/null
c "$CENTRAL/__received" | grep -o '"customerNumber":"[0-9]*"'      # last one differs
```

---

## 3. Agent API: tokenize, reveal, keys and roles

| Command | Expected |
|---|---|
| `c "$SCB/agent/tokenize" '{"type":"MOBILE","value":"9841234567"}' "Authorization: Bearer $AGENT_TOKENIZE_KEY"` | `{"token":"<T>"}` `[HTTP 200]` |
| `c "$SCB/agent/tokenize" '{"type":"MOBILE","value":"9841234567"}'` | `[HTTP 401]` Missing or invalid credentials |
| `c "$SCB/agent/reveal" "{\"token\":\"$T\",\"purpose\":\"OTP\"}" "Authorization: Bearer $AGENT_REVEAL_KEY" "X-Actor: otp-sender"` | `{"token":"<T>","value":"9841234567"}` `[HTTP 200]` |
| same reveal with `$AGENT_TOKENIZE_KEY` | `[HTTP 403]` This client may not perform this operation |
| same reveal without `X-Actor` | `[HTTP 400]` header X-Actor is required |

---

## 4. mTLS: who may connect

| Command | Expected |
|---|---|
| `AS=none c "$SCB/agent/tokenize" '{}'` | `[TLS REFUSED] ... bad_certificate` |
| `AS=rogue c "$SCB/agent/tokenize" '{}'` (certificate from an unknown CA) | `[TLS REFUSED] ... bad_certificate` |
| `AS=none c "$VAULT_SCB/v1/lookup" '{}'` | `[TLS REFUSED]` |
| `AS=none c "$BROKER/oprf/evaluate" '{}'` | `[TLS REFUSED]` |
| `c "$BROKER/oprf/evaluate" '{}' "Authorization: Bearer $BROKER_KEY_SCB"` (SCB's broker key, but the client module's certificate) | `[HTTP 401]`: the broker pins each bank's key to that bank's certificate |

---

## 5. PI validation proxy in front of SCB's agent

```bash
c "$VALIDATION/v4/customer/registration" "$(reg 12345)"         # [HTTP 400] Please enter a valid mobile number.
c "$VALIDATION/v4/customer/registration" "$(reg 9841234567)"    # [HTTP 200]
c "$CENTRAL/__received" | grep -o '"customerNumber":"[0-9]*"'   # 12345 never arrived; the last one is <T> again
```

---

## 6. Look inside: what is stored where

**Bank vault (PostgreSQL):** only ciphertext, no real number.

```bash
docker exec e2e-pg psql -U postgres -d vault_scb -c "select token, pi_type, left(encode(ciphertext,'hex'),24) as ciphertext from pi_vault"
```

**Bank vault admin API:** counts per type and the audit hash chain. The vault only accepts the agent's certificate, so use `AS=agent-scb`.

```bash
AS=agent-scb c "$VAULT_SCB/v1/admin/stats"        "Authorization: Bearer $VAULT_ADMIN_KEY_SCB"
AS=agent-scb c "$VAULT_SCB/v1/admin/audit/verify" "Authorization: Bearer $VAULT_ADMIN_KEY_SCB"   # {"valid":true,...}
```

**Broker registry:** match token → global customer ID, and which bank asked first. It holds no mobile numbers. Needs `sqlite3`; read-only, so it is safe while the broker runs.

```bash
sqlite3 -readonly -header "$WORK/broker/data/registry.db" 'select * from token_registry'
```

---

## 7. Backfill: an existing customer moves to the global customer ID

This is what happens to customers a bank stored before cross-bank matching was turned on. First store one in NIC's vault under a bank-local token, as the old agent did:

```bash
AS=agent-nic c "$VAULT_NIC/v1/tokens" '{"type":"MOBILE","value":"9849999999","token":"9600000123"}' "Authorization: Bearer $VAULT_AGENT_KEY_NIC"
# {"token":"9600000123","created":true} [HTTP 201]
```

Run the backfill as NIC's operator would:

```bash
env $NIC_ENV java -jar "$AGENT_JAR" backfill --out="$WORK/nic-mapping.csv" "${AGENT_ARGS[@]}" 2>&1 | grep -vE "^\s*$|INFO|WARN"
cat "$WORK/nic-mapping.csv"
```

Expected: `Assigned: 1`, and the file has `9600000123,<global customer ID>`. NIC keeps the token `9600000123`; both banks now give the same `globalCustomerId`:

```bash
c "$SCB/agent/tokenize" '{"type":"MOBILE","value":"9849999999"}' "Authorization: Bearer $AGENT_TOKENIZE_KEY"
c "$NIC/agent/tokenize" '{"type":"MOBILE","value":"9849999999"}' "Authorization: Bearer $AGENT_TOKENIZE_KEY"
```

---

## 8. Broker down (do this last)

Stop only the broker. In PowerShell:

```powershell
Get-CimInstance Win32_Process -Filter "Name='java.exe'" | Where-Object { $_.CommandLine -like '*token-broker.jar*' } | ForEach-Object { Stop-Process -Id $_.ProcessId }
```

Then in window 2:

```bash
c "$SCB/v4/customer/registration" "$(reg 9812121212)"                # new customer: [HTTP 503], nothing sent to Central
c "$SCB/v4/customer/registration" "$(reg 9841234567)" | tail -1      # known customer: [HTTP 200], token comes from the vault
c "$CENTRAL/__received" | grep -c customerNumber                     # one more than before, not two
```

The broker does not come back on its own. Press Ctrl+C in window 1 and start again for a fresh system.

---

## 9. Start-up guards

These refuse to start, so they need no running system. The automated run (`e2e/run-e2e.sh` without `--keep`) checks all four. To see one by hand (needs `manual.env` loaded, but not the running system):

```bash
env $SCB_ENV PORT=18999 TLS_ENABLED=false java -jar "$AGENT_JAR" "${AGENT_ARGS[@]}" 2>&1 | grep -m1 "TLS_ENABLED=true"
env $SCB_ENV PORT=18999 java -jar "$AGENT_JAR" "${AGENT_ARGS[@]}" --agent.vault.mode=embedded 2>&1 | grep -m1 "VAULT_MODE=remote"
```

Each prints the reason it refused, and the agent exits.

---

## 10. Stop

Press **Ctrl+C** in window 1. It stops every service and removes the `e2e-bao` and `e2e-pg` containers. Logs, certificates and `manual.env` stay in `e2e/work` until the next run.

If the window was closed some other way and things are left over:

```powershell
docker rm -f e2e-bao e2e-pg
Get-CimInstance Win32_Process -Filter "Name='java.exe'" | Where-Object { $_.CommandLine -like '*Tokenization*' -and $_.CommandLine -notlike '*jdks*' } | ForEach-Object { Stop-Process -Id $_.ProcessId }
```

Not covered by hand either: the real Central, whose changes are still to be made (`../ARCHITECTURE.md` §7). SMS/OTP sending is handled by each bank's existing production SMS system and is out of scope.
