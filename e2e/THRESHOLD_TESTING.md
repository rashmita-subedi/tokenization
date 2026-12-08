# Manual testing: threshold OPRF (the key k split among the banks)

In this mode **no single service holds the OPRF key k**:

```
                       ┌── SCB share service  (key share k₁, in OpenBao path token-broker-share-scb)   :18096
SCB agent ──blinded──► ├── NIC share service  (key share k₂, token-broker-share-nic)                    :18196
NIC agent ──blinded──► └── B3  share service  (key share k₃, token-broker-share-b3)                     :18296
                              any 2 of the 3 answers are combined by the agent into k·B, then unblinded
SCB/NIC agent ──match token──► token registry (holds NO key: match token → random global token)          :18095
```

Each share service answers with its part `kᵢ·B` **and a proof** that it used its published share (`shares.json`), so a
faulty or dishonest bank cannot make an agent compute a wrong token. Because the shares come from today's k, every match
token and every global token stays exactly what the single broker gave.

All commands run in **Git Bash**, from the `Tokenization` folder (not in PowerShell).

## 0. Start

**Window 1:**
```bash
token-broker-java/mvnw -f pom.xml package -DskipTests     # only after code changes
e2e/run-e2e.sh --threshold --keep
```
Wait for `Press Ctrl+C here to stop everything.` Leave this window alone. Ctrl+C here stops everything and removes the
Docker containers.

**Window 2:**
```bash
source e2e/work/manual.env          # again after every restart of window 1: keys and certificates are new each run
```

For the automatic version of everything below, run `e2e/run-e2e.sh --threshold` (no `--keep`). It ends with
`END-TO-END: ALL PASSED`.

## 1. The key ceremony: what each party got

```bash
cat "$WORK/logs/split-key.log"      # what the ceremony printed
cat "$SHARES_FILE"                  # the share directory, PUBLIC: the same file at every bank and the registry
```
`shares.json` holds `threshold: 2`, the `groupPublicKey` (k·G) and, per bank, its index, URL and `publicShare` (kᵢ·G).
There are **no secrets** in it.

```bash
bao kv get secret/token-broker      # "No value found": the whole key was destroyed after the split
bao kv list secret/                 # token-broker-share-b3, -nic, -scb: one share per bank
ls "$WORK/ceremony"                 # only shares.json: the secret share files were deleted after loading
```
In production each bank loads its share into **its own** OpenBao. Here one container stands in for all three.

## 2. Who is running in which mode

```bash
c "$REGISTRY/health"                # {"status":"UP","mode":"registry","registrySize":0}
AS=agent-scb c "$SHARE_NIC/health"  # {"status":"UP","mode":"share","shareIndex":2}
grep -h "share mode\|registry mode" "$WORK"/logs/registry.log "$WORK"/logs/share-*.log
```
At start-up each share service checks that its key share matches its `publicShare` in `shares.json`, and the registry
logs `registry mode, no OPRF key loaded`.

## 3. The same person at two banks: one token at central

```bash
c "$SCB/v4/customer/registration" "$(reg 9841234567)"
c "$NIC/v4/customer/registration" "$(reg '+977 984-123-4567')"
c "$CENTRAL/__received" | grep -o '"customerNumber":"[0-9]*"'      # the same token twice
c "$CENTRAL/__received" | grep -c 9841234567                        # 0: central never saw the number
```

## 4. Where things are stored

```bash
# the registry: match token -> global token. No key, no mobile numbers.
sqlite3 -readonly -header "$WORK/broker/data/registry.db" 'select token, issued_by from token_registry'
# bound to the same fingerprint as k before the split, so a registry.db from the single broker carries over
sqlite3 -readonly "$WORK/broker/data/registry.db" "select value from broker_meta where name='oprf_key_fingerprint'"
echo "$KEY_FINGERPRINT"
# a share service: only an audit log of evaluations, no tokens at all
sqlite3 -readonly -header "$WORK/share-scb/data/registry.db" 'select bank, action, status from audit order by id desc limit 5'
sqlite3 -readonly "$WORK/share-scb/data/registry.db" 'select count(*) from token_registry'    # 0
```
If `sqlite3` is not found, skip this section; sections 3 and 5 prove the same behaviour.

## 5. A bank's share service goes down

```bash
kill $SHARE_PID_B3
c "$SCB/v4/customer/registration" "$(reg 9861000001)"     # 200: SCB + NIC are 2 of 3
grep "share service B3" "$WORK/logs/agent-scb.log" | tail -1      # WARN ... B3: unreachable

kill $SHARE_PID_NIC
c "$SCB/v4/customer/registration" "$(reg 9861000002)"     # 503: only 1 of the 2 needed; nothing sent to central
c "$SCB/v4/customer/registration" "$(reg 9841234567)"     # 200: a KNOWN customer still works (token from SCB's vault)
grep "Token broker failed" "$WORK/logs/agent-scb.log" | tail -1
#   ... 503 Token broker shares: 1 of the 2 needed answered validly (B3: unreachable; NIC: unreachable).
```

**Bring NIC back.** Open a **third** Git Bash window in `Tokenization` and run:
```bash
source e2e/work/manual.env
bash "$WORK/share-nic.sh"           # leave it running; Ctrl+C in THIS window stops it
```
When it logs `Started TokenBrokerApplication`, go back to window 2:
```bash
c "$SCB/v4/customer/registration" "$(reg 9861000002)"     # 200 again
```
A share service you restart by hand is not stopped by Ctrl+C in window 1. Stop it in its own window.

## 6. A wrong share refuses to start

```bash
bash "$WORK/share-b3.sh" --broker.share-index=2 --server.port=18999 --broker.db-file="$WORK/try.db" 2>&1 \
  | grep -o "The loaded key share is not share 2.*" | head -1
#   The loaded key share is not share 2 (NIC) of the share directory: wrong share, wrong SHARE_INDEX or wrong OpenBao path.
```

## 7. A dishonest bank: its wrong answer is caught by the proof

Here a "rogue" B3 answers with a completely different key, with its own start-up checks switched off and a fresh database
(its real database would refuse a different key, which is a safeguard on its own).

B3's real share service must be stopped (section 5 did that).

**Window 3:** press Ctrl+C to stop the NIC share service you restarted in section 5, then:
```bash
source e2e/work/manual.env
bao kv put secret/token-broker-rogue oprf_private_key_hex="$(java -jar "$BROKER_JAR" init-key --print-openbao | grep -o 'kv put .*' | sed 's/.*=//')"
bash "$WORK/share-b3.sh" --broker.production=false --broker.shares-file= --broker.openbao.path=token-broker-rogue \
  --broker.db-file="$WORK/share-b3/rogue.db"
```
NIC is now down, so only SCB's share and the rogue's can answer. **Window 2:**
```bash
c "$SCB/v4/customer/registration" "$(reg 9861000099)"     # 503: the rogue's answer is refused, no wrong token is made
grep "Token broker failed" "$WORK/logs/agent-scb.log" | tail -1
#   ... (NIC: unreachable; B3: invalid proof (its answer was not made with its published key share)).
c "$SCB/v4/customer/registration" "$(reg 9841234567)"     # 200: known customer still fine
```
With NIC up as well, registrations keep succeeding: the agent uses the first 2 **valid** answers, and a rejected answer
shows up as a `WARN ... B3: invalid proof` line in the agent's log. A rogue answer is never combined into a token.

## 8. Stop

Ctrl+C in window 1, and in any window where you started a share service by hand. If something is left over:
```powershell
docker rm -f e2e-bao e2e-pg
```

## What this test does not cover yet
- Banks joining or leaving (re-sharing the same k to a new set of banks, epoch change, signed directory updates).
- Generating k jointly without anyone ever holding it (distributed key generation). Here k is split by a trusted dealer
  and then destroyed, as in a migration from today's single broker.
- An independent review of the threshold and proof code, which is required before production.
