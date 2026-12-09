# Token Broker: Step-by-Step Testing Guide

How to test the token broker from unit tests up to a full production-mode run with mTLS, OpenBao and a restore drill. Every command and every "Expected" block below was run on 2026-12-04 against this code (Windows 11, Git Bash, JDK 21, Docker 29); token values and fingerprints will differ on your machine.

| Level | What it proves | Time | Needs |
|---|---|---|---|
| [1](#level-1-automated-tests) | All automated tests (36) pass | 2 min | JDK 21 |
| [2](#level-2-api-checks-with-curl-development-mode) | Every API answer and error code, by hand | 10 min | curl |
| [3](#level-3-bank-side-checks-with-the-test-client) | Two banks get the same token; bank-side error handling | 5 min | |
| [4](#level-4-start-up-safety-guards) | The broker refuses unsafe start-ups | 5 min | |
| [5](#level-5-tls-and-mtls) | TLS, mTLS and certificate pinning | 15 min | keytool, openssl |
| [6](#level-6-full-production-mode-with-openbao) | Production mode with a real OpenBao | 15 min | Docker |
| [7](#level-7-backup-verify-and-restore-drill) | Backup while running, verification, restore | 10 min | |
| [8](#level-8-sign-off-checklist) | Sign-off checklist | | |
| [9](#level-9-end-to-end-with-the-agent-and-bank-vaults) | Whole system: agents, bank vaults, broker, validation proxy, Central stand-in | 5 min | Docker, openssl, all four jars |

These levels test the broker on its own. The end-to-end test through the tokenization agent, the bank vaults and a stand-in for Central is `../e2e/run-e2e.sh` (see [Level 9](#level-9-end-to-end-with-the-agent-and-bank-vaults)). The real Central is not part of any test yet: its integration is still open (`../ARCHITECTURE.md` §1, item 5).

---

## Conventions

* Commands are for **bash**: Git Bash on Windows, or any Linux/macOS shell. PowerShell differences are noted where they matter.
* Work in a scratch folder **outside the repository**, so keys, databases and certificates never end up in git:

```bash
export REPO=~/projects/Tokenization/token-broker-java     # adjust to your checkout
export JAR=$REPO/target/token-broker.jar
mkdir -p ~/tb-test && cd ~/tb-test
```

* Classpath separator for the test client: `;` on Windows (also in Git Bash), `:` on Linux/macOS:

```bash
SEP=";"    # Linux/macOS: SEP=":"
```

* To stop a broker started in the background:
  * Linux/macOS: `pkill -f token-broker.jar`
  * Windows PowerShell: `Get-NetTCPConnection -LocalPort 8095 -State Listen | % { Stop-Process -Id $_.OwningProcess -Force }`

---

## Level 1: automated tests

```bash
cd $REPO
./mvnw package                # Windows PowerShell: .\mvnw.cmd package
```

**Expected** (end of the output):

```
[INFO] Tests run: 3, Failures: 0, Errors: 0, Skipped: 0 -- in com.tokenization.tokenbroker.broker.TokenRegistryTest
[INFO] Tests run: 14, Failures: 0, Errors: 0, Skipped: 0 -- in com.tokenization.tokenbroker.BrokerTest
[INFO] Tests run: 6, Failures: 0, Errors: 0, Skipped: 0 -- in com.tokenization.tokenbroker.keys.KeyProviderTest
[INFO] Tests run: 5, Failures: 0, Errors: 0, Skipped: 0 -- in com.tokenization.tokenbroker.oprf.P256OprfTest
[INFO] Tests run: 8, Failures: 0, Errors: 0, Skipped: 0 -- in com.tokenization.tokenbroker.ProductionReadinessTest
[INFO] Tests run: 36, Failures: 0, Errors: 0, Skipped: 0
[INFO] BUILD SUCCESS
```

The log also contains `ERROR ... Refusing to start` and `does not match the key` stack traces. **That is expected**: those tests check that the broker refuses to start.

| Test class | What it proves |
|---|---|
| `P256OprfTest` | OPRF and hash-to-curve match the official RFC 9497 / RFC 9380 test vectors. |
| `BrokerTest` | Same mobile at two banks gives the same token; restart keeps tokens; concurrent requests give one token; 401/400/413/429/503/502 behaviour; no PII in responses, registry or audit. |
| `TokenRegistryTest` | Token collisions are retried; type conflicts are 409; rate-limit window. |
| `KeyProviderTest` | Key file and OpenBao key loading, and their failures. |
| `ProductionReadinessTest` | Wrong-key refusal, plain-HTTP refusal, production mode, full mTLS + OpenBao (fake, https, AppRole) start, certificate pins, backup/verify/restore. |

Useful variants:

```bash
./mvnw test -Dtest=ProductionReadinessTest                                   # one class
./mvnw test -Dtest=BrokerTest#sameMobileAtTwoBanksGetsTheSameToken           # one test
```

Reports: `target/surefire-reports/*.txt`.

Then prepare the classpath file the test client (levels 3, 5, 6, 7) needs:

```bash
./mvnw -q dependency:build-classpath -Dmdep.outputFile=target/cp.txt -Dmdep.includeScope=runtime
cd ~/tb-test
```

---

## Level 2: API checks with curl (development mode)

### 2.1 Set up a development broker

```bash
cd ~/tb-test
export MASTER_KEY=$(openssl rand -hex 32)
echo "$MASTER_KEY" > master.txt                     # test only: keep it to restart with the same key
java -jar $JAR init-key
java -jar $JAR add-bank SCB 5 100 | tee scb.txt     # SCB: 5 requests/min so the rate limit is quick to test
java -jar $JAR add-bank NIC | tee nic.txt
```

PowerShell: generate the master key with
`$b = New-Object byte[] 32; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); $env:MASTER_KEY = -join ($b | % { $_.ToString('x2') })`.

**Expected:**

```
OPRF key created at data/oprf-key.wrapped.json (encrypted under MASTER_KEY). Back up the file and the master key separately.
Bank SCB saved in config/banks.json (hash only), no client certificate pinned.
API key for SCB (shown once, give it to the bank over a secure channel): tbk_VjfR...
Restart the broker to load the change.
```

Start it in the background and wait for it:

```bash
java -jar $JAR > broker.log 2>&1 &
until curl -s localhost:8095/health >/dev/null; do sleep 1; done
grep "token broker" broker.log
```

**Expected:**

```
... token broker banks: SCB, NIC
... token broker: new registry bound to OPRF key fingerprint 66cadbdbee627450...
```

Write down the fingerprint: every later start on this data must show the same one.

### 2.2 Run the checks

```bash
SCB=$(grep -o 'tbk_[A-Za-z0-9_-]*' scb.txt)
H="Content-Type: application/json"
MT='mt_0123456789abcdef0123456789abcdef'
t(){ echo "--- $1"; shift; curl -s -w "\nHTTP %{http_code}\n" "$@"; }
```

| ID | Check | Command | Expected status | Expected body (key part) |
|---|---|---|---|---|
| A1 | Health | `t health localhost:8095/health` | 200 | `{"status":"UP","registrySize":0}` |
| A2 | No API key | `t nokey -X POST localhost:8095/token/issue -H "$H" -d '{}'` | 401 | `"message":"Missing or invalid credentials."` |
| A3 | Wrong API key | `t badkey -X POST localhost:8095/token/issue -H "$H" -H "Authorization: Bearer tbk_wrong" -d '{}'` | 401 | same as A2 (never says which part failed) |
| A4 | Unknown type | `t type -X POST localhost:8095/token/issue -H "$H" -H "Authorization: Bearer $SCB" -d '{"type":"EMAIL","matchToken":"'$MT'"}'` | 400 | `"apiErrors":[{"field":"type","message":"type must be one of MOBILE"}]` |
| A5 | Bad match token | `t mt -X POST localhost:8095/token/issue -H "$H" -H "Authorization: Bearer $SCB" -d '{"type":"MOBILE","matchToken":"abc"}'` | 400 | `"field":"matchToken"` |
| A6 | Bad blinded point | `t blind -X POST localhost:8095/oprf/evaluate -H "$H" -H "Authorization: Bearer $SCB" -d '{"type":"MOBILE","blinded":"AAAA"}'` | 400 | `"field":"blinded"` |
| A7 | Malformed JSON | `t json -X POST localhost:8095/token/issue -H "$H" -H "Authorization: Bearer $SCB" -d '{oops'` | 400 | `"message":"Malformed JSON request"` |
| A8 | Body over 4 KB | `head -c 5000 /dev/zero \| tr '\0' a > big.txt; t big -X POST localhost:8095/token/issue -H "$H" -H "Authorization: Bearer $SCB" --data-binary @big.txt` | 413 | `"message":"Request body too large."` |
| A9 | Wrong method | `t get localhost:8095/token/issue` | 404 | `"message":"Not found."` |
| A10 | First issue | `t issue1 -X POST localhost:8095/token/issue -H "$H" -H "Authorization: Bearer $SCB" -d '{"type":"MOBILE","matchToken":"'$MT'"}'` | 200 | `{"token":"9784689158","created":true}` |
| A11 | Same again | repeat A10 | 200 | **same token**, `"created":false` |
| A12 | Cache header | `curl -s -D - -o /dev/null localhost:8095/health \| grep -i cache-control` | | `Cache-Control: no-store` |

Check that no response contains a submitted value: A4 to A7 must not echo `EMAIL`, `abc`, `AAAA` or `oops` back anywhere (no `rejectedValue`).

### 2.3 Rate limit

SCB was registered with 5 requests per minute. Requests that reach the rate-limit check count, including A5, A6, A10 and A11 (A2 to A4 are rejected earlier and do not). Send a few more:

```bash
for i in 1 2 3 4 5; do
  curl -s -o /dev/null -D - -X POST localhost:8095/token/issue -H "$H" -H "Authorization: Bearer $SCB" \
    -d '{"type":"MOBILE","matchToken":"'$MT'"}' | grep -E "^HTTP|Retry-After" | tr -d '\r' | paste -sd' '
done
```

**Expected:** after the fifth counted request, `429` with a `Retry-After` in seconds:

```
HTTP/1.1 200
HTTP/1.1 429  Retry-After: 55
HTTP/1.1 429  Retry-After: 55
```

NIC is not affected (limits are per bank). **Wait 60 seconds** before level 3.

### 2.4 Audit trail

```bash
sqlite3 data/registry.db "SELECT bank, action, status FROM audit ORDER BY id DESC LIMIT 5;"
sqlite3 data/registry.db "SELECT * FROM token_registry;"
```

**Expected:** one audit row per call with bank, `METHOD /path` and status only (an empty bank for 401s), and registry rows holding only `mt_...`, `MOBILE`, the token, the bank and a timestamp. **There must be no mobile number anywhere.** No `sqlite3`? Use any SQLite viewer, such as DB Browser for SQLite or DataGrip.

---

## Level 3: bank-side checks with the test client

`testing/BrokerDemo.java` plays SCB and NIC exactly as a bank's tokenization agent would, through `BrokerClient`: it validates, blinds, evaluates, unblinds and issues.

```bash
export BROKER_URL=http://127.0.0.1:8095
export SCB_KEY=$(grep -o 'tbk_[A-Za-z0-9_-]*' scb.txt) NIC_KEY=$(grep -o 'tbk_[A-Za-z0-9_-]*' nic.txt)
java -cp "$REPO/target/classes$SEP$(cat $REPO/target/cp.txt)" $REPO/testing/BrokerDemo.java
```

**Expected:**

```
SCB registers 9812345678                         -> GlobalToken[token=9690825887, created=true]
NIC registers the same number                    -> GlobalToken[token=9690825887, created=false]
NIC registers another number                     -> GlobalToken[token=9890160561, created=true]
SCB sends an invalid mobile (leading space)      -> ApiException 400: Request body is invalid. [FieldError[field=value, message=Please enter a valid mobile number.]]
SCB sends an unknown type                        -> ApiException 400: Request body is invalid. [FieldError[field=type, message=type must be one of MOBILE]]
SCB's key used with NIC's identity               -> GlobalToken[token=9690825887, created=false]
Wrong API key                                    -> ApiException 502: Token broker answered 401.
Broker unreachable                               -> ApiException 503: Token broker is unreachable.
```

| ID | Check | Pass if |
|---|---|---|
| B1 | Same number at two banks | Lines 1 and 2 have the **same token**; only the first has `created=true`. |
| B2 | Different number | Line 3 has a different token. |
| B3 | Token shape | Tokens match `9[6-8]` + 8 digits and are not the real number. |
| B4 | Invalid input | `400` on field `value`; the value is not echoed, and **no network call** is made (the audit table gets no row). |
| B5 | Wrong key | `502`, not 400: a configuration fault is never shown to a customer as "invalid number". |
| B6 | Broker down | `503`: the agent should queue and retry. |
| B7 | SCB key with "NIC identity" | **Succeeds here**, because there are no certificates in development mode. It must fail in level 5. |

Run it again: every line 1 to 3 now shows `created=false` with the same tokens (idempotent).

---

## Level 4: start-up safety guards

Stop the level 2 broker first.

| ID | Check | Command | Expected |
|---|---|---|---|
| C1 | Restart keeps tokens | `java -jar $JAR > broker.log 2>&1 &`, then rerun level 3 | log: `OPRF key fingerprint 66cad... matches the registry`; same tokens as before, `created=false`. Stop it again. |
| C2 | Wrong key is refused | `mv data/oprf-key.wrapped.json key.backup; java -jar $JAR init-key; java -jar $JAR` | refuses: `The OPRF key does not match the key this registry was built with (registry key fingerprint 66cad..., loaded key ...)` |
| C2b | Put the right key back | `mv -f key.backup data/oprf-key.wrapped.json` | (the next start works again) |
| C3 | Plain HTTP on a network interface | `HOST=0.0.0.0 java -jar $JAR` | refuses: `plain HTTP on 0.0.0.0: enable TLS ...` |
| C4 | Production mode with a dev setup | `BROKER_PRODUCTION=true java -jar $JAR` | refuses and lists **every** missing item (below) |
| C5 | Missing master key | `MASTER_KEY= java -jar $JAR` | refuses: `MASTER_KEY must be 64 hex characters ...` |
| C6 | `init-key` twice | `java -jar $JAR init-key; echo $?` | `... already exists; refusing to overwrite the OPRF key.`, exit code 1 |

C4 expected output:

```
Refusing to start in production mode:
  - TLS is off (TLS_ENABLED=true)
  - client certificates are not required (TLS_CLIENT_AUTH=need, TLS_TRUSTSTORE with the bank CA or bank certificates)
  - KEY_PROVIDER=file is for development; use KEY_PROVIDER=openbao
  - banks without a pinned client certificate (certSha256): SCB, NIC (re-add with: add-bank <CODE> --cert=<bank-cert.pem>)
```

PowerShell: set a variable for one command with `$env:HOST='0.0.0.0'; java -jar $env:JAR; Remove-Item Env:HOST`.

---

## Level 5: TLS and mTLS

### 5.1 Make test certificates (keytool, part of the JDK)

```bash
mkdir -p certs && cd certs
PW=changeit
# broker server certificate, valid for localhost / 127.0.0.1
keytool -genkeypair -alias broker -keyalg EC -groupname secp256r1 -validity 30 -dname "CN=localhost" \
  -ext "SAN=dns:localhost,ip:127.0.0.1" -keystore broker.p12 -storetype PKCS12 -storepass $PW
keytool -exportcert -rfc -alias broker -keystore broker.p12 -storepass $PW -file broker-ca.pem
# one client certificate per bank, and the broker's trust store with both
for b in scb nic; do
  keytool -genkeypair -alias $b -keyalg EC -groupname secp256r1 -validity 30 -dname "CN=${b^^}" \
    -keystore $b.p12 -storetype PKCS12 -storepass $PW
  keytool -exportcert -rfc -alias $b -keystore $b.p12 -storepass $PW -file $b.pem
  keytool -importcert -noprompt -alias $b -file $b.pem -keystore banks-trust.p12 -storetype PKCS12 -storepass $PW
done
cd ..
```

### 5.2 Pin the bank certificates

This issues **new API keys**, so the old ones stop working:

```bash
java -jar $JAR add-bank SCB --cert=certs/scb.pem | tee scb.txt
java -jar $JAR add-bank NIC --cert=certs/nic.pem | tee nic.txt
```

**Expected:** `Bank SCB saved in config/banks.json (hash only), client certificate pinned: a7b1188d...`

### 5.3 Start with TLS and mTLS (file key, not production mode yet)

```bash
export MASTER_KEY=$(cat master.txt)
PORT=8443 TLS_ENABLED=true TLS_KEYSTORE=certs/broker.p12 TLS_KEYSTORE_PASSWORD=changeit \
TLS_TRUSTSTORE=certs/banks-trust.p12 TLS_TRUSTSTORE_PASSWORD=changeit TLS_CLIENT_AUTH=need \
  java -jar $JAR > broker-tls.log 2>&1 &
sleep 10; grep "Tomcat started" broker-tls.log
```

**Expected:** `Tomcat started on port 8443 (https)`

### 5.4 Check the TLS layer with openssl

> Windows' bundled `curl.exe` (Schannel) **cannot** use these client certificates (`SEC_E_UNKNOWN_CREDENTIALS`). Use `openssl s_client`, which ships with Git for Windows, as shown here. On Linux/macOS, curl built with OpenSSL works too: `curl --cacert certs/broker-ca.pem --cert certs/scb.crt --key certs/scb.key https://localhost:8443/health`.

```bash
openssl pkcs12 -in certs/scb.p12 -passin pass:changeit -nokeys -out certs/scb.crt
openssl pkcs12 -in certs/scb.p12 -passin pass:changeit -nocerts -nodes -out certs/scb.key
req(){ printf "GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n" | \
  MSYS_NO_PATHCONV=1 openssl s_client -quiet -connect localhost:8443 -servername localhost -CAfile certs/broker-ca.pem "$@" 2>&1 | \
  grep -E "HTTP/1.1|registrySize|alert"; }
req -cert certs/scb.crt -key certs/scb.key      # D1
req                                             # D2
curl -s -w "\nHTTP %{http_code}\n" http://localhost:8443/health   # D3
```

| ID | Check | Expected |
|---|---|---|
| D1 | With SCB's certificate | `HTTP/1.1 200` and `{"status":"UP",...}` |
| D2 | Without a client certificate | `ssl/tls alert bad certificate` (the TLS handshake is refused) |
| D3 | Plain HTTP to the TLS port | `HTTP 400` with Tomcat's "requires TLS" page, and no data |

`MSYS_NO_PATHCONV=1` stops Git Bash rewriting arguments; it is harmless elsewhere.

### 5.5 Bank-side checks over mTLS

```bash
export BROKER_URL=https://localhost:8443
export SCB_KEY=$(grep -o 'tbk_[A-Za-z0-9_-]*' scb.txt) NIC_KEY=$(grep -o 'tbk_[A-Za-z0-9_-]*' nic.txt)
export SCB_P12=$PWD/certs/scb.p12 NIC_P12=$PWD/certs/nic.p12 P12_PASSWORD=changeit BROKER_CA=$PWD/certs/broker-ca.pem
java -cp "$REPO/target/classes$SEP$(cat $REPO/target/cp.txt)" $REPO/testing/BrokerDemo.java
```

**Expected:**

```
SCB registers 9812345678                         -> GlobalToken[token=9690825887, created=false]
NIC registers the same number                    -> GlobalToken[token=9690825887, created=false]
...
SCB's key used with NIC's identity               -> ApiException 502: Token broker answered 401.
Wrong API key                                    -> ApiException 502: Token broker answered 401.
Broker unreachable                               -> ApiException 503: Token broker is unreachable.
```

| ID | Check | Pass if |
|---|---|---|
| D4 | Tokens over mTLS | Same tokens as in level 3 (same key, same registry). |
| D5 | **Stolen key** (SCB's key on NIC's certificate) | Rejected (`502` caused by the broker's `401`). This is the difference from B7. |
| D6 | `http://` to a remote broker | `BROKER_URL=http://broker.internal:8095 SCB_P12= NIC_P12= java -cp ... BrokerDemo.java` fails with `Broker URL must be https:// (plain http:// is only allowed to localhost)` |

Stop the TLS broker before level 6.

---

## Level 6: full production mode with OpenBao

Uses an OpenBao **dev** server in Docker with TLS. It is in-memory and insecure, for testing only.

### 6.1 Start OpenBao

```bash
docker run -d --name tb-openbao -p 8200:8200 openbao/openbao:2 \
  server -dev -dev-tls -dev-root-token-id=root -dev-listen-address=0.0.0.0:8200
sleep 5
CA=$(docker logs tb-openbao 2>&1 | grep -o "/tmp/vault-tls[0-9]*/vault-ca.pem" | head -1)
mkdir -p prod/config && cd prod
MSYS_NO_PATHCONV=1 docker cp "tb-openbao:$CA" bao-ca.pem
bx(){ MSYS_NO_PATHCONV=1 docker exec -i -e BAO_ADDR=https://127.0.0.1:8200 -e BAO_CACERT=$CA -e BAO_TOKEN=root tb-openbao bao "$@"; }
```

### 6.2 Put the OPRF key in OpenBao and create a read-only AppRole

```bash
CMD=$(java -jar $JAR init-key --print-openbao | grep -o "kv put .*"); HEX=${CMD##*=}
bx kv put secret/token-broker oprf_private_key_hex=$HEX
printf 'path "secret/data/token-broker" { capabilities = ["read"] }\n' | bx policy write token-broker -
bx auth enable approle
bx write auth/approle/role/token-broker token_policies=token-broker token_ttl=15m
bx read -field=role_id auth/approle/role/token-broker/role-id > role-id.txt
bx write -f -field=secret_id auth/approle/role/token-broker/secret-id > secret-id.txt
cp ../config/banks.json config/          # the banks with pinned certificates from level 5
unset HEX CMD MASTER_KEY
```

**Expected:** `Success! Uploaded policy: token-broker`, `Success! Enabled approle auth method at: approle/`, `Success! Data written to: auth/approle/role/token-broker`.

### 6.3 Start in production mode

```bash
export BROKER_PRODUCTION=true PORT=8443 TLS_ENABLED=true TLS_CLIENT_AUTH=need \
  TLS_KEYSTORE=../certs/broker.p12 TLS_KEYSTORE_PASSWORD=changeit \
  TLS_TRUSTSTORE=../certs/banks-trust.p12 TLS_TRUSTSTORE_PASSWORD=changeit \
  KEY_PROVIDER=openbao BAO_ADDR=https://localhost:8200 BAO_CACERT=bao-ca.pem \
  BAO_ROLE_ID=$(cat role-id.txt) BAO_SECRET_ID_FILE=secret-id.txt
java -jar $JAR > broker-prod.log 2>&1 &
sleep 10; grep -E "token broker|Tomcat started" broker-prod.log
```

**Expected:**

```
token broker banks: SCB, NIC
token broker: production mode checks passed (TLS, mTLS, OpenBao, pinned bank certificates)
token broker: new registry bound to OPRF key fingerprint 87600f333ee478fd...
Tomcat started on port 8443 (https) with context path '/'
```

### 6.4 Checks

| ID | Check | How | Expected |
|---|---|---|---|
| E1 | Two banks, same token | rerun 5.5 (same `export`s, from the `~/tb-test` folder) | Same token for SCB and NIC; D5 still rejected. Tokens differ from level 5 because this is a new key and a new registry. |
| E2 | Wrong AppRole secret | `echo bad > bad-sid.txt; PORT=8444 BAO_SECRET_ID_FILE=bad-sid.txt java -jar $JAR` | refuses: `OpenBao AppRole login returned 400` |
| E3 | OpenBao CA not trusted | `PORT=8444 BAO_CACERT= java -jar $JAR` | refuses: `OpenBao is unreachable when logging in with AppRole: PKIX path building failed` |
| E4 | OpenBao over plain HTTP | `PORT=8444 BAO_ADDR=http://localhost:8200 java -jar $JAR` | refuses: `BAO_ADDR must be an https:// URL` |
| E5 | A bank without a pin | add `"XYZ": {"keySha256": "00...00"}` (64 zeros) to `config/banks.json`, start on port 8444 | refuses: `banks without a pinned client certificate (certSha256): XYZ`. Remove it again. |

---

## Level 7: backup, verify and restore drill

Run in `~/tb-test/prod` with the production broker from level 6 **still running** and the level 6 variables still exported.

### 7.1 Backup while running

```bash
java -jar $JAR backup backups
B=$(ls -d backups/* | head -1)
```

**Expected:**

```
Backup written to .../backups/token-broker-backup-20261204-081736Z (2 tokens).
The OPRF key is NOT included: back it up separately and never store it next to this backup.
```

### 7.2 Verify

```bash
java -jar $JAR verify-backup "$B"; echo "exit=$?"
```

**Expected:**

```
OK    registry.db hash matches
OK    banks.json hash matches
OK    SQLite integrity check: ok
OK    registry has 2 tokens (manifest: 2)
OK    configured OPRF key is the key this backup was made with (87600f333ee478fd...)
Backup verified.
exit=0
```

| ID | Check | How | Expected |
|---|---|---|---|
| F1 | Verify with the right key | above | all `OK`, exit 0 |
| F2 | Verify with the wrong key | `(cd .. && KEY_PROVIDER=file MASTER_KEY=$(cat master.txt) java -jar $JAR verify-backup "prod/$B"; echo "exit=$?")` | `FAIL configured OPRF key is NOT the key ...`, `Backup is NOT usable.`, exit 1 |
| F3 | Tampered backup | copy the backup folder, then `echo '{}' > <copy>/banks.json`, verify the copy | `FAIL banks.json is missing or changed`, exit 1 |
| F4 | Without key settings | `env -u KEY_PROVIDER -u BAO_ADDR java -jar $JAR verify-backup "$B"` | `SKIP key not checked ...` (still exit 0, so always run it with the key configured) |

### 7.3 Restore drill into a new folder

```bash
mkdir -p ../restore/data ../restore/config
cp "$B/registry.db" ../restore/data/ && cp "$B/banks.json" ../restore/config/
cp bao-ca.pem role-id.txt secret-id.txt ../restore/
cd ../restore
PORT=8445 java -jar $JAR > restore.log 2>&1 &
sleep 10; grep "OPRF key fingerprint" restore.log
cd .. && BROKER_URL=https://localhost:8445 java -cp "$REPO/target/classes$SEP$(cat $REPO/target/cp.txt)" $REPO/testing/BrokerDemo.java | head -2
```

**Expected:**

```
token broker: OPRF key fingerprint 87600f333ee478fd... matches the registry
SCB registers 9812345678                         -> GlobalToken[token=9855265617, created=false]
NIC registers the same number                    -> GlobalToken[token=9855265617, created=false]
```

**F5 passes if** the restored broker gives the **same token** as the original (E1) with `created=false`.

### 7.4 Clean up

```bash
pkill -f token-broker.jar       # Windows: stop ports 8443, 8445 (see Conventions)
docker rm -f tb-openbao
rm -rf ~/tb-test                # test keys, databases and certificates
```

---

## Level 8: sign-off checklist

Copy this into the test record. "Pass" means the actual result matched the **Expected** block.

| Area | IDs | Pass? | Tester / date | Notes |
|---|---|---|---|---|
| Automated tests (36) | L1 | | | |
| API answers and errors | A1 to A12 | | | |
| Rate limit + audit without PII | 2.3, 2.4 | | | |
| Cross-bank token, bank-side errors | B1 to B7 | | | |
| Start-up guards | C1 to C6 | | | |
| TLS / mTLS / pins / stolen key | D1 to D6 | | | |
| Production mode with OpenBao | E1 to E5 | | | |
| Backup, verify, restore | F1 to F5 | | | |

**Before production, repeat levels 5 to 7 on the real target hosts** with the real certificates, OpenBao and network (firewall, DNS names), not localhost.

## Level 9: end to end with the agent and bank vaults

`../e2e/run-e2e.sh` starts the whole system on one machine, every service in production mode: a test CA and mTLS everywhere, OpenBao and PostgreSQL in Docker, the broker, two bank vaults and two agents (SCB and NIC), the PI validation proxy in front of SCB, and `../e2e/FakeCentral.java`, a recording HTTPS stand-in for Central. It then runs `../e2e/E2eChecks.java` against them and stops everything.

**9.1 Build all four jars** (from the `Tokenization` folder; its `pom.xml` builds every module):

```bash
cd ..
token-broker-java/mvnw -f pom.xml package -DskipTests
```

**9.2 Run it** (Git Bash, Docker running, ports 15432 and 18081 to 18200 free):

```bash
e2e/run-e2e.sh
```

Expected: one `PASS` line per check, and last `END-TO-END: ALL PASSED`. Logs are in `e2e/work/logs/`.

**9.3 By hand:** `e2e/run-e2e.sh --keep` starts the same system, runs no checks and keeps it running until Ctrl+C. Send each request yourself by following `../e2e/MANUAL_TESTING.md`.

**9.4 Threshold OPRF:** `e2e/run-e2e.sh --threshold` has the three banks generate the key shares with a distributed key generation (`dkg`, any 2 needed): the whole key never exists. It then runs three share services (`BROKER_MODE=share`) and a token registry that holds no key (`BROKER_MODE=registry`) in place of the single broker. It runs every check above, plus: the registry loaded no key and is bound to the fingerprint the ceremony produced; anyone can re-verify the ceremony from its public files; the ceremony folder holds no secret; with one share service down registration still works; with two down a new customer gets 503 and a known one still works; a wrong share refuses to start. Add `--keep` to test it by hand with `../e2e/THRESHOLD_TESTING.md`. The unit-level tests are `ThresholdOprfTest`, `ThresholdBrokerTest`, `DkgTest` and `DkgCommandTest` (the last plays cheating banks). `split-key` remains for migrating an existing single-broker key without changing tokens.

What it checks:

* The same person registered at SCB and at NIC (typed differently) reaches Central as **one** token that passes Central's mobile rule. Central never receives the real number, and SCB's client gets the real number back.
* A different person gets a different token. `/agent/tokenize` gives the same token. No API key gives 401. Reveal for OTP works, and the client module's key may not reveal (403).
* The agent, the bank vault and the broker refuse a caller with no client certificate or one from an unknown CA.
* The validation proxy stops an invalid mobile (400, nothing reaches Central) and passes a valid one through to the same token.
* Backfill: a NIC customer stored under a bank-local token is moved to the global customer ID, and the mapping file records it.
* The production guards refuse unsafe bank vault and validation proxy configurations.

Not covered: the real Central (`customer-be`), whose changes are still to be made (`../ARCHITECTURE.md` §7, step 8). SMS/OTP sending is handled by each bank's existing production SMS system and is out of scope. Once Central has its changes, point the agents' Central URL at a test Central instead of `FakeCentral` and run the same checks.

## Troubleshooting the tests

| Symptom | Cause | Fix |
|---|---|---|
| `curl: (35) schannel: ... SEC_E_UNKNOWN_CREDENTIALS` | Windows curl can't use keytool's PKCS#12 client certificates | Use `openssl s_client` (5.4) or the test client. |
| Test client: `Set BROKER_URL` (or another variable) | Environment variable missing in this shell | Re-run the `export` lines of that level. |
| Test client: `error: cannot find symbol ... BrokerClient` | Classpath wrong | Use the right `SEP`, run `./mvnw package` and the `dependency:build-classpath` step in level 1. |
| All bank calls `502 ... answered 401` after level 5 | `add-bank` issued new keys | Re-read `scb.txt` / `nic.txt` into `SCB_KEY` / `NIC_KEY`. |
| `429` everywhere in level 3 | SCB's 5/min limit from level 2 | Wait 60 seconds. |
| Broker exits at once in levels 6 and 7 | Read the `Caused by: java.lang.IllegalStateException` line in the log | Usually a missing variable from 6.3, or OpenBao isn't running. |
| `docker cp` fails with a weird path in Git Bash | Git Bash path conversion | Keep `MSYS_NO_PATHCONV=1` as shown. |
