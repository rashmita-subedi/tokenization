# Manual test plan: each service alone, then the whole system (Windows PowerShell)

Use this to judge the system yourself. Parts 1 to 4 start **one service at a time**, in development mode (plain HTTP on
localhost, development keys), so you can send requests and look inside its storage. Part 5 starts **everything together**
in production mode (TLS, client certificates, OpenBao, PostgreSQL, two banks). Part 6 is the threshold variant. Part 7 is
a checklist for the trust decision.

**Everything automatically, in one command** (build, all unit tests, both end-to-end modes, one summary):

```powershell
C:\Users\User\projects\Tokenization\run-all.ps1            # or ./run-all.sh in Git Bash; --help for options
```

It ends with `ALL STAGES PASSED` (exit code 0); logs go to `run-all-logs\<date-time>\`. If a module's jar is in use
by a service you started by hand, it builds a copy in `.build\` and leaves your running services alone.

**Every command is for Windows PowerShell 5.1** (the normal "Windows PowerShell" window). Every one was run that way on
2026-12-08 (Windows 11, JDK 21, Docker 29). Tokens and keys differ on every run; the **shape** of each answer and the HTTP
status must match.

---

## 0. In every new PowerShell window

```powershell
Set-ExecutionPolicy -Scope Process Bypass -Force
. C:\Users\User\projects\Tokenization\e2e\manual-helpers.ps1
```

This loads small helpers (source: `e2e/manual-helpers.ps1`):

| Helper | What it does |
|---|---|
| `t LABEL URL [BODY] [-H @{Name='value'}] [-ContentType type]` | plain HTTP request (parts 1 to 4); with a body it POSTs. Prints the body and `[HTTP status]`, also for 4xx/5xx |
| `reg MOBILE` / `regFull MOBILE` | a registration body: short (stand-in Central, part 5) / full (the real Central) |
| `key FILE` | the `tbk_…` key that the broker's `add-bank` printed into FILE |
| `h2 DBFILE "SQL"` | query an H2 database file while its service runs |
| `Load-E2e` | part 5 and 6: loads `$SCB`, `$NIC`, `$CENTRAL`, `$BROKER`, all keys, `$WORK` |
| `c URL [BODY] [-H 'Name: value', ...] [-As identity]` | part 5 and 6: request with the client certificate (mTLS) |
| `bashrun 'commands'` | runs the few steps that drive the end-to-end shell scripts (Git Bash does the work; you stay in PowerShell) |

It also sets `$ROOT` (this folder) and `$TM` (`$HOME\tok-manual`, a scratch folder for parts 1 to 4).

Build the jars once (and after any code change):

```powershell
Set-Location $ROOT; .\token-broker-java\mvnw.cmd -q -f pom.xml package -DskipTests
```

Notes for PowerShell:
* Use `127.0.0.1`, not `localhost`: PowerShell 5.1 tries IPv6 first, and the broker listens on IPv4 only (slow, then fails).
* Variable names ignore case: `$rev` and `$REV` are the **same** variable. The guide uses distinct names.
* A service started in the foreground keeps its window busy. Use one window per service and one for requests.

---

## 1. Bank vault alone (`bank-vault`, port 8093)

**What it must do:** store a real value encrypted and give back a token; give the same token for the same value; reveal
only to the right role, with a named person (`X-Actor`), for an allowed purpose, within a usage limit; keep a tamper-evident
audit log.

**Window A** (after section 0):
```powershell
New-Item -ItemType Directory -Force "$TM\vault" | Out-Null; Set-Location "$TM\vault"
java -jar "$ROOT\bank-vault\target\bank-vault-0.1.0.jar" "--spring.datasource.url=jdbc:h2:file:./vault-db;MODE=PostgreSQL;AUTO_SERVER=TRUE"
```
Wait for `Started BankVaultApplication`. (The `--spring.datasource.url` only makes the database a file you can look into;
by default it is in memory.)

**Window B** (after section 0):
```powershell
$V   = 'http://127.0.0.1:8093'
$TOK = @{ Authorization = 'Bearer dev-tokenize-key-0000000000' }
$REV = @{ Authorization = 'Bearer dev-reveal-key-000000000000' }
$ADM = @{ Authorization = 'Bearer dev-admin-key-00000000000000' }
```

| # | Command | Expected |
|---|---|---|
| 1.1 | `t store "$V/v1/tokens" '{"type":"MOBILE","value":"9841234567"}' -H $TOK` | `{"token":"98…","created":true}  [HTTP 201]` |
| 1.2 | `t again "$V/v1/tokens" '{"type":"MOBILE","value":"9841234567"}' -H $TOK` | **same token**, `"created":false  [HTTP 200]` |
| 1.3 | `t lookup "$V/v1/lookup" '{"type":"MOBILE","value":"9841234567"}' -H $TOK` | `{"token":"<same>"}  [HTTP 200]` |
| 1.4 | `t miss "$V/v1/lookup" '{"type":"MOBILE","value":"9800000000"}' -H $TOK` | `[HTTP 404]` `NOT_STORED` (lookup never creates) |
| 1.5 | `t nokey "$V/v1/lookup" '{"type":"MOBILE","value":"9841234567"}'` | `[HTTP 401]` `Missing or invalid credentials.` |

Put the token from 1.1 in `$T` and build the reveal body:
```powershell
$T   = '9814370707'                                             # <- your token from 1.1
$sms = '{"token":"' + $T + '","purpose":"SMS_NOTIFICATION"}'
```

| # | Command | Expected |
|---|---|---|
| 1.6 | `t wrongRole "$V/v1/reveal" $sms -H ($TOK + @{ 'X-Actor' = 'alice' })` | `[HTTP 403]` `ROLE_REQUIRED` (the tokenize key can't reveal) |
| 1.7 | `t noActor "$V/v1/reveal" $sms -H $REV` | `[HTTP 400]` `header X-Actor is required` |
| 1.8 | `t reveal "$V/v1/reveal" $sms -H ($REV + @{ 'X-Actor' = 'alice' })` | `{"token":"<T>","value":"9841234567"}  [HTTP 200]` |
| 1.9 | `t purpose "$V/v1/reveal" ('{"token":"' + $T + '","purpose":"MARKETING"}') -H ($REV + @{ 'X-Actor' = 'alice' })` | `[HTTP 403]` `PURPOSE_NOT_ALLOWED` |
| 1.10 | `2..6 \| ForEach-Object { t "reveal #$_" "$V/v1/reveal" $sms -H ($REV + @{ 'X-Actor' = 'alice' }) }` | #2 to #5 `[HTTP 200]`, **#6** `[HTTP 429]` `LIMIT_REACHED` (5 per token per hour) |
| 1.11 | `t type "$V/v1/tokens" '{"type":"PASSPORT","value":"X1"}' -H $TOK` | `[HTTP 400]` `type must be one of MOBILE, ACCOUNT, NAME, EMAIL, TEXT` |
| 1.12 | `t stats "$V/v1/admin/stats" -H $ADM` | counts per type and key version |
| 1.13 | `t verify "$V/v1/admin/audit/verify" -H $ADM` | `{"valid":true,"rowsChecked":N}` |
| 1.14 | `t stats "$V/v1/admin/stats" -H $TOK` | `[HTTP 403]` |

**Look inside** (window B, while the vault runs):
```powershell
Set-Location "$TM\vault"
h2 './vault-db' "select token, pi_type, left(rawtohex(ciphertext),24) as ciphertext, left(match_key,16) as match_key from pi_vault"
h2 './vault-db' "select seq, action, token, purpose, actor, outcome, left(row_hash,16) as row_hash from audit_log"
```
**Pass:** `pi_vault` holds the token, hex ciphertext and a hash, **never** `9841234567`. The audit has one row per action
(STORE, each REVEAL with OK / PURPOSE_NOT_ALLOWED / LIMIT_REACHED), the actor `alice`, and a hash per row, never the
number. Scroll window A: `9841234567` doesn't appear in the vault's log either. The keys are in
`data\dev-keys.properties` (development only; production reads them from OpenBao).

Stop: Ctrl+C in window A.

---

## 2. Token broker alone (`token-broker-java`, port 8095)

**What it must do:** never see a mobile number (only a blinded curve point and a match token); give the same global customer ID
to every bank for the same match token; authenticate each bank; rate-limit per bank; store no PI.

**Window A:**
```powershell
New-Item -ItemType Directory -Force "$TM\broker" | Out-Null; Set-Location "$TM\broker"
$BJAR = "$ROOT\token-broker-java\target\token-broker.jar"
$b = New-Object byte[] 32; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
$env:MASTER_KEY = -join ($b | ForEach-Object { $_.ToString('x2') }); Set-Content master.txt $env:MASTER_KEY
java -jar $BJAR init-key                          # OPRF key created at data\oprf-key.wrapped.json ...
java -jar $BJAR add-bank SCB 5 100 | Tee-Object scb.txt     # SCB: 5 requests/minute, to see the rate limit quickly
java -jar $BJAR add-bank NIC | Tee-Object nic.txt
java -jar $BJAR
```
Expect `token broker banks: SCB, NIC` and `new registry bound to OPRF key fingerprint …`.

**Window B:**
```powershell
Set-Location "$TM\broker"
$B     = 'http://127.0.0.1:8095'
$SCB   = @{ Authorization = 'Bearer ' + (key scb.txt) }
$NIC   = @{ Authorization = 'Bearer ' + (key nic.txt) }
$issue = '{"type":"MOBILE","matchToken":"mt_0123456789abcdef0123456789abcdef"}'
```

| # | Command | Expected |
|---|---|---|
| 2.1 | `t health "$B/health"` | `{"status":"UP","mode":"single","registrySize":0}` |
| 2.2 | `t noKey "$B/token/issue" '{}'` | `[HTTP 401]` |
| 2.3 | `t badType "$B/token/issue" '{"type":"EMAIL","matchToken":"mt_0123456789abcdef0123456789abcdef"}' -H $SCB` | `[HTTP 400]` `type must be one of MOBILE` |
| 2.4 | `t badMt "$B/token/issue" '{"type":"MOBILE","matchToken":"abc"}' -H $SCB` | `[HTTP 400]` field `matchToken` |
| 2.5 | `t badPoint "$B/oprf/evaluate" '{"type":"MOBILE","blinded":"AAAA"}' -H $SCB` | `[HTTP 400]` field `blinded` |
| 2.6 | `t scb "$B/token/issue" $issue -H $SCB` | `{"token":"97…","created":true}` |
| 2.7 | `t nic "$B/token/issue" $issue -H $NIC` | **same token**, `"created":false` |
| 2.8 | `1..8 \| ForEach-Object { t "scb $_" "$B/token/issue" $issue -H $SCB }` | within a minute SCB gets `[HTTP 429]` `Rate limit exceeded.` |
| 2.9 | `t nicStill "$B/token/issue" $issue -H $NIC` | still `[HTTP 200]` (limits are per bank) |

None of the 400 answers echoes what you sent (`EMAIL`, `abc`, `AAAA`).

**The real bank-side exchange** (blind, evaluate, unblind, issue, exactly as an agent does). Wait 60 seconds after 2.8,
then in window B:
```powershell
Push-Location "$ROOT\token-broker-java"; .\mvnw.cmd -q dependency:build-classpath "-Dmdep.outputFile=target/cp.txt" "-Dmdep.includeScope=runtime"; Pop-Location
$env:BROKER_URL = $B; $env:SCB_KEY = key scb.txt; $env:NIC_KEY = key nic.txt
$cp = "$ROOT\token-broker-java\target\classes;" + (Get-Content "$ROOT\token-broker-java\target\cp.txt" -Raw).Trim()
java -cp $cp "$ROOT\token-broker-java\testing\BrokerDemo.java" 2>&1 | Where-Object { "$_" -notmatch '^SLF4J' }
```
(The `-D…` arguments must be in quotes, or PowerShell splits them at the dot.) Expected:
```
SCB registers 9812345678                         -> GlobalToken[token=9890818520, created=true]
NIC registers the same number                    -> GlobalToken[token=9890818520, created=false]
NIC registers another number                     -> GlobalToken[token=9650904934, created=true]
SCB sends an invalid mobile (leading space)      -> ApiException 400: ... Please enter a valid mobile number.
SCB sends an unknown type                        -> ApiException 400: ... type must be one of MOBILE
SCB's key used with NIC's identity               -> GlobalToken[token=9890818520, created=false]
Wrong API key                                    -> ApiException 502: Token broker answered 401.
Broker unreachable                               -> ApiException 503: Token broker is unreachable.
```
(The "SCB's key with NIC's identity" line succeeds here because development mode has no certificates. Part 5, check 5.7,
shows it refused once certificates are pinned.)

**Look inside:**
```powershell
sqlite3 -header data/registry.db "select * from token_registry"
sqlite3 data/registry.db "select bank, action, status from audit order by id desc limit 8"
(Select-String -Path data\registry.db -Pattern 9812345678 -SimpleMatch).Count          # 0
```
**Pass:** the registry holds only `mt_…`, the type, the token, the bank and a time. **No mobile number anywhere.**
(`sqlite3` not found? Skip it, or open `data\registry.db` in DB Browser for SQLite.)

Stop: Ctrl+C in window A.

---

## 3. Tokenization agent alone (`tokenization-agent`, port 8091)

The agent uses its **embedded** vault (development only) and **no broker**, so tokens are bank-local here.

**Window A**, Central on 8081. Pick one:

*Option 1, the stand-in* (records everything; `GET /__received` lists it):
```powershell
java "$ROOT\e2e\FakeCentral.java" 8081
```

*Option 2, the real Central* (`C:\Workspace\foneloan-customer-be`, `develop` profile: `pki-enabled: N`, MySQL
`foneloan_central_v3_toktest` on localhost:3306). It also needs Redis and RabbitMQ:
```powershell
New-Item -ItemType Directory -Force $TM | Out-Null
Set-Content "$TM\rabbit.conf" 'loopback_users = none' -Encoding ascii        # lets the guest user connect from Windows
docker run -d --name central-redis  -p 6379:6379 redis:7
docker run -d --name central-rabbit -p 5672:5672 -v "$TM\rabbit.conf:/etc/rabbitmq/conf.d/90-loopback.conf" rabbitmq:3
Set-Location C:\Workspace\foneloan-customer-be
.\mvnw.cmd spring-boot:run "-Dspring-boot.run.arguments=--spring.profiles.active=develop" | Tee-Object "$TM\central.log"
```
Wait for `Started FoneloanCustomerApplication`.

**Window C**, the agent:
```powershell
New-Item -ItemType Directory -Force "$TM\agent" | Out-Null; Set-Location "$TM\agent"
java -jar "$ROOT\tokenization-agent\target\tokenization-agent-0.1.0.jar" --agent.central.base-url=http://127.0.0.1:8081
```
Wait for `Started TokenizationAgentApplication`.

**Window B:**
```powershell
$A  = 'http://127.0.0.1:8091'
$C  = 'http://127.0.0.1:8081'
$TK = @{ Authorization = 'Bearer dev-agent-tokenize-key-000000000' }
$RV = @{ Authorization = 'Bearer dev-agent-reveal-key-0000000000' }
```

**What Central received:**
* Option 1: `t central "$C/__received"`
* Option 2 (the real Central logs every request body):
  ```powershell
  (Select-String -Path "$TM\central.log" -Pattern 'REQUEST BODY' | Select-Object -Last 1).Line -replace '.*REQUEST BODY >>>>>  ', ''
  (Select-String -Path "$TM\central.log" -Pattern '9841234567|Sharma|ram@example.com|22334455436').Count     # 0 for traffic through the agent
  ```

With option 2, use `regFull` instead of `reg` below (the real Central needs the full body).

| # | Command | Expected |
|---|---|---|
| 3.1 | `t bad "$A/v4/customer/registration" (reg 12345)` | `[HTTP 400]` `Please enter a valid mobile number.` |
| 3.2 | `t bad2 "$A/v4/customer/registration" '{"customerNumber":"9841234567","email":"bad","accountNumber":"#!"}'` | `[HTTP 400]`, two `apiErrors` (email, accountNumber) |
| 3.3 | what Central received | nothing new: **rejected requests never reach Central** |
| 3.4 | `t ok "$A/v4/customer/registration" (reg 9841234567)` | option 1: `[HTTP 200]` with the **real** values (the bank's client gets them back). Option 2: Central's own answer (see below) |
| 3.5 | what Central received | `customerNumber` another 10-digit number, names `TKN…`, account `TK…`, email `…@token.invalid`, address `TKT-…`; **no** `9841234567`, `Ram`, `Sharma` |
| 3.6 | `t fmt "$A/v4/customer/registration" (reg '+977 984-123-4567')`, then what Central received | same token as 3.5 (formatting is normalised) |
| 3.7 | `t txt "$A/v4/customer/registration" 'customerNumber=9841234567' -ContentType 'text/plain'` | `[HTTP 415]` (a body it can't read is refused, not forwarded) |
| 3.8 | `t nokey "$A/agent/tokenize" '{"type":"MOBILE","value":"9841234567"}'` | `[HTTP 401]` |
| 3.9 | `t tok "$A/agent/tokenize" '{"type":"MOBILE","value":"9841234567"}' -H $TK` | `{"token":"<the token from 3.5>"}` |

```powershell
$T  = '9899643416'                                              # <- your token from 3.9
$sv = '{"token":"' + $T + '","purpose":"SUPPORT_VIEW"}'
```

| # | Command | Expected |
|---|---|---|
| 3.10 | `t reveal "$A/agent/reveal" $sv -H ($RV + @{ 'X-Actor' = 'support-desk' })` | `{"value":"9841234567",…}  [HTTP 200]` |
| 3.11 | `t purpose "$A/agent/reveal" ('{"token":"' + $T + '","purpose":"MARKETING"}') -H ($RV + @{ 'X-Actor' = 'support-desk' })` | `[HTTP 403]` `Purpose 'MARKETING' is not allowed` |
| 3.12 | `t noActor "$A/agent/reveal" $sv -H $RV` | `[HTTP 400]` `X-Actor is required` |
| 3.13 | `t wrongKey "$A/agent/reveal" $sv -H ($TK + @{ 'X-Actor' = 'x' })` | `[HTTP 403]` |

**Look inside:**
```powershell
Set-Location "$TM\agent"
h2 './data/bank-vault' "select token, pi_type, left(rawtohex(ciphertext),24) as c from pi_vault"
h2 './data/bank-vault' "select action, pi_type, token, purpose, actor, outcome from audit_log order by id desc limit 8"
```
**Pass:** ciphertext only; the audit shows the SUPPORT_VIEW reveal as `OK` and MARKETING as `DENIED`, with the actor.

**Central down:** Ctrl+C in window A, then `t down "$A/v4/customer/registration" (reg 9841234567)` →
`[HTTP 503]` `Could not connect to external service…`. Start window A again for part 4.

**The real Central, as of 2026-12-08:** through the agent it received
`"customerNumber":"9878903964","email":"tke9o5sapm69wl2cwm@token.invalid","accountName":"TKNDSDXLNHOTU","accountNumber":"TKBJESI8FC90XN2Z","firstName":"TKNCPWGOSEZRT",…,"address":"TKT-251ZST91RHR8VO3L"`
and none of the real values. It then answered `[HTTP 400]` *"We seem to be having some trouble…"*
(`bank_details_not_found`): bank `NARBNPKA` is not set up in `foneloan_central_v3_toktest`. A successful registration also
needs Central's CBS connector (`foneloan-cbs-connect-v2`), because registration opens an account in CBS. Once it
succeeds, also check Central's customer table in MySQL: the token is there, the real number is not.

Leave Central (window A) running; stop the agent (Ctrl+C in window C).

---

## 4. PI validation proxy alone (`pi-validation`, port 8092)

**What it must do:** refuse invalid PI before it goes anywhere, and forward valid requests **unchanged**. It does **not**
tokenize, so on its own (in front of Central) it passes the real number through. That is why production requires it in
front of the agent (part 5).

**Window C** (its default port is 8093, the vault's, so set it):
```powershell
java -jar "$ROOT\pi-validation\target\pi-validation-0.1.0.jar" --server.port=8092 --central.base-url=http://127.0.0.1:8081
```

**Window B:**
```powershell
$P = 'http://127.0.0.1:8092'
```
Note how many requests Central has received so far (option 1: count the entries in `t central "$C/__received"`; option 2:
`(Select-String -Path "$TM\central.log" -Pattern 'REQUEST BODY').Count`). Use `regFull` with the real Central.

| # | Command | Expected |
|---|---|---|
| 4.1 | `t bad "$P/v4/customer/registration" (reg 12345)` | `[HTTP 400]`, and **no** `rejectedValue` in the answer |
| 4.2 | `t letters "$P/v4/customer/registration" (reg 98abc45567)` | `[HTTP 400]` (letters are not stripped) |
| 4.3 | `t number "$P/v4/customer/registration" '{"customerNumber":123}'` | `[HTTP 400]` (a number is checked like text) |
| 4.4 | `t mismatch "$P/v4/customer/registration" (reg 9841234567) -H @{ 'X-Bank-Code' = 'OTHER' }` | `[HTTP 400]` field `bankCode` |
| 4.5 | `t text "$P/v4/customer/registration" 'x' -ContentType 'text/plain'` | `[HTTP 415]` |
| 4.6 | `t noVersion "$P/customer/registration" (reg 9841234567)` | `[HTTP 404]` (only `/v1/…`, `/v4/…` are forwarded) |
| 4.7 | `t query "$P/v4/customer/detail?customerNumber=123"` | `[HTTP 400]` (query strings are checked too) |
| 4.8 | count again | **unchanged**: none of 4.1 to 4.7 reached Central |
| 4.9 | `t valid "$P/v4/customer/registration" (reg 9841234567)`, then what Central received | Central got `"customerNumber":"9841234567"`: real PI, **as designed** for this proxy alone |

Stop everything from parts 1 to 4 (Ctrl+C in each window). With the real Central also
`docker rm -f central-redis central-rabbit`. Delete the scratch folder when done: `Remove-Item -Recurse -Force $TM`.

---

## 5. The whole system together (production mode)

`run-e2e.sh` starts two banks (SCB and NIC), each with an agent and a vault on PostgreSQL, keys in OpenBao, the broker,
the validation proxy in front of SCB's agent, and a stand-in Central. **Everything is on TLS with client certificates.**
It is a shell script; PowerShell runs it through Git's `bash.exe` (`$BASH`, set by the helpers). Docker must be running.

**First, the automated proof** (about 3 minutes):
```powershell
Set-Location $ROOT; & $BASH e2e/run-e2e.sh          # ends with: END-TO-END: ALL PASSED   (28 checks; --threshold: 42)
```

**Then by hand. Window 1:**
```powershell
Set-Location $ROOT; & $BASH e2e/run-e2e.sh --keep   # wait for "Press Ctrl+C here to stop everything."
```
**Window 2** (after section 0; again after every restart of window 1, because keys and certificates are new each run):
```powershell
Load-E2e                  # Loaded 72 values ($SCB, $NIC, $VALIDATION, $CENTRAL, $BROKER, ...)
```
`c` sends a request with the bank client module's certificate. `-As agent-scb`, `-As agent-nic`, `-As rogue` (a certificate
from an unknown CA) or `-As none` (no certificate) changes who is calling.

| # | What | Command | Pass when |
|---|---|---|---|
| 5.1 | One person, two banks | `c "$SCB/v4/customer/registration" (reg 9841234567)`<br>`c "$NIC/v4/customer/registration" (reg '+977 984-123-4567')`<br>`(c "$CENTRAL/__received") -join '' \| Select-String '"customerNumber":"[0-9]*"' -AllMatches \| ForEach-Object { $_.Matches.Value }` | both `[HTTP 200]` showing the real number; Central got **two different** `customerNumber` tokens (one per bank); list `"globalCustomerId":"[0-9]*"` the same way: **the same ID twice** |
| 5.2 | Central never sees the number | `((c "$CENTRAL/__received") -join '' \| Select-String 9841234567 -AllMatches).Matches.Count` | `0` |
| 5.3 | Different person | `c "$SCB/v4/customer/registration" (reg 9847654321)`, then the 5.1 listing | the last `globalCustomerId` is **different** |
| 5.4 | Both agents agree | `c "$SCB/agent/tokenize" '{"type":"MOBILE","value":"9841234567"}' -H "Authorization: Bearer $AGENT_TOKENIZE_KEY"`, same with `$NIC` | different `token` (bank tokens), the **same** `globalCustomerId` at both |
| 5.5 | Reveal rules | `c "$SCB/agent/reveal" '{"token":"<T>","purpose":"OTP"}' -H "Authorization: Bearer $AGENT_REVEAL_KEY", 'X-Actor: otp-sender'` | the real number; with `$AGENT_TOKENIZE_KEY` `[HTTP 403]`; without `X-Actor` `[HTTP 400]` |
| 5.6 | No / unknown certificate | `c "$SCB/agent/tokenize" '{}' -As none`, `c "$SCB/agent/tokenize" '{}' -As rogue`, `c "$VAULT_SCB/v1/lookup" '{}' -As none`, `c "$BROKER/oprf/evaluate" '{}' -As none` | `[TLS REFUSED] … bad_certificate` |
| 5.7 | Stolen broker key | `c "$BROKER/oprf/evaluate" '{}' -H "Authorization: Bearer $BROKER_KEY_SCB"` | `[HTTP 401]`: SCB's key only works with SCB's certificate |
| 5.8 | Proxy in front of the agent | `c "$VALIDATION/v4/customer/registration" (reg 12345)` → `[HTTP 400]`; `c "$VALIDATION/v4/customer/registration" (reg 9841234567)` → `[HTTP 200]`, and Central's last token is the 5.1 token | invalid never reaches Central; valid arrives **tokenized** |
| 5.9 | Vault holds ciphertext | `docker exec e2e-pg psql -U postgres -d vault_scb -c "select token, pi_type, left(encode(ciphertext,'hex'),24) as ciphertext from pi_vault"` | tokens and hex only |
| 5.10 | Audit chain intact | `c "$VAULT_SCB/v1/admin/audit/verify" -H "Authorization: Bearer $VAULT_ADMIN_KEY_SCB" -As agent-scb` | `{"valid":true,…}` |
| 5.11 | Broker holds no PI | `sqlite3 -readonly -header "$WORK/broker/data/registry.db" "select token, issued_by from token_registry"` | tokens and bank codes only |

**5.12 Backfill** (a NIC customer stored before cross-bank matching keeps its bank token and gets its global customer ID):
```powershell
c "$VAULT_NIC/v1/tokens" '{"type":"MOBILE","value":"9849999999","token":"9600000123"}' -H "Authorization: Bearer $VAULT_AGENT_KEY_NIC" -As agent-nic
bashrun 'env $NIC_ENV java -jar "$AGENT_JAR" backfill --out="$WORK/nic-mapping.csv" "${AGENT_ARGS[@]}" 2>&1 | grep -vE "^\s*$|INFO|WARN"; cat "$WORK/nic-mapping.csv"'
c "$SCB/agent/tokenize" '{"type":"MOBILE","value":"9849999999"}' -H "Authorization: Bearer $AGENT_TOKENIZE_KEY"
c "$NIC/agent/tokenize" '{"type":"MOBILE","value":"9849999999"}' -H "Authorization: Bearer $AGENT_TOKENIZE_KEY"
```
Pass: `Assigned: 1`, the file holds `9600000123,<global customer ID>`; NIC still answers `token` `9600000123`, and both banks answer the same `globalCustomerId`.

**5.13 Unsafe start-up refused** (each prints its reason and exits):
```powershell
bashrun 'env $SCB_ENV PORT=18999 TLS_ENABLED=false java -jar "$AGENT_JAR" "${AGENT_ARGS[@]}" 2>&1 | grep -m1 -o "TLS_ENABLED=true.*"'
bashrun 'env $SCB_ENV PORT=18999 java -jar "$AGENT_JAR" "${AGENT_ARGS[@]}" --agent.vault.mode=embedded 2>&1 | grep -m1 -o "VAULT_MODE=remote.*"'
```

**5.14 Broker down** (do this last; it doesn't come back on its own):
```powershell
$n = ((c "$CENTRAL/__received") -join '' | Select-String customerNumber -AllMatches).Matches.Count
Get-CimInstance Win32_Process -Filter "Name='java.exe'" | Where-Object { $_.CommandLine -like '*token-broker.jar*' } | ForEach-Object { Stop-Process -Id $_.ProcessId }
c "$SCB/v4/customer/registration" (reg 9812121212) | Select-Object -Last 1     # new customer: [HTTP 503]
c "$SCB/v4/customer/registration" (reg 9841234567) | Select-Object -Last 1     # known customer: [HTTP 200] (token from the vault)
((c "$CENTRAL/__received") -join '' | Select-String customerNumber -AllMatches).Matches.Count - $n       # 1: only the known one reached Central
```

**Stop:** Ctrl+C in window 1 (stops every service and removes the `e2e-bao` and `e2e-pg` containers). If window 1 was
closed some other way:
```powershell
docker rm -f e2e-bao e2e-pg
Get-CimInstance Win32_Process | Where-Object { $_.Name -in 'bash.exe','java.exe' -and $_.CommandLine -like '*Tokenization*' -and $_.CommandLine -notlike '*jdks*' } | ForEach-Object { Stop-Process -Id $_.ProcessId }
```

---

## 6. Threshold mode (no single service holds the OPRF key)

The three banks generate the key with a distributed key generation (DKG): each ends up with only its own share, and the
whole key never exists anywhere. Any 2 of the 3 share services' answers are combined by the agent. The registry holds no
key.

```powershell
Set-Location $ROOT; & $BASH e2e/run-e2e.sh --threshold          # automated: END-TO-END: ALL PASSED
Set-Location $ROOT; & $BASH e2e/run-e2e.sh --threshold --keep   # window 1, for the steps below
```
**Window 2:** `Load-E2e` (97 values), then:

**6.0 Watch the blinded exchange step by step.** `Oprf-Walkthrough` does exactly what an agent does for a new mobile
number, against the real share services and registry, and prints every value: the normalised number, the curve point P,
the secret r, the blinded B = r × P, the exact request body sent (only B), each share's answer kᵢ × B with its proof
check, the combination of any 2 answers, the unblinded match token, the same steps as NIC with its own r′, the
registry's global customer ID, and a tampered answer being refused.
```powershell
Oprf-Walkthrough '+977 984-123-4567'
c "$SCB/agent/tokenize" '{"type":"MOBILE","value":"9841234567"}' -H "Authorization: Bearer $AGENT_TOKENIZE_KEY"
c "$NIC/agent/tokenize" '{"type":"MOBILE","value":"+977 984-123-4567"}' -H "Authorization: Bearer $AGENT_TOKENIZE_KEY"
(Select-String -Path "$WORK/logs/share-*.log","$WORK/logs/registry.log" -Pattern 9841234567 -SimpleMatch).Count
sqlite3 -readonly -header "$WORK/share-scb/data/registry.db" "select bank, action, status from audit order by id desc limit 4"
```
Pass: step 5 says the body contains the number `NO`; steps 6 and 11 say `VALID` then `INVALID`; all pairs in step 7 give
the same k × B; SCB's and NIC's B differ but their match tokens are `SAME`; both agents answer the token from step 10;
the share and registry logs mention the number `0` times; a share service's audit holds only bank, path and status.

| # | What | Command | Pass when |
|---|---|---|---|
| 6.1 | The key ceremony (DKG) | `Get-Content "$WORK/logs/dkg.log"`; `Get-ChildItem "$WORK/ceremony"`; `Get-Content $SHARES_FILE` | every bank ran keys, round1-3; the folder holds only public, signed files; `shares.json` has `threshold: 2`, the group public key and one public share per bank: **no secrets** |
| 6.1a | Audit the ceremony | `java -jar "$ROOT	oken-broker-java	arget	oken-broker.jar" dkg finish "--dir=$WORK/ceremony"` | `matches the ceremony transcript` and the same key fingerprint as `$KEY_FINGERPRINT` |
| 6.2 | No whole key anywhere | `docker exec -e BAO_ADDR=https://127.0.0.1:8200 -e BAO_CACERT=$BAO_CA -e BAO_TOKEN=root e2e-bao bao kv list secret/` | `token-broker-share-b3`, `-nic`, `-scb`, and **no** `token-broker` |
| 6.3 | Who runs in which mode | `c "$REGISTRY/health"`; `c "$SHARE_NIC/health" -As agent-scb` | `"mode":"registry"`; `"mode":"share","shareIndex":2` |
| 6.4 | Same person, two banks | 5.1 and 5.2 again | two identical tokens; the number count is `0` |
| 6.5 | One share down | `bashrun 'kill $SHARE_PID_B3'`; `c "$SCB/v4/customer/registration" (reg 9861000001) \| Select-Object -Last 1` | `[HTTP 200]` (SCB + NIC are 2 of 3) |
| 6.6 | Two shares down | `bashrun 'kill $SHARE_PID_NIC'`; `c "$SCB/v4/customer/registration" (reg 9861000002) \| Select-Object -Last 1` | `[HTTP 503]`, nothing sent to Central |
| 6.7 | Known customer still works | `c "$SCB/v4/customer/registration" (reg 9841234567) \| Select-Object -Last 1` | `[HTTP 200]` (token from SCB's vault) |
| 6.8 | Why it failed | `(Select-String -Path "$WORK/logs/agent-scb.log" -Pattern 'Token broker failed' \| Select-Object -Last 1).Line` | `… 1 of the 2 needed answered validly (NIC: unreachable; B3: unreachable)` |

**6.9 Bring NIC back** in a **third** window (after section 0 and `Load-E2e`); leave it running:
```powershell
bashrun 'bash "$WORK/share-nic.sh"'
```
When it logs `Started TokenBrokerApplication`, repeat 6.6 in window 2: now `[HTTP 200]`.

**6.10 A wrong share refuses to start:**
```powershell
bashrun 'bash "$WORK/share-b3.sh" --broker.share-index=2 --server.port=18999 --broker.db-file="$WORK/try.db" 2>&1 | grep -o "The loaded key share is not share 2.*" | head -1'
```
Pass: `The loaded key share is not share 2 (NIC) of the share directory: …`

**6.11 A dishonest bank is caught by its proof.** Stop the NIC share service from 6.9 (Ctrl+C in window 3), then start a
"rogue" B3 with a different key in window 3:
```powershell
bashrun @'
bao kv put secret/token-broker-rogue oprf_private_key_hex="$(java -jar "$BROKER_JAR" init-key --print-openbao | grep -o 'kv put .*' | sed 's/.*=//')"
bash "$WORK/share-b3.sh" --broker.production=false --broker.shares-file= --broker.openbao.path=token-broker-rogue --broker.db-file="$WORK/share-b3/rogue.db"
'@
```
Then in window 2:
```powershell
c "$SCB/v4/customer/registration" (reg 9861000099) | Select-Object -Last 1      # [HTTP 503]: the rogue's answer is refused
(Select-String -Path "$WORK/logs/agent-scb.log" -Pattern 'Token broker failed' | Select-Object -Last 1).Line   # ... B3: invalid proof ...
c "$SCB/v4/customer/registration" (reg 9841234567) | Select-Object -Last 1      # [HTTP 200]: known customer still fine
```

**Stop:** Ctrl+C in window 1 and in window 3. Leftovers: the commands at the end of part 5.

---

## 7. Trust checklist

Tick each one as you see it with your own eyes:

| Claim | Where you saw it |
|---|---|
| Central never receives a real mobile number, name, account or email | 3.5 (stand-in and real Central), 5.2 |
| The same person at two banks gets the same token at Central | 2.7, 5.1, 5.4, 6.4 |
| Different people get different tokens | 5.3 |
| Invalid PI is refused before it leaves the bank | 3.1–3.3, 4.1–4.8, 5.8 |
| The broker never sees a number and stores none | part 2 (look inside), 5.11 |
| Stored values are encrypted; the audit log is tamper-evident | part 1 (look inside), 1.13, 5.9, 5.10 |
| Reveal needs the right role, a named actor, an allowed purpose, and is rate-limited | 1.6–1.10, 3.10–3.13, 5.5 |
| Nobody connects without a trusted certificate; a stolen key alone is useless | 5.6, 5.7 |
| Broker outage fails safe (503, nothing sent to Central, no bank-local token) | 5.14, 6.6 |
| No single service holds the whole OPRF key, and a dishonest share is caught | 6.1, 6.2, 6.11 |
| Unsafe production configuration refuses to start | 5.13, 6.10 |

**Found while preparing this guide (2026-12-08), not fixed:**

1. **The agent echoes rejected PI to its caller.** On `/v4/**`, an invalid value comes back in the 400 answer as
   `rejectedValue` (3.1 shows `"rejectedValue":"12345"`). It goes only to the bank's own client, never to Central or the
   logs, but ARCHITECTURE.md §6 says "Validation errors never echo the value". pi-validation does not echo (4.1).
   The code is in `tokenization-agent/.../proxy/PayloadTransformer.java` (lines 74, 84, 111).
2. **pi-validation's default port is 8093**, the same as the bank vault's, while its README says 8092.
3. **The real Central is not ready for a full registration in the test database**: bank `NARBNPKA` is missing in
   `foneloan_central_v3_toktest`, and registration also needs the CBS connector (part 3, option 2).
4. **Central's HMAC request signature covers the body.** `customer-be` itself never checks it (probably the gateway does).
   If the gateway checks a signature made over the real-PI body, it will fail once the agent has swapped in tokens.
   Confirm with the gateway before go-live.

**What this plan cannot prove** (needs people outside this folder):
- Central's go-live changes (PRODUCTION.md §7), on the real Central with real bank data.
- An independent cryptography review of the OPRF and threshold code, and the legal basis for cross-bank matching
  (ARCHITECTURE.md §1, item 8).
- Behaviour under real load, high availability of the broker, and real key-custody procedures.
