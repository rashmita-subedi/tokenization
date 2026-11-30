# Testing the tokenization agent from the terminal

This guide checks, step by step, that the agent really sits between the client and central:

```
client (PowerShell) ──▶ :8091 tokenization agent ──▶ :8081 foneloan-customer-be (central)
                         validate real PI               sees tokens only
                         tokenize / reveal
```

All commands are **Windows PowerShell**. Run them from the project folder unless a step says otherwise:

```powershell
cd C:\Users\User\projects\Tokenization\tokenization-agent
```

---

## 0. Automated tests (no central needed)

```powershell
.\mvnw.cmd test
```

Expected: `Tests run: 10, Failures: 0, Errors: 0` and `BUILD SUCCESS`.
These tests start a fake central and cover tokenization, reveal, key rotation, the v4 error envelope,
malformed JSON, central 404s and central being down. If this fails, fix it before going further.

---

## 1. Start central (`foneloan-customer-be`) on port 8081

Central must be **foneloan-customer-be**, not `foneloan-biz-be`. Both default to port 8081, and biz-be has no
`/v4/customer/registration` route, so you get a 404.

- Use the `develop` profile. It has `pki-enabled: N`, and the agent must see plain JSON.
- Start it on **8081**: in IntelliJ, add `--server.port=8081` to the run configuration's *Program arguments*, or:

```powershell
cd C:\Workspace\foneloan-customer-be
.\mvnw.cmd spring-boot:run "-Dspring-boot.run.arguments=--server.port=8081 --spring.profiles.active=develop"
```

Check it is up (new terminal):

```powershell
C  # True
```

---

## 2. Start the agent on port 8091, pointing at central

New terminal:

```powershell
cd C:\Users\User\projects\Tokenization\tokenization-agent
.\mvnw.cmd spring-boot:run "-Dspring-boot.run.arguments=--agent.central.base-url=http://localhost:8081"
```

Wait for `Started TokenizationAgentApplication`. Then, in another terminal:

```powershell
Invoke-RestMethod http://localhost:8091/actuator/health      # status : UP
```

To see what each port is (should be two different java processes):

```powershell
Get-NetTCPConnection -State Listen -LocalPort 8081,8091 |
  ForEach-Object { "$($_.LocalPort) -> pid $($_.OwningProcess)" }
```

---

## 3. Load the request helper

Run this in every new PowerShell window you test from:

```powershell
. C:\Users\User\projects\Tokenization\tokenization-agent\scripts\Send-Agent.ps1
```

If you get *"running scripts is disabled"*, run `Set-ExecutionPolicy -Scope Process Bypass` first.

`Send-Agent <path> <json> [headers]` posts JSON to the agent and prints the status code and body. It shows
4xx/5xx bodies too. Build bodies with `ConvertTo-Json -Compress` instead of pasting long JSON lines. Pasted
lines can wrap and add a newline inside a string, which gives a `Malformed JSON request` error.

---

## 4. Request validation (rejected by the agent, central never called)

Every case below must return **400** in the v4 `ServerResponse` envelope:

```json
{"status":"BAD_REQUEST","statusCode":400,"series":"CLIENT_ERROR","code":41,"phrase":"Validation error",
 "message":"Request body is invalid.",
 "error":{"title":"ERROR","message":"Request body is invalid.",
          "apiErrors":[{"field":"...","rejectedValue":"...","message":"..."}]},
 "timestamp":"27-11-2026 10:15:02 AM"}
```

```powershell
$url = '/v4/customer/registration'

# 4.1 Mobile number too long (11 digits) -> "Please enter a valid mobile number."
Send-Agent $url (@{ bankCode='SCB'; customerNumber='98765004517' } | ConvertTo-Json -Compress)

# 4.2 Wrong prefix (must start 96/97/98)
Send-Agent $url (@{ bankCode='SCB'; customerNumber='9545567548' } | ConvertTo-Json -Compress)

# 4.3 Invalid account number -> "Invalid account number"
Send-Agent $url (@{ accountNumber='ACC#12!' } | ConvertTo-Json -Compress)

# 4.4 Invalid email -> "Invalid Email"
Send-Agent $url (@{ email='john@x' } | ConvertTo-Json -Compress)

# 4.5 Name longer than 255 characters
Send-Agent $url (@{ firstName=('A' * 256) } | ConvertTo-Json -Compress)

# 4.6 Several errors at once -> 3 entries in error.apiErrors
Send-Agent $url (@{ customerNumber='1'; email='bad'; accountNumber='#' } | ConvertTo-Json -Compress)

# 4.7 Nested field -> field "applicants[0].mobileNumber"
Send-Agent $url '{"applicants":[{"mobileNumber":"123"}]}'

# 4.8 Malformed JSON -> message "Malformed JSON request"
Send-Agent $url "{`"customerNumber`":`"98765`n00451`"}"
```

**How to prove central was not called:** central's console shows **no new request log line** for any of these.

---

## 5. Valid registration (goes through to central with tokens)

```powershell
$body = [ordered]@{
  bankCode       = 'SCB'
  customerNumber = '9876500451'
  accountNumber  = '14567845617'
  firstName      = 'John'
  middleName     = 'A'
  lastName       = 'Doe'
  gender         = 'Male'
  address        = '123 Main Street, City, Country'
  branchName     = 'Main Branch'
  branchCode     = 'BR001'
  accountName    = 'John Doe'
  accountType    = 'Savings'
  channel        = 'MOBILE_BANKING'
  email          = 'john@example.com'
} | ConvertTo-Json -Compress

Send-Agent '/v4/customer/registration' $body
# If central needs auth:  Send-Agent '/v4/customer/registration' $body @{ Authorization = '...' }
```

Expected:

- The response is **central's** answer (200, or a central business/validation error) in the v4 envelope.
- Any PI in the response is shown as **real values** (`John`, `9876500451`, ...), because the agent reveals tokens on the way back.
- `bankCode` `SCB` must exist in central's bank setup; otherwise central returns its own error. That error still passing through means the proxy works.

### 5.1 Check that central only received tokens

In **central's console log** (request body logging), the same request must show tokens, not real values:

| Field | Real value sent | What central must see |
|---|---|---|
| `customerNumber` | `9876500451` | another 10-digit `9[6-8]xxxxxxxx` number |
| `accountNumber` | `14567845617` | `TK` + 14 chars |
| `firstName` / `middleName` / `lastName` / `accountName` | `John` / `A` / `Doe` / `John Doe` | `TKN` + 10 letters |
| `email` | `john@example.com` | `tk…@token.invalid` |
| `address` | `123 Main Street…` | `TKT-…` |
| `bankCode`, `gender`, `branchName`, `branchCode`, `accountType`, `channel` | unchanged | unchanged |

To find which token central got for the mobile number, ask the agent. The same value always maps to the same token:

```powershell
$t = Invoke-RestMethod -Method Post http://localhost:8091/agent/tokenize -ContentType 'application/json' `
     -Body (@{ type='MOBILE'; value='9876500451' } | ConvertTo-Json)
$t.token          # this is the customerNumber stored in central's DB
```

Search central's customer table for that token. It must be there, and `9876500451` must **not** be there.

### 5.2 Same customer, same token (customer identity is preserved)

```powershell
# formatted differently but the same number -> normalized to the same token
Send-Agent '/v4/dashboard/detail' (@{ bankCode='SCB'; customerNumber='+977 987-650-0451' } | ConvertTo-Json -Compress)
```

In central's log, `customerNumber` must be **the same token** as in step 5.1.

---

## 6. Central errors come back in the v4 envelope

```powershell
# 6.1 Central's own validation (agent passes, central rejects: channel missing)
$noChannel = $body | ConvertFrom-Json; $noChannel.PSObject.Properties.Remove('channel')
Send-Agent '/v4/customer/registration' ($noChannel | ConvertTo-Json -Compress)
# -> 400 from central, code 41, apiErrors contains "channel"

# 6.2 Path that central does not have
Send-Agent '/v4/does/not/exist' '{}'
# -> 404, code 41, "No API found for POST /v4/does/not/exist." (no stack trace)
```

```powershell
# 6.3 Central down: stop central (Ctrl+C in its terminal), then:
Send-Agent '/v4/customer/registration' $body
# -> 503, code 50, "Could not connect to external service at the moment.Please try in some time."
```

Start central again afterwards.

---

## 7. Bank-side reveal policy

```powershell
$token = $t.token   # from step 5.1

# Allowed purpose -> real value
Invoke-RestMethod -Method Post http://localhost:8091/agent/reveal -ContentType 'application/json' `
  -Headers @{ 'X-Actor' = 'qa-tester' } -Body (@{ token=$token; purpose='SUPPORT_VIEW' } | ConvertTo-Json)
# -> value : 9876500451

# Purpose not in agent.reveal.allowed-purposes -> 403
Send-Agent '/agent/reveal' (@{ token=$token; purpose='MARKETING' } | ConvertTo-Json -Compress)
```

---

## 8. Vault and audit log (optional)

The agent stores tokens in an H2 file DB (`./data/bank-vault`). `AUTO_SERVER=TRUE` lets you query it while
the agent is running:

```powershell
$h2 = "$env:USERPROFILE\.m2\repository\com\h2database\h2\2.3.232\h2-2.3.232.jar"
$db = "jdbc:h2:file:./data/bank-vault;AUTO_SERVER=TRUE"

# Tokens per PI type (values are encrypted; no real PI is visible here)
java -cp $h2 org.h2.tools.Shell -url $db -user sa `
  -sql "SELECT pi_type, COUNT(*) FROM pi_vault GROUP BY pi_type"

# Latest audit events: tokens only, never real values
java -cp $h2 org.h2.tools.Shell -url $db -user sa `
  -sql "SELECT event_time, action, pi_type, token, purpose, actor, outcome FROM audit_log ORDER BY id DESC LIMIT 10"
```

Run a step-4 (invalid) request and query again: the `pi_vault` counts must **not** change.
Rejected requests never touch the vault.

---

## Pass checklist

| # | Check | Pass when |
|---|---|---|
| 0 | `mvnw test` | 10 tests, 0 failures |
| 4 | Invalid PI / malformed JSON | 400, code 41, no request in central's log |
| 5 | Valid registration | central answers; response shows real values |
| 5.1 | Central's log/DB | only tokens for PI fields; non-PI unchanged |
| 5.2 | Same number, different format | same token at central |
| 6 | Central errors / 404 / down | always the v4 envelope, never a stack trace |
| 7 | Reveal | allowed purpose → value; other purpose → 403 |
| 8 | Vault | rows only for valid requests; audit has tokens only |

## Troubleshooting

| Symptom | Cause / fix                                                                                                                                                                                                    |
|---|----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `Send-Agent is not recognized` | Load the helper again (step 3). It only lasts for the current window.                                                                                                                                          |
| `404 No API found for POST /v4/customer/registration` | The agent is pointing at the wrong app (e.g. biz-be). Check `agent.central.base-url` and what runs on that port.                                                                                               |
| `503 Could not connect to external service` | Central isn't running on the port in `agent.central.base-url`. If you started the agent without `--agent.central.base-url=http://localhost:8081`, it calls the default `:8081`. Restart it as shown in step 2. |
| Status code shown but body empty | Old copy of `Send-Agent`. Load `scripts\Send-Agent.ps1` again (it now reads `ErrorDetails` on PowerShell 5.1).                                                                                                 |
| `400 Malformed JSON request` | The JSON was broken by copy-paste. Build it with `ConvertTo-Json -Compress`.                                                                                                                                   |
| Central rejects tokens or the body looks encrypted | Central is running with PKI on. Use the `develop` profile (`pki-enabled: N`).                                                                                                                                  |
| `curl` errors in PowerShell | `curl` is `Invoke-WebRequest` in PowerShell. Use `Send-Agent` or `curl.exe`.                                                                                                                                   |
