# pi-validation

A proxy in front of central (customer-be). It **checks the personal information (PI) in every request**
and forwards only valid requests to central, byte for byte. Invalid requests get the v4 400 and **never reach central**.
It doesn't tokenize, use a vault or keys, or reveal anything.

Point the client at `http://<host>:8092` instead of central. Set `CENTRAL_BASE_URL` to central's address.

## What happens to a request

```
client ──► /v{N}/**  (e.g. POST /v4/customer/registration)
             │
             ▼
        RequestGuard  (web/RequestGuard.java, the only place that decides)
             │  body > validation.max-body-size                         → 413
             │  body present, Content-Type not JSON / *+json            → 415   (unless path is in validation.non-json-paths)
             │  invalid JSON, duplicate keys, content after the JSON    → 400 "Malformed JSON request"
             │  PI invalid in the body OR the query string              → 400, every failing field listed
             │  X-Bank-Code header and body/query bankCode disagree     → 400 on field "bankCode"
             ▼
        ProxyController: sent to central ONCE, unchanged (method, raw path + query, headers, body)
             │  no retries, no redirects followed (a 3xx goes back to the client)
             ▼
        central's answer back as-is
             │  error not in the v4 envelope (404 page, HTML, empty) → wrapped in it
             │  central down → 503     central too slow → 504 (central MAY still complete it: check before retrying)
```

Only versioned paths (`/v1/...`, `/v4/...`) are forwarded. Anything else gets a 404 and is not forwarded.

## The rules (validation/*)

A field is PI only if its **name** is in `validation.pi-fields`. Names are matched case-insensitively, at any depth.

| Type | Rule | Message |
|---|---|---|
| MOBILE | the bank's regex, else `default-mobile-regex` | Please enter a valid mobile number. |
| ACCOUNT | `account-regex` | Invalid account number |
| EMAIL | `email-regex` | Invalid Email |
| NAME | at most 255 characters | Name should be less than 255 characters long |
| TEXT | at most 255 characters | Value should be less than 255 characters long |

How a value under a PI name is judged:

- **text:** judged. Blank is skipped, because "required" is central's job.
- **number:** judged as its digits, so `"customerNumber": 123` fails the same as `"123"`.
- **array:** every element is judged with the field's rule.
- **object:** its fields are judged by their own names.
- **true/false:** always rejected.
- **null:** skipped.

Mobile formatting (`"+977 98 4556 7548"`, `"977-9845567548"`) is accepted. Letters or other symbols are not stripped,
so `"98abc45567548"` is rejected. NAME and TEXT length is measured on exactly what central receives.

The bank code comes from the `X-Bank-Code` header, else the request's `bankCode`. If both are present they must match
(case-insensitive), so a request can't pick a looser rule than its own bank's.

## Configuration (application.yml)

| Key | Default | Notes |
|---|---|---|
| `central.base-url` | `${CENTRAL_BASE_URL}` | Required. |
| `central.ssl-bundle` | blank | Name of a `spring.ssl.bundle` for mTLS to central. |
| `central.connect-timeout` / `read-timeout` | 5s / 30s | |
| `validation.pi-fields` | see file | Must not be empty; the service won't start otherwise. |
| `validation.*-regex` | see file | Compiled at startup; a missing or broken regex stops startup. |
| `validation.echo-rejected-value` | **false** | `true` puts the submitted (PI) value in each error, like common. |
| `validation.max-body-size` | 1MB | |
| `validation.non-json-paths` | `[]` | Ant patterns for file uploads/forms forwarded without body checks. The query string is still checked. |
| `validation.validate-endpoint-enabled` | **false** | Turns on `POST /validate` (see below). Keep off in production. |

Health check for the load balancer: `GET /actuator/health` (also `/liveness`, `/readiness`). No other actuator
endpoint is exposed. Shutdown is graceful, so in-flight requests finish during a deploy.

## POST /validate (test/support only)

When `validation.validate-endpoint-enabled=true`, `POST /validate` runs **exactly the same checks** as the proxy and
answers 200 `{"status":"OK","message":"Request is valid."}` or the same 400. It forwards nothing. When off, it answers 404.

## Logs

A rejected request logs one INFO line with method, path and the **names** of the failing fields. It never logs values,
the body or the query string.

## Run it

```bash
./mvnw spring-boot:run            # http://localhost:8092
./mvnw test                       # 53 tests; BypassTest covers each way PI could slip past
```

## Changes from the original extraction (before going to production)

Each was confirmed with a failing test first (`BypassTest`):

1. PI sent as a JSON number, boolean or array was not validated. It is now.
2. A body with a non-JSON Content-Type (or none) was forwarded without validation. It now gets 415.
3. `"98abc45567548"` passed as a mobile number, because letters were stripped. It is now rejected.
4. The `X-Bank-Code` header could choose a different bank's mobile rule than the body's `bankCode`. They must now match.
5. PI in the query string was not checked. It is now.
6. **The query string reached central double-encoded** (`a%2Bb` arrived as `a%252Bb`). It is now forwarded exactly as sent.
7. `/v*/**` also caught `/validate`, `/vendor/...` and similar paths, and forwarded them. Only `/v{number}/**` is forwarded now.
8. Duplicate JSON keys and content after the JSON are refused, so two parsers can't read different values.
9. Redirects from central were followed (a POST could be replayed to another address). They're now passed back to the client.
10. No body size limit. There is now a 413 above 1MB.
11. `rejectedValue` (real PI) was echoed in error responses. It is now off by default.
12. `/validate` is now off by default and shares one code path (`RequestGuard`) with the proxy, so the two can't drift.
13. Startup fails on missing or broken rules. A connect timeout is added, plus a health endpoint and graceful shutdown.
