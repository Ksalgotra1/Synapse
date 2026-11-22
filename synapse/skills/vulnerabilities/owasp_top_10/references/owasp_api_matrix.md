# OWASP API Security Top 10 (API1-API10) & Evidence Matrix

When auditing REST, GraphQL, gRPC, or WebSocket APIs, sweep these API-specific failure modes alongside Web A01-A10:

1. **API1 Broken Object Level Authorization (BOLA):**
   - Swap object identifiers (`id`, `uuid`, composite keys, batch ID arrays) across Principal A, Principal B, and anonymous sessions.
   - Check nested routes (`/orgs/{org_id}/projects/{project_id}`) where middleware validates `{org_id}` while the controller fetches `{project_id}` globally without scoping to `org_id`.
2. **API2 Broken Authentication:**
   - Probe missing verification, JWT `alg=none` / asymmetric-to-HMAC confusion, weak secrets, non-expiring refresh tokens, stale tokens after password change, and OTP brute-force batching.
3. **API3 Broken Object Property Level Authorization (BOPLA):**
   - Check **both** Excessive Data Exposure (private fields returned in API JSON despite UI hiding them) and Mass Assignment (`POST`/`PUT`/`PATCH` binding `role`, `is_admin`, `verified`, `balance`, `tenant_id`). Prove persistence with a follow-up read or privileged call.
4. **API4 Unrestricted Resource Consumption:**
   - Test uncapped `?limit=1000000`, oversized batches, nested GraphQL aliases/fragments, ReDoS, archive bombs, and unthrottled expensive workflows.
5. **API5 Broken Function Level Authorization (BFLA):**
   - Replay admin/internal actions (`/admin/*`, `DELETE`, `PATCH`, export/debug routes) as standard users; test verb substitution and `X-HTTP-Method-Override` / `X-Original-URL`.
6. **API6 Unrestricted Access to Sensitive Business Flows:**
   - Test coupon stacking, negative quantities/prices, skipped workflow steps, and concurrent `TOCTOU` double-spend races.
7. **API7 Server-Side Request Forgery (SSRF):**
   - Test webhooks, previewers, OAuth `jwks_uri`/`request_uri`, HTML-to-PDF renderers, and XML entities reaching internal listeners or IMDS.
8. **API8 Security Misconfiguration:**
   - Probe permissive CORS origin reflection + `Access-Control-Allow-Credentials: true`, exposed Actuator/Swagger/metrics, verbose tracebacks, and HTTP TRACE.
9. **API9 Improper Inventory Management:**
   - Diff live traffic against `/v1`, `/beta`, `/internal`, `/legacy` routers and deprecated GraphQL resolvers lacking newer auth guards.
10. **API10 Unsafe Consumption of APIs:**
    - Trace values ingested from partner webhooks, OAuth `userinfo`, external feeds, or LLM outputs into SQL, HTML, redirects, or fetches without re-validation.

## Root-Cause Classification & High-Confidence Evidence Matrix

| Verified Technical Root Cause | Primary Web (2021) | Primary API (2023) | Primary Evidence for `high` Confidence |
|---|---|---|---|
| Missing `tenant_id` ownership predicate on read/write | `A01:2021 Broken Access Control` | `API1:2023 BOLA` | Caido baseline `request_id` (Owner) + Caido exploit `request_id` (Peer reading/mutating foreign record) |
| Privileged DB field bound directly from request JSON | `A01:2021 Broken Access Control` | `API3:2023 BOPLA` | Mutation `request_id` + follow-up read/privileged `request_id` proving role/state persisted |
| Unprotected admin/debug action reachable by standard user | `A01:2021 Broken Access Control` | `API5:2023 BFLA` | Regular user `request_id` executing admin action + denied baseline control |
| Hardcoded/fallback `JWT_SECRET` or `SECRET_KEY` | `A02:2021 Cryptographic Failures` | `API2:2023 Broken Auth` | Source `file:line` secret fallback + live Caido `request_id` authenticating with forged token |
| Unparameterized SQL / `ORDER BY` / NoSQL / SSTI / RCE sink | `A03:2021 Injection` | `API8 / Injection` | Baseline benign `request_id` + exploit differential (`pg_sleep` timing, boolean delta, or execution output) |
| Unvalidated URL fetcher reaching internal host or IMDS | `A10:2021 SSRF` | `API7:2023 SSRF` | Internal sandbox listener/IMDS log + Caido `request_id` showing SSRF reflection or OOB hit |
| Unthrottled OTP / coupon / race condition (`TOCTOU`) | `A04:2021 Insecure Design` | `API6:2023 Sensitive Flows` | Concurrent burst logs showing repeated redemptions/withdrawals exceeding balance invariant |
| `pull_request_target` PR exec or `pickle`/`yaml.load` RCE | `A08:2021 Data Integrity` | `Software Integrity` | Workflow/deserializer `file:line` + gadget trace or verified execution proof |
