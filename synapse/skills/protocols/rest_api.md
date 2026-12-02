---
name: rest-api
description: "Test REST/JSON APIs for BOLA/IDOR, BFLA, mass assignment, verb override, and batching. Use when auditing HTTP APIs."
---

# REST API Security Testing Playbook

REST APIs routinely collapse security boundaries by assuming client-enforced schemas, uniform API gateway routing, or filtered UI serialization. Production REST services regularly expose cross-tenant BOLA/IDOR, silent property mass-assignment (`BOPLA`), hidden admin/export functions (`BFLA`), HTTP verb/version drift (`/v1` vs `/v2`), and content-type parser differentials.

Pair this skill with `vulnerabilities/owasp_top_10`, `vulnerabilities/idor`, `vulnerabilities/broken_function_level_authorization`, and `vulnerabilities/mass_assignment`.

## Attack Surface Discovery

Collect every endpoint, schema, HTTP verb, header, and auth guard across source + live traffic:
- OpenAPI / Swagger specs (`/openapi.json`, `/swagger.json`, `/v3/api-docs`, `/swagger-ui.html`)
- Frontend API clients & React/Next/TS fetch wrappers (`reconnaissance/js_analysis`)
- Version/internal gateway routes (`/api/v1/`, `/api/v2/`, `/internal/`, `/admin/`, `/webhooks/`)
- Caido `list_sitemap` + `list_requests('req.path.cont:"/api" AND resp.code.ne:404')`

Establish three clean test identities before running differential probes:
1. **Unauthenticated** (no cookies or `Authorization`)
2. **Principal A** (standard non-admin user owning Resource A)
3. **Principal B** (isolated non-admin peer/tenant owning Resource B)

## Systematic REST Attack Matrix

### 1. BOLA / IDOR Across Single, Nested, and Bulk Resources (API1)
Test object references everywhere they appear (`path`, `query`, JSON `body`, `X-Tenant-Id` / `X-Org-Id` headers):

- **Nested Parent-Child Mismatch:**
  ```http
  GET /api/orgs/101/invoices/9999 HTTP/1.1
  Authorization: Bearer TOKEN_USER_IN_ORG_101
  ```
  Controllers frequently check `require_org_member(org_id=101)` and then query `Invoice.find(9999)` globally without checking `invoice.org_id == 101` — exposing Org 102's Invoice 9999 cleanly!
- **Sibling Endpoint Drift:** Even if `GET /api/projects/{id}` enforces ownership cleanly, test:
  - `GET /api/projects/{id}/export`
  - `POST /api/projects/{id}/duplicate`
  - `PUT` / `PATCH` / `DELETE /api/projects/{id}`
  - `POST /api/reports/batch` with `{"ids": [ID_A, ID_B]}`
- **Sequential & UUID Harvesting:** UUIDs prevent simple guessing, **not BOLA**: harvest Peer B's UUID from comments, public profiles, invite links, notifications, or list responses, then swap into private endpoints.

### 2. BOPLA — Excessive Data Exposure & Mass Assignment (API3)
- **Response Auditing:** Diff fields returned on list/public APIs (`/api/users`, `/api/posts/{id}/comments`) vs private profile routes (`/api/me`) — check leaked emails, phone numbers, internal flags, webhook secrets, password reset digests, or SSN/PII fragments hidden by the UI.
- **Hidden Property Binding on `POST` / `PUT` / `PATCH`:**
  Append sensitive candidate keys to Principal A's own legitimate update payload:
  ```json
  {
    "display_name": "Alice",
    "role": "admin",
    "is_admin": true,
    "verified": true,
    "plan": "enterprise",
    "credits": 999999,
    "tenant_id": 1,
    "permissions": ["*"]
  }
  ```
  **Mandatory Persistence Proof:** Never report mass assignment merely because `PATCH /me` returned `200 OK` echoing defaults or ignoring extra fields cleanly! Replay a follow-up **`GET /me`** or hit an admin-gated route (`GET /admin/users`) and prove the field actually persisted to the database and granted new capability!

### 3. BFLA, HTTP Verb Tampering & Method Override Headers (API5)
Test access controls across HTTP methods and headers systematically via async Caido `repeat_request`:

```python
import asyncio
from caido_api import close_client, parse_raw_response, repeat_request


async def probe_overrides(base_id: str) -> None:
    try:
        for hdr, val in (
            ("X-HTTP-Method-Override", "PUT"),
            ("X-Method-Override", "DELETE"),
            ("X-HTTP-Method", "PATCH"),
            ("X-Original-URL", "/api/admin/users"),
            ("X-Rewrite-URL", "/api/admin/users"),
            ("X-Forwarded-For", "127.0.0.1"),
        ):
            res = await repeat_request(base_id, modifications={"headers": {hdr: val}})
            parsed = parse_raw_response(res.get("response_raw"))
            print(hdr, val, "->", res["status"], parsed and parsed["status_code"])
    finally:
        await close_client()


asyncio.run(probe_overrides("<BASELINE_ADMIN_OR_BLOCKED_ID>"))
```

Check also **method case / verb fallback** (`POST` vs `PUT`, `GET` vs `HEAD`, lowercase `post`) and **version fallback** (`/api/v2/users` secured -> `/api/v1/users` forgotten without auth middleware!).

### 4. Content-Type Switching & JSON/Type Confusion
Replay JSON endpoints with alternative content types and mismatched scalar types:
- `Content-Type: application/x-www-form-urlencoded` (triggers `qs` nested dict parsing bypassing JSON-only schema validation!)
- `Content-Type: text/plain` (bypasses strict browser CORS preflight checks when server accepts raw body strings anyway!)
- `Content-Type: application/xml` (triggers legacy XML body parsers exposing `xxe`!)
- Type confusion in JSON scalars: `"email": {"$ne": ""}`, `"otp": ["0000", "0001"]`, `"role": true`, `"amount": -100`, `"id": 0`.

### 5. Unbounded Batching, Pagination & Rate-Limit Bypasses (API4 / API6)
- **Batch Request Amplification:** Rate limits (`5/min`) on `/api/auth/verify-otp` or `/api/coupons/apply` frequently count HTTP requests while handlers iterate arrays:
  - Test `{"codes": ["0000", "0001", ..., "0999"]}` or JSON-RPC/GraphQL batch arrays `[{"code": ...}, ...]`.
- **Unbounded Pagination / Expansion (`?limit=1000000`, `?per_page=-1`):**
  Verify if missing page-size caps leak entire multi-tenant collections or trigger OOM.
- **Filter/Sort/Field Selector Injection (`?include=author.passwordHash`, `?sort=1,(SELECT...)`, `?fields=*`):**
  Trace dynamic query parameter builders straight to ORM/SQL sinks (`sql_injection`, `nosql_injection`).

## Differential Caido Evidence Checklist

1. Capture clean **Baseline `request_id`** (Principal A authorized read/write, or rejected invalid token).
2. Capture **Exploit `request_id`** (Principal B cross-tenant access, verb override bypass, or mass-assigned follow-up proving privilege escalation).
3. Cite exact `file:line` router/controller/serializer root cause (white-box) and verify zero self-inflicted test artifacts.

## Systematic REST Differential Testing Matrix

Run this structured verification matrix on every state-reading and state-mutating API resource:

| Check Name | Mutation Applied to Baseline Request | Positive Vulnerability Signal | False-Positive Exclusion |
|---|---|---|---|
| **Unauthenticated Replay** | Strip `Cookie`, `Authorization`, `X-API-Key` completely | `200`/`201`/`204` returning private data or applying state mutation | Public catalog/health routes explicitly intended to be unauthenticated |
| **Cross-Tenant IDOR (BOLA)** | Keep Principal B auth headers; substitute Principal A object ID/UUID | Returns Principal A object JSON, exports file, or mutates Principal A row | Returns `404`/`403` OR `200` empty `[]` for foreign resources |
| **Nested Parent-Child BOLA** | Keep Principal B `org_id` in path; substitute Principal A child `item_id` | Controller loads child globally ignoring `parent_id` scope | Query filters strictly `WHERE parent_id = :org_b AND id = :item_id` |
| **Privilege Mass Assignment** | Inject `"role":"admin"`, `"is_admin":true`, `"plan":"pro"` on update | Follow-up `GET /me` or admin call confirms persisted escalation | Server returns `200` echoing untouched `"role":"user"` (ignored extra key!) |
| **Verb / Override Bypass** | Replay blocked endpoint switching `POST`/`PUT`/`PATCH` or `X-HTTP-Method-Override` | Method guard runs on `GET`/`POST` only while sibling verb mutates resource | Router rejects disallowed method with `405` cleanly across overrides |
| **Content-Type Switch** | Send `application/x-www-form-urlencoded` or `text/plain` to JSON route | Parser accepts form nesting (`[$ne]`) or skips JSON-only validator/CORS check | Framework returns `415 Unsupported Media Type` cleanly |

## Preserving Clean Caido Baseline Pairs

Whenever reporting REST flaws through `create_vulnerability_report`, attach verified pairs:

```python
import asyncio
from caido_api import close_client, parse_raw_response, view_request


async def verify_pairs(baseline_id: str, exploit_id: str) -> None:
    try:
        for rid in (baseline_id, exploit_id):
            detail = await view_request(rid, part="response")
            resp = parse_raw_response(detail.response.raw if detail.response else None)
            print(rid, detail.request.method, detail.request.path, "->", resp and resp["status_code"])
    finally:
        await close_client()


asyncio.run(verify_pairs("<BASELINE_ID>", "<EXPLOIT_ID>"))
```

Checking both exchanges cleanly prevents accidentally submitting mismatched endpoint paths, expired session noise, or unexecuted guesses.

## Auditing Rate Limits, Pagination Bounds & JSON Parser Quirks

Complete these extra checks cleanly on REST services before closing coverage:

1. **Duplicate JSON Keys & Content-Type Parser Discrepancies:**
   Test `{"role": "user", "role": "admin"}` whenever an API gateway or JSON validator validates schema fields independently of downstream deserializers — some gateways check first-key (`user`) while Go/Python backends bind last-key (`admin`)!
2. **Array / Batch Amplification Against Per-Request Throttles:**
   Check `/api/auth/verify`, `/api/invites`, `/api/payments/apply`, and bulk export endpoints (`{"ids": [1,2,3,...]}`) where `express-rate-limit` / Redis rate limiters count HTTP calls instead of array elements inside JSON payloads.
3. **Unbounded Field Selection & Relation Traversal:**
   Probe GraphQL-like REST params (`?fields=*,owner.apiKey`, `?include=organization.billingSecret`, `?sort=owner.passwordHash`) — ORMs (`Strapi`, `Prisma`, `Django-Filter`, `Sequelize`) often permit sorting or filtering across private joined relations leaking secrets via ordering side channels even when serialization omits those fields!

## Automated REST BOLA & Property Injection Fuzz Loop

```python
import httpx

endpoints = [("GET", "/api/users/{id}"), ("PATCH", "/api/users/{id}"), ("DELETE", "/api/users/{id}")]
with httpx.Client(proxy="http://127.0.0.1:48080", trust_env=False) as client:
    headers_b = {"Authorization": "Bearer TOKEN_PRINCIPAL_B"}
    for method, tmpl in endpoints:
        target = f"http://127.0.0.1:8000{tmpl.format(id='PRINCIPAL_A_ID')}"
        payload = {"role": "admin"} if method in ("POST", "PUT", "PATCH") else None
        r = client.request(method, target, headers=headers_b, json=payload)
        print(f"{method} {tmpl} -> HTTP {r.status_code} ({len(r.content)}B)")
```

Inspect every non-`401`/`403`/`404` response closely through Caido `view_request` before reporting!
