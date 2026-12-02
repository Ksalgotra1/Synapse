---
name: web-surface-discovery
description: "ffuf, JS chunk mining, 2-account seeding, browser walk. Use for black-box/gray-box web/SPA/API surface mapping."
template: jinja
---

# Deep Web, SPA & API Surface Discovery Playbook

Single-host black-box and gray-box web assessments fail when reconnaissance stops after clicking public navigation links. Modern SPAs, API gateways, and backend frameworks expose most of their attack surface through unlinked backend REST/GraphQL routes, lazy-loaded client JavaScript chunks, API schema endpoints, static/backup directories, and authenticated workflows hidden behind login.

Execute all six phases thoroughly before finishing reconnaissance so downstream vulnerability-class specialists receive an exhaustive, verified attack-surface inventory.

---

## Phase 1 — Active Directory, File, Spec & Hidden-Asset Discovery

Never rely solely on visible hyperlinks or homepage navigation. Actively enumerate directories, static folders, backup artifacts, API documentation, and operational endpoints using soft-404 auto-calibration (`-ac`):

```bash
# 1. Soft-404 auto-calibrated directory & file discovery across root and discovered prefixes
ffuf -u http://<host>:<port>/FUZZ \
  -w /home/pentester/tools/wordlists/dirb/common.txt \
  -ac -noninteractive -t 10 -rate 40 -o /tmp/ffuf_root.json

# Inspect distinct non-404 status codes, lengths, and discovered prefixes
/app/.venv/bin/python3 -c '
import json
data = json.load(open("/tmp/ffuf_root.json"))
for r in data.get("results", []):
    print(r["status"], r["length"], r["url"])
'
```

Also probe recursively inside newly discovered non-empty prefixes (`ffuf -u http://<host>:<port>/<prefix>/FUZZ ... -ac`) and check standard API documentation, schema, observability, well-known identity, and static directory paths:
- `/openapi.json`, `/openapi.yaml`, `/swagger.json`, `/swagger-ui/`, `/api-docs/`, `/docs`, `/graphql`, `/graphiql`
- `/metrics`, `/health`, `/healthz`, `/status`, `/info`, `/actuator`, `/actuator/env`
- `/.well-known/openid-configuration`, `/.well-known/jwks.json`, `/jwks.json`, `/keys/`, `/public.pem`
- `/robots.txt`, `/sitemap.xml`, `/backup/`, `/backups/`, `/uploads/`, `/files/`, `/downloads/`, `/ftp/`

Run a bounded crawl with `katana` (pass `-duc` to suppress update checks and avoid `-proxy` during initial discovery so it does not probe `burpsuite`, then replay discovered non-404 URLs through Caido):

```bash
katana -u http://<host>:<port> -d 3 -jc -kf all -duc -timeout 10 -ct 60 -silent -o /tmp/katana_urls.txt
```

When using `dirsearch` (v0.5.0+), use `-o /tmp/dirsearch.txt -O simple` (or `-O json`) — do **not** pass `--format` or ambiguous `--output`:

```bash
dirsearch -u http://<host>:<port> -w /home/pentester/tools/wordlists/dirb/common.txt -o /tmp/dirsearch.txt -O simple -t 10 --timeout=10 --no-color
```

Replay every live non-404 directory, spec, static file, and endpoint discovery hit through Caido (`caido-curl`, `caido_api.make_http_client()`, or `env NO_PROXY= no_proxy= curl --proxy http://127.0.0.1:48080`) so every downstream specialist can inspect exact request/response IDs.

---

## Phase 2 — Exhaustive Client-Side JS Bundle, Lazy-Chunk & Source-Map Mining

Single-page applications embed virtually their entire backend API client surface, router table, role checks, DTO field names, and DOM sinks inside browser-served JavaScript assets. Follow `reconnaissance/js_analysis` thoroughly:

1. Fetch **all** served entry bundles (`/main*.js`, `/app*.js`, `/index*.js`, runtime/vendor bundles) **and** recursively discover and fetch lazy-loaded chunk manifests (`chunk-*.js`, dynamic `import(...)` chunks) into `/tmp/js_raw/`.
2. Check every bundle for `//# sourceMappingURL=...`; when `.js.map` returns `200 OK`, reconstruct the original client sources under `/tmp/recovered_src/`.
3. **Run on-disk extraction across all downloaded bundles and chunks** (never rely on paginated `view_request` regex lookups over minified bundles): beautify into `/tmp/js_clean/`, write and execute a `/tmp/js_triage.py` extraction pass saving deduplicated routes, verbs, DTO keys, role guards, and asset prefixes into `/tmp/js_endpoints.txt`, and scan dependencies with `retire` plus secrets with `trufflehog`:
   - **All relative and absolute HTTP/API paths** (any quoted `/segment/subsegment` string, `fetch(...)`, HTTP client `get`/`post`/`put`/`patch`/`delete` calls, WebSocket/Socket.IO paths, GraphQL query/mutation names, static/key/download prefixes),
   - **Client router definitions & role guards** (admin/staff/settings routes gated solely in frontend code),
   - **JSON body / request payload keys & model properties** (valuable for IDOR, mass assignment, and query injection),
   - **Unsafe DOM/HTML/postMessage sinks**.

---

## Phase 3 — Principal Provisioning & Auth Mechanics Analysis

Authenticated state unlocks the majority of API routes, state-changing mutations, and cross-account authorization boundaries:

1. Inspect registration, login, password-reset, and OAuth/SSO flows identified in Phases 1–2.
2. **API-first two-account provisioning:** Whenever open registration/signup is available, inspect the registration API endpoint and required schema from Phase 2 (or a single browser signup observation), then **register and log in two independent non-admin accounts (Account A and Account B) via direct HTTP requests through Caido** (`caido_api.make_http_client()` or `caido-curl`), reserving interactive UI clicks only when CAPTCHA, OAuth, or browser-coupled anti-CSRF tokens require browser execution. Populate benign personal/resource state for Account B where supported so sibling hunters have populated targets ready.
3. Inspect issued tokens and cookies thoroughly:
   - Decode JWT headers (`alg`, `kid`, `jku`, `x5u`, `typ`) and claims (`sub`, `role`, `scope`, `exp`, embedded password hashes, secrets, or internal identifiers).
   - Inspect cookie flags (`HttpOnly`, `Secure`, `SameSite`) and check whether auth is bearer-header-based, cookie-based, or hybrid.
4. Preserve both accounts' credentials, emails, user IDs, primary resource IDs, and bearer tokens for reuse so sibling specialists do not waste turns re-registering accounts blindly.

---

## Phase 4 — Dual-State Interactive Browser Exploration (Unauthenticated + Authenticated)

Use headless Chromium (`agent-browser --session <agent-name>`) through Caido in **two distinct passes** (`http://target.local:<port>` for self-booted container listeners, or target URL directly):

1. **Unauthenticated Pass:** Visit storefront/landing views, navigation drawers, search inputs, public detail pages, registration/login/reset forms, feedback/contact pages, and informational/about views to capture public XHR traffic and interactive DOM behavior.
2. **Authenticated Pass:** Sign into the browser session as Account A, navigate authenticated menus, profile/security/settings views, orders/checkout/wallet/history workflows, comments/reviews/uploads, and file download/export features. Trigger benign submissions so real `POST`/`PUT`/`PATCH`/`DELETE` payloads and JSON schemas are recorded cleanly in Caido.
3. Close the browser session cleanly (`agent-browser --session <agent-name> close`) when exploration completes.

---

## Phase 5 — Parameter, HTTP Method & Content-Type Surface Mapping

For discovered backend routes (especially collection/item endpoints and unlinked routes recovered from JS bundles):

- Probe method support (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS`) and trailing-slash variations through Caido without modifying production data destructively.
- Identify query/path/body parameter surfaces (`arjun` or schema inspection): search/filter/sort parameters, object/user/tenant IDs, writable account/order attributes (`role`, `isAdmin`, `price`, `quantity`, `userId`, `status`), file/path/template parameters, URL/webhook/redirect destinations, and server-side processing integrations.

---

## Phase 6 — Publish the Structured Attack-Surface Map

Compile every verified observation into a comprehensive Attack-Surface Map {% if notes_tools %}via `create_note(category="environment")`{% else %}in shared team notes{% endif %} covering all six sections:

1. **Tech Stack, Framework & Auth Model:** Runtime clues, headers/versions, auth transport, JWT header/claims structure (explicitly noting missing fields or sensitive claims).
2. **Seeded Non-Admin Principals:** Exact email/username, password, user ID, resource IDs, and reusable bearer tokens/session setup for Account A and Account B (or exact reason registration was unavailable).
3. **Discovered Endpoints by Resource & Method:** Complete grouped table of unauthenticated, customer-authenticated, and potentially admin/unlinked backend endpoints with key request parameters and JSON fields (with sample Caido `request_id`s).
4. **Exposed Directories, Files, Keys & Specs:** Non-404 `ffuf`/`katana` paths, directory listings, backup/config/key artifacts, API docs/metrics/debug endpoints.
5. **Client-Side Routes & DOM Sinks:** SPA routes (public + auth/role-gated), URL/hash parameter flows, HTML/DOM injection candidates, `postMessage` handlers, and third-party libraries.
6. **High-Signal Leads by Vulnerability Class:** Concrete route/parameter pairs mapped to applicable attack classes (`sql_injection`, `authentication_jwt`, `idor`, `broken_function_level_authorization`, `mass_assignment`, `path_traversal_lfi_rfi`, `information_disclosure`, `xss`, `open_redirect`, `business_logic`, `race_conditions`, plus any conditional signals like `ssrf`, `nosql_injection`, `xxe`, `ssti`, `rce`, `insecure_file_uploads`).

Finally, summarize the completed inventory and critical pivots via `agent_finish`.
