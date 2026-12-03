---
name: caido-proxy
description: "Query in-container Caido proxy on 127.0.0.1:48080, HTTPQL filters, and async caido_api. Use when testing HTTP traffic."
template: jinja
---

# Caido Proxy & Differential HTTP Evidence Playbook

Inside every SYNAPSE sandbox container, `caido-cli` listens on `127.0.0.1:48080` backed by an auto-generated, system- and Chromium-trusted Root CA (`/app/certs/ca.crt`). Every HTTP/HTTPS verification exchange — whether fired by `curl`, `hurl`, Python (`requests`/`httpx`/`aiohttp`), `sqlmap`, `ffuf`, `nuclei`, or headless Chromium (`agent-browser`) — enters one unified Caido proxy ledger.

All proxy `request_id` values serve two purposes:
1. Enabling thorough attack-surface exploration, diffing, and multi-principal replay across captured traffic.
2. Providing **verifiable HTTP History evidence** (`http_exchange_ids`) required by {% if reporting_tools %}`create_vulnerability_report`{% else %}the finding report{% endif %}.

## Container Proxy Environment & Loopback `NO_PROXY` Trap

By design, `/etc/environment` and `/etc/profile.d/proxy.sh` export:
- `HTTP_PROXY=http://127.0.0.1:48080`
- `HTTPS_PROXY=http://127.0.0.1:48080`
- `ALL_PROXY=http://127.0.0.1:48080`
- `NO_PROXY=localhost,127.0.0.1` (prevents headless Chromium's local CDP WebSocket and Python `requests` calls to `:48080` from proxying through Caido — never unset it globally!)
- `REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt`
- `SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt`
- `NODE_EXTRA_CA_CERTS=/etc/ssl/certs/ca-certificates.crt`

**CRITICAL LOOPBACK RULE FOR WHITE-BOX TESTING:**
Whenever you test a target booted **inside the same container** on `127.0.0.1:<port>` or `localhost:<port>`, `NO_PROXY=localhost,127.0.0.1` skips the proxy by default — meaning **requests will NOT appear in Caido unless you explicitly override `NO_PROXY`!**
**This applies to ALL loopback probes — including negative controls (`ruled_out` / `no_issue_found`) — never use `curl --noproxy '*'` or bare `urllib.request.urlopen` on target ports.**

Use the pre-installed `caido-curl` wrapper or `caido_api.make_http_client()`:

```bash
# Fastest shell 1-liner (pre-installed /usr/local/bin/caido-curl forces --proxy http://127.0.0.1:48080 --noproxy ""):
caido-curl -fsS -i http://127.0.0.1:8000/api/health

# Explicit shell / hurl forms:
env NO_PROXY= no_proxy= curl -fsS -i --proxy http://127.0.0.1:48080 http://127.0.0.1:8000/api/health
env NO_PROXY= no_proxy= hurl --proxy http://127.0.0.1:48080 /tmp/probe.hurl
```

In Python (`httpx` / `urllib`), use `caido_api.make_http_client()` or build an explicit proxy opener so local targets go through Caido while Caido GraphQL calls keep working:

```python
from caido_api import make_http_client

with make_http_client() as client:
    r = client.get("http://127.0.0.1:8000/api/users/1", headers={"Authorization": "Bearer TOKEN_B"})
    print("Status:", r.status_code)
```

For stdlib `urllib` scripts:

```python
import urllib.request

opener = urllib.request.build_opener(
    urllib.request.ProxyHandler({"http": "http://127.0.0.1:48080", "https": "http://127.0.0.1:48080"})
)
with opener.open("http://127.0.0.1:8000/api/health", timeout=10) as resp:
    print(resp.status)
```

For external HTTPS domains, `HTTP_PROXY` / `HTTPS_PROXY` works out-of-the-box with zero extra flags.

## Recognizing Caido Proxy Error Pages (Not Target Behavior)

Because HTTP tools proxy through Caido, an unreachable upstream host, closed local port, DNS failure, or TLS scheme mismatch makes **Caido itself** answer with an HTML error page (~9 KB with `<title>Caido</title>`, status `500`/`502`), and `list_requests` records `response: null`.

Diagnostic check whenever you see unexpected `502` HTML:

```bash
curl -sS -i http://target.internal/ | grep -A8 'c-title"'
```

Interpret `c-details` immediately and fix the underlying URL/port rather than hallucinating a WAF/server error:
- **`Failed to query DNS`** -> hostname doesn't resolve inside container (`dig +short <host>`, check `/etc/hosts` or service name).
- **`Connection refused`** -> nothing listening on `<host>:<port>` (`ss -lntp`, start target app inside PTY first).
- **`TLS handshake` / `wrong version number`** -> scheme/port mismatch (`http://` vs `https://` on e.g. `:8000` or `:8443`).
- **`Operation timed out`** -> filtered or unreachable endpoint from sandbox.

Never attach a Caido proxy error `request_id` as vulnerability evidence.

## Built-In Agent Proxy Tools Reference

These `@function_tool` wrappers run host-side over the active Caido session:
- `send_request(url, method="GET", principal=..., ...)` — Send 1-3 targeted spot probes (optionally injecting vault `principal` headers/cookies) to verify an edge case or capture a clean `request_id`; use `/tmp/*.py` (`caido_api.make_http_client()`) for multi-request loops or parameter matrices.
- `list_requests(httpql_filter=..., first=50, after=..., sort_by="timestamp", sort_order="desc", scope_id=...)` — Query captured HTTP exchanges filtered by HTTPQL with cursor pagination (`end_cursor`).
- `view_request(request_id, part="request" | "response", search_pattern=..., page=1, page_size=50)` — Line-paginated or regex-searched inspection of raw HTTP request/response bytes.
- `repeat_request(request_id, modifications={"url": ..., "method": ..., "params": {...}, "headers": {...}, "cookies": {...}, "body": ...})` — Re-serialize a captured HTTP/1.1 request (recomputing `Content-Length` and stripping stale framing headers via `build_raw_request`) and send it through Caido Replay.
- `list_sitemap(scope_id=..., parent_id=..., depth="DIRECT" | "ALL", page=1)` & `view_sitemap_entry(entry_id)` — Inspect discovered host/path hierarchy.
- `scope_rules(action="get" | "list" | "create" | "update" | "delete", allowlist=..., denylist=..., scope_id=..., scope_name=...)` — Manage target scope rules.

## HTTPQL Query Language Cookbook

Follow Caido HTTPQL rules strictly:
- **Quote string values**, **leave integers unquoted**: `resp.code.eq:200` (NOT `"200"`), `req.host.cont:"api"`.
- **Boolean logic:** `AND` / `OR` (no `NOT` keyword — use negated operators `ne`, `ncont`, `nregex`).
- Numeric fields (`resp.code`, `req.port`, `resp.len`): `eq`, `ne`, `gt`, `gte`, `lt`, `lte`.
- String fields (`req.host`, `req.path`, `req.method`, `req.raw`, `resp.raw`): `eq`, `ne`, `cont`, `ncont`, `regex`, `nregex`.

High-yield HTTPQL queries:

```text
# 1. All successful/redirect API endpoints
req.path.cont:"/api/" AND resp.code.lt:400

# 2. All state-mutating HTTP requests excluding 404s
(req.method.eq:"POST" OR req.method.eq:"PUT" OR req.method.eq:"PATCH" OR req.method.eq:"DELETE") AND resp.code.ne:404

# 3. 5xx server crashes or database/template error strings
resp.code.gte:500 OR resp.raw.regex:"(SQL syntax|psycopg|sqlalchemy|SyntaxError|Traceback|NullPointerException)"

# 4. Exclude static assets to focus on live endpoints
req.path.nregex:"\\.(css|png|jpe?g|gif|svg|woff2?|ico|map)(\\?|$)"
```

## Scripting Differential Probes with Async `caido_api`

Sandbox Python scripts can import `/opt/synapse-python/caido_api.py` directly (`PYTHONPATH=/opt/synapse-python`). **All network helpers in `caido_api` are `async def`** — call them with `await` inside `asyncio.run(...)` and call `await close_client()` before exiting:

```python
import asyncio
from caido_api import (
    close_client,
    list_requests,
    parse_raw_response,
    repeat_request,
    view_request,
)


async def main() -> None:
    try:
        conn = await list_requests(
            httpql_filter='req.path.cont:"/api/orders/" AND resp.code.eq:200',
            first=5,
        )
        if not conn.edges:
            print("No matching captured requests yet.")
            return

        base_id = conn.edges[0].node.request.id
        req_obj = await view_request(base_id, part="request")
        print("Baseline ID:", base_id, "Path:", req_obj.request.path)

        replay = await repeat_request(
            base_id,
            modifications={"headers": {"Authorization": "Bearer TOKEN_USER_B"}},
        )
        parsed = parse_raw_response(replay.get("response_raw"))
        print("Replay status:", replay["status"], "HTTP:", parsed and parsed["status_code"])
        if parsed:
            print(parsed["body"][:400])
    finally:
        await close_client()


asyncio.run(main())
```

**Replay vs. HTTP History Note:** `caido_api.repeat_request(...)` dispatches over Caido Replay and returns `{"session_id", "status", "error", "elapsed_ms", "response_raw"}` directly — it automatically recalculates `Content-Length`, clears `Transfer-Encoding`, and parses HTTP headers/body via `parse_raw_response()`. Whenever you also want a brand-new **persistent HTTP History `request_id`** to cite in `http_exchange_ids`, fire the confirmed exploit through `--proxy http://127.0.0.1:48080` (via `curl`, `hurl`, or `httpx.Client(proxy="http://127.0.0.1:48080", trust_env=False)`) and verify both baseline and exploit IDs with `list_requests` / `view_request`!

## Multi-Account Sweep & Caido Scope Hygiene

```python
import asyncio
from caido_api import (
    close_client,
    list_requests,
    parse_raw_response,
    repeat_request,
    scope_rules,
)


async def sweep_bola() -> None:
    try:
        scopes = await scope_rules("list")
        print("Current scopes:", len(scopes))

        conn = await list_requests(
            httpql_filter='req.path.cont:"/api/" AND req.method.eq:"GET" AND resp.code.eq:200',
            first=25,
        )
        for edge in conn.edges:
            req = edge.node.request
            res = await repeat_request(
                req.id,
                modifications={"headers": {"Authorization": "Bearer TOKEN_PRINCIPAL_B"}},
            )
            parsed = parse_raw_response(res.get("response_raw"))
            if parsed and parsed["status_code"] < 400:
                print(f"[CANDIDATE] Base=#{req.id} {req.method} {req.path} -> HTTP {parsed['status_code']}")
    finally:
        await close_client()


asyncio.run(sweep_bola())
```

## Differential Evidence Checklist Before Reporting

For every live HTTP finding {% if reporting_tools %}submitted via `create_vulnerability_report`{% else %}reported{% endif %}:
1. Attach **both** the **Baseline/Control `request_id`** (e.g., Principal A reading own resource `200`, or benign input returning normal value) AND the **Exploit `request_id`** captured in Caido HTTP History.
2. Double-check every cited ID via `view_request(request_id, part="request")` and `part="response"` so the exact URL, token difference, status code, and body snippet match your report 100% faithfully.
3. Add `Accept-Encoding: identity` in `modifications={"headers": {"Accept-Encoding": "identity"}}` or `curl` probes when compressed responses obscure payload reflection in raw captures.
