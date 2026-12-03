---
name: python
description: "Sandbox Python in /app/.venv and async caido_api helpers. Use for PoC scripts; not HTTPQL/502 triage (caido_proxy)."
template: jinja
---

# Python In The Sandbox

Use `exec_command` for Python. There is no separate Python executor.

Prefer writing reusable scripts to a `.py` file and running them with
`python3 <name>.py`. For short one-off transformations, `python3 -c` or a
small here-document is fine.

The `shell` parameter on `exec_command` is for swapping POSIX shells
(`bash`/`zsh`/`sh`), not for picking interpreters. Put the interpreter
invocation in `cmd` instead: `cmd="python3 -c '...'"`, not
`shell=python3, cmd="..."`. The `shell=<interpreter>` shortcut breaks
in subtle ways — `python3` works only with `login=False` (because the
SDK adds `-l`/`-i`), and other interpreters (`node`, `ruby`, `perl`)
take `-e` not `-c` so they fail even with `login=False`.

## Proxy Automation From Python

The sandbox image includes an installed `caido_api` module (`/opt/synapse-python/caido_api.py`). Import it explicitly when Python code needs Caido traffic or replay access:

```python
from caido_api import (
    close_client,
    list_requests,
    list_sitemap,
    parse_raw_response,
    repeat_request,
    scope_rules,
    view_request,
    view_sitemap_entry,
)
```

All network helpers are async. Use them inside `asyncio.run(...)` or an async
function, and close the shared client cleanly before exit:

```python
import asyncio

from caido_api import close_client, list_requests, view_request


async def main():
    try:
        posts = await list_requests(
            httpql_filter='req.method.eq:"POST" AND req.path.cont:"/api/"',
            first=50,
        )
        candidates = []
        for edge in posts.edges:
            request_id = edge.node.request.id
            body = await view_request(request_id, part="request")
            raw = body.request.raw.decode("utf-8", errors="replace")
            if "id=" in raw or "user=" in raw:
                candidates.append(request_id)

        print(f"{len(candidates)} candidates")
        print(candidates[:10])
    finally:
        await close_client()


asyncio.run(main())
```

Available helpers:

- `list_requests(httpql_filter=, first=50, after=, sort_by=, sort_order=, scope_id=)` returns a cursor-paginated Caido SDK `Connection`.
- `view_request(request_id, part="request")` returns a Caido SDK request object with `.request.raw` / `.response.raw` bytes.
- `repeat_request(request_id, modifications={...})` replays a captured request after modifying `url`, `method`, `params`, `headers`, `body`, or `cookies` and returns `{"session_id", "status", "error", "elapsed_ms", "response_raw"}` (first argument is `request_id`, NOT `id`).
- `parse_raw_response(raw_bytes)` decodes `response_raw` into `status_code`, `length`, `headers`, and bounded `body`.
- `list_sitemap(scope_id=, parent_id=, depth="DIRECT", page=1)` walks Caido's request-tree view of the discovered surface. Omit `parent_id` for root domains; pass an entry id with `depth="DIRECT"` or `"ALL"` to drill in.
- `view_sitemap_entry(entry_id)` returns one entry plus its 30 most recent related requests.
- `scope_rules(action, allowlist=, denylist=, scope_id=, scope_name=)` manages Caido scopes.
- `close_client()` closes the cached Caido SDK client cleanly.

For one-off arbitrary requests (e.g. probing a fresh endpoint, hitting an
external API), use `exec_command` with `curl` / `httpx` / `requests`. The
sandbox's `HTTP_PROXY` env routes all such traffic through Caido
automatically, so it shows up in `list_requests` and you can use
`repeat_request` to replay-and-modify any of it.

## Script-First Batching Pattern

Whenever testing >3 endpoints, parameter payloads, roles/IDs, or token mutations, prefer a single `/tmp/<task>.py` script via `caido_api.make_http_client()` that authenticates programmatically (avoiding manual token transcription errors) and logs compact status/length diffs for follow-up `list_requests` / `view_request` evidence inspection:

```python
from caido_api import make_http_client

with make_http_client() as client:
    token_a = client.post("http://target.tld/api/login", json={"email": "a@test", "password": "..."}).json()["token"]
    headers_a = {"Authorization": f"Bearer {token_a}"}
    for path in ["/api/orders/1", "/api/orders/2", "/api/profile"]:
        r = client.get(f"http://target.tld{path}", headers=headers_a)
        print(f"GET {path} -> {r.status_code} ({len(r.text)}B)")
```

## Workflow

For iterative exploit work, put code in a file:

```text
1. Create or edit a task-unique script under `/tmp/` (e.g. `/tmp/poc_<task-id>.py`, so it can't
   clobber a project file or another agent's script){% if filesystem_tools %} with `apply_patch` (workspace files only) or `exec_command` (for `/tmp/`){% else %} via `exec_command` (`cat <<'EOF' > /tmp/poc_<task-id>.py` or `Path.write_text(...)`){% endif %}.
2. Run it with `exec_command`: `python3 /tmp/poc_<task-id>.py`.
3. Edit and rerun until the proof-of-concept is reliable.
```

## Installing extra packages

The sandbox's Python lives in `/app/.venv`, and it is the active virtualenv
(`python3` / `pip` already resolve to it). The following libraries are
**pre-installed** — import them directly, no install step needed:
`requests`, `httpx`, `beautifulsoup4` (`bs4`), `lxml`, `pyjwt` (`jwt`),
`cryptography`, `hypothesis`, `flask_unsign`, `websockets`, `aiohttp`.

To add a one-off dependency for an exploit script, use `uv` (already in the
image and much faster than pip):

```bash
uv pip install --python /app/.venv/bin/python <package>
```

Plain `pip install <package>` also works because the venv is active. Install
before you import, so scripts don't fail with `ModuleNotFoundError`.
