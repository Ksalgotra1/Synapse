---
name: js-analysis
description: "JS bundles, source maps, retire CVEs, unlinked APIs, and postMessage. Use for JS code; do not use for host recon."
---

# Client-Side JavaScript & Bundle Analysis Playbook

Modern web applications (React, Next.js, Vue, Angular, Svelte, Vite) bundle large portions of API client definitions, internal admin routing tables, feature flags, environment config constants, and rich DOM handlers straight into browser-served `.js` files and optional `.js.map` source maps. Systematic JS triage converts frontends into a goldmine of unlinked APIs (`BFLA`), leaked server secrets, client-only security illusions, and DOM XSS / `postMessage` gadgets.

## Step 1: Collect Target JS Bundles & Check Source Maps (`.js.map`)

Gather JS asset paths either directly from mounted build directories (`dist/`, `.next/static/`, `build/`, `public/`) or from live traffic captured in Caido (async `caido_api`):

```python
import asyncio
from pathlib import Path
from caido_api import close_client, list_requests, parse_raw_response, view_request


async def collect_js_bundles() -> None:
    raw_dir = Path("/tmp/js_raw")
    raw_dir.mkdir(parents=True, exist_ok=True)
    seen: set[str] = set()
    try:
        conn = await list_requests(
            httpql_filter='req.path.regex:"\\.m?js(\\?|$)" AND resp.code.eq:200',
            first=60,
        )
        for edge in conn.edges:
            req = edge.node.request
            scheme = "https" if req.is_tls else "http"
            url = f"{scheme}://{req.host}:{req.port}{req.path}"
            if url in seen:
                continue
            seen.add(url)
            detail = await view_request(req.id, part="response")
            parsed = parse_raw_response(detail.response.raw if detail.response else None)
            if not parsed:
                continue
            body = parsed["body"]
            fname = raw_dir / f"{req.id}_{Path(req.path.split('?')[0]).name or 'bundle.js'}"
            fname.write_text(body, encoding="utf-8", errors="replace")
            print("Saved:", fname, len(body))
    finally:
        await close_client()


    fname_seen = set()
    # Second pass: fetch dynamically referenced lazy-loaded JS chunks (chunk-*.js, webpack/vite chunks)
    import re
    chunk_ref_re = re.compile(r'["\']([./a-zA-Z0-9_-]*(?:chunk|bundle|vendor|main|app)[a-zA-Z0-9_.-]*\.m?js(?:\?[^"\']*)?)["\']')
    base_origins = {u.rsplit("/", 1)[0] for u in seen}
    candidate_chunks: set[str] = set()
    for f in raw_dir.glob("*.js"):
        txt = f.read_text(encoding="utf-8", errors="replace")
        for m in chunk_ref_re.findall(txt):
            clean = m.lstrip("./")
            for origin_root in {tuple(u.split("/", 3)[:3]) for u in seen if "://" in u}:
                root_url = "/".join(origin_root)
                candidate_chunks.add(f"{root_url}/{clean}")
    from caido_api import make_http_client
    with make_http_client() as client:
        for curl in sorted(candidate_chunks - seen)[:40]:
            try:
                resp = client.get(curl, timeout=10)
                if resp.status_code == 200 and resp.text:
                    cpath = raw_dir / f"chunk_{Path(curl.split('?')[0]).name}"
                    cpath.write_text(resp.text, encoding="utf-8", errors="replace")
                    print("Saved chunk:", cpath, len(resp.text))
            except Exception:
                pass


asyncio.run(collect_js_bundles())
```

Immediately inspect the tail of every downloaded bundle for exposed **Source Maps (`//# sourceMappingURL=...`)**:

```bash
rg -n 'sourceMappingURL=' /tmp/js_raw
```

If `.js.map` fetches with HTTP `200 OK`, recover the full original TypeScript/JSX directory tree cleanly in Python:

```python
import json
from pathlib import Path

map_data = json.loads(Path("/tmp/main.js.map").read_text())
out_root = Path("/tmp/recovered_src")
for src_path, content in zip(map_data.get("sources", []), map_data.get("sourcesContent", [])):
    if not content:
        continue
    clean_rel = src_path.lstrip("webpack:///").lstrip("../")
    dest = (out_root / clean_rel).resolve()
    if dest.is_relative_to(out_root.resolve()):
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(content, encoding="utf-8")
```

*(Note cleanly: public source maps **without secrets or hidden server flaws** are low-signal observations on their own — use recovered source maps to find **real exploitable vulnerabilities** like unguarded admin APIs, leaked signing keys, or DOM XSS!)*

## Step 2: Deobfuscate, Scan Libraries (`retire`) & Check Secrets (`trufflehog`)

```bash
mkdir -p /tmp/js_clean
for f in /tmp/js_raw/*.js; do
  [ -e "$f" ] && js-beautify "$f" -o "/tmp/js_clean/$(basename "$f")" 2>/dev/null
done

# 1. Vulnerable frontend libraries (jQuery, Lodash, Handlebars, Bootstrap, DOMPurify versions)
retire --path /tmp/js_clean --outputformat json --outputpath /tmp/retire.json || true

# 2. High-entropy tokens & cloud/API key patterns in client bundles
trufflehog filesystem --no-update --json /tmp/js_clean > /tmp/js_secrets.json
```

## Step 3: Extract Hidden Endpoints, Client-Only Gates & Leaked Config

Search beautified bundles cleanly across any frontend framework (React, Angular, Vue, Svelte, Next, vanilla JS) for backend endpoints, HTTP verbs, client routes, roles, DTO fields, and public build env leakage:

```bash
rg -n '(["'\'']/[a-zA-Z0-9_.-]+/[a-zA-Z0-9_{}:/?=&.-]+["'\'']|fetch\(|axios\.|\.get\(|\.post\(|\.put\(|\.patch\(|\.delete\(|new WebSocket|canActivate|isAdmin|role\s*===|permissions|featureFlag|NEXT_PUBLIC_|VITE_|REACT_APP_)' /tmp/js_clean
```

Focus immediately on four high-impact patterns:
1. **Unlinked Admin / Internal APIs (`BFLA`):** SPAs frequently compile admin UI components containing `fetch("/api/admin/users")` or `axios.delete("/api/v1/org/...")` wrapped behind a React `user?.role === "admin"` check. **Test every admin/internal URL directly through Caido using a standard non-admin user token!**
2. **Client-Side-Only Enforcement (`Business Logic`):** Max upload sizes, coupon discounts, seat limits, extension checks (`file.name.endsWith(".png")`), or paywalls checked only in frontend validation before hitting unprotected REST/GraphQL mutations.
3. **Mistakenly Bundled Server Secrets (`NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`):** Developers accidentally prefix server secrets (`SECRET_KEY`, `SUPABASE_SERVICE_ROLE_KEY`, `JWT_SECRET`, `AWS_SECRET_ACCESS_KEY`) or leak server props via Next.js `__NEXT_DATA__` SSR scripts. Distinguish intentionally public keys (`pk_live_...`, public OAuth `client_id`) from privileged secrets (`counterevidence`).
4. **Cloud Buckets, Staging APIs & Third-Party Tenants:** Extract `*.s3.amazonaws.com`, `*.firebaseio.com`, `*.supabase.co`, and internal `staging.*` hosts for follow-up enumeration.

## Step 4: Trace DOM XSS & Cross-Origin Gadgets (`xss`, `browser_security`)

Search `/tmp/js_clean` (and `/tmp/recovered_src` if available) for unsafe browser sinks:

```bash
rg -n 'innerHTML|outerHTML|document\.write|insertAdjacentHTML|dangerouslySetInnerHTML|v-html|bypassSecurityTrust|eval\(|new Function\(|location\.(href|replace|assign)|addEventListener\(["\x27]message' /tmp/js_clean
```

- For **`postMessage` handlers**, inspect `event.origin` validation carefully:
  - Missing check -> critical cross-origin DOM XSS / token exfiltration!
  - Naive `.indexOf("target.com") !== -1` or `.includes("target.com")` -> bypassed cleanly by `https://target.com.attacker.example`!
- Confirm every suspected DOM XSS / `postMessage` gadget dynamically inside **`agent-browser --session <name>`** (proving JS execution with benign `alert`/`console` DOM evidence — never report dead unreachable code paths!).

## Next.js, Vite & React Specific Bundle Patterns

Modern React SSR/SPA builds embed structured application metadata right inside HTML `<script>` elements and hashed chunks:

```bash
# Inspect SSR hydration props cleanly from captured HTML responses (often leaks non-UI DB fields!)
rg -n '__NEXT_DATA__|__NUXT__|__INITIAL_STATE__|__REMIX_CONTEXT__' /tmp/js_raw /tmp/html_dumps

# Locate dynamically lazy-loaded admin/settings chunk filenames in Webpack/Vite manifests
rg -n 'chunk-|webpackChunk|import\(["\x27]\./' /tmp/js_clean | head -n 60
```

When `__NEXT_DATA__` or Server Component RSC payloads (`_rsc=1`) render on authenticated pages:
1. Diff JSON keys in SSR hydration blobs vs visible DOM fields: developers often pass full Sequelize/Prisma `user` objects (`passwordHash`, `resetToken`, `internalNotes`, peer emails) into `getServerSideProps` (`BOPLA` / `information_disclosure`)!
2. Inspect React `dangerouslySetInnerHTML`, `href={userUrl}` (`javascript:alert(1)` XSS bypass inside React!), Vue `v-html`, and Angular `DomSanitizer.bypassSecurityTrustHtml`.

## High-Yield `postMessage` Audit Checklist

Search listeners cleanly in deobfuscated client JS:

```javascript
// INSECURE: accepts messages from ANY origin or uses weak substring check!
window.addEventListener("message", (event) => {
  if (!event.origin.includes("app.example.com")) return; // evil-app.example.com or app.example.com.attacker.tld bypasses!
  document.getElementById("out").innerHTML = event.data.html;
});

// SECURE: strict exact origin equality against explicit allowlist Set + textContent/safe schema
const ALLOWED_ORIGINS = new Set(["https://app.example.com", "https://admin.example.com"]);
if (!ALLOWED_ORIGINS.has(event.origin)) return;
```

Test live `postMessage` DOM sinks via `agent-browser --session <name>` cleanly: open an iframe pointing to the target page from a secondary local server (`http://127.0.0.1:9998`), invoke `iframe.contentWindow.postMessage(...)`, and observe resulting DOM/network execution!

## Complete Bundle Deobfuscation & Hidden Endpoint Audit Script (`/tmp/js_triage.py`)

Automate endpoint, HTTP verb call, router path, JSON field, sourceMapURL, secret candidate, and sink extraction cleanly across downloaded JS bundles without flooding stdout:

```python
import re
from pathlib import Path

root = Path("/tmp/js_clean")
static_exts = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".css", ".woff", ".woff2", ".ttf", ".ico", ".eot")
endpoint_re = re.compile(r'["\'](/[a-zA-Z0-9_.-]+(?:/[a-zA-Z0-9_{}:/?=&.,*-]*)+)["\']')
http_call_re = re.compile(r'(?:fetch|axios|http|\$http|request)\s*(?:\.\s*(?:get|post|put|patch|delete|head|options))?\s*\(\s*["\'`]([^"\'`]{2,140})["\'`]')
sink_re = re.compile(r'\b(dangerouslySetInnerHTML|bypassSecurityTrust\w*|innerHTML|outerHTML|document\.write|eval|insertAdjacentHTML|sourceMappingURL)\b')

endpoints: set[str] = set()
http_calls: set[str] = set()
sinks: list[tuple[str, int, str]] = []
for f in sorted(root.glob("*.js")):
    for idx, line in enumerate(f.read_text(errors="replace").splitlines(), start=1):
        for m in endpoint_re.findall(line):
            base = m.split("?")[0].lower()
            if not base.endswith(static_exts) and len(m) <= 140:
                endpoints.add(m)
        for m in http_call_re.findall(line):
            http_calls.add(m)
        if sink_re.search(line):
            sinks.append((f.name, idx, line.strip()[:120]))

print("Discovered candidate JS paths:", len(endpoints))
for ep in sorted(endpoints)[:100]:
    print(" ", ep)
print("HTTP client call targets:", sorted(http_calls)[:60])
print("Matched DOM/sourcemap sinks:", len(sinks))
for row in sinks[:30]:
    print(" ", row)
```

Verify any flagged DOM sink interactively using `agent-browser --session <name>` rather than reporting unexecuted code patterns!
