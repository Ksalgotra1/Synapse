---
name: zero-day-hunting
description: "Backward taint slicing, invariant breaking, and exploit chaining. Use when hunting novel flaws beyond checklists."
---

# Zero-Day Hunting & Novel Vulnerability Discovery

Use this methodology when standard automated scanners (`opengrep` default rules, `nuclei`, `trivy`) return clean results or miss custom business logic, framework abstractions, protocol parsers, and multi-component interactions. Real-world zero-days rarely resemble textbook `eval(req.query.x)`: they hide across architectural seams, custom helper wrappers, normalization mismatches, and optimistic state assumptions.

Pair this skill with `analysis/source_aware_discovery` for complete sibling enumeration and `analysis/counterevidence` for rigorous closure discipline.

## Three Discovery Lenses

1. **Sink-to-Source Backward Taint Slicing** — Start at high-impact execution/trust sinks (`subprocess`, `eval`, `fs.write`, raw SQL, `http.fetch`, archive extractors, auth session assignment) and walk callers recursively upward until proving either complete sanitization on every branch or an attacker-reachable source.
2. **Parser & Normalization Differential Hunting** — Find seams where two components parse the same bytes differently (reverse proxy vs backend router, URL validator vs HTTP client, sanitizer vs browser DOM, auth check vs database lookup).
3. **State-Machine & Invariant Violation Discovery** — Model multi-step workflows (registration, MFA, checkout, invite, password reset, quota accounting) as explicit state transitions, then probe out-of-order steps, zombie tokens, race windows, and numeric/type confusion.

## Lens 1: Sink-to-Source Backward Analysis

Standard rules catch direct stdlib calls (`eval(input)`), while custom application helpers wrapping those primitives slip completely past regex rules. Sweep wrappers using `ast-grep` (`sg`), `tree-sitter`, and `ripgrep` (`rg`):

```bash
# Python: find all helpers invoking dangerous execution, deserialization, SQL, or file APIs
rg -n 'Popen|os\.system|eval\(|exec\(|pickle\.loads|yaml\.load|extractall|render_template_string|\.raw\(|text\(' /workspace/<repo>
sg run -l python -p 'subprocess.$FN($$$A, shell=True, $$$B)' /workspace/<repo>

# Node / TypeScript: custom template helpers, object merges, dynamic requires, child_process wrappers
rg -n 'child_process|vm\.run|Function\(|dangerouslySetInnerHTML|lodash\.merge|deepMerge|\$where|\$regex' /workspace/<repo>

# Go / Java: shell exec, reflection, raw SQL formatting, deserialization, unsafe path joins
rg -n 'exec\.Command|ObjectInputStream|Method\.invoke|fmt\.Sprintf\("SELECT|filepath\.Join|evalSymlinks' /workspace/<repo>
```

Once a sink function `helper(arg)` is located, map **every single caller** recursively across the entire repository:

```bash
rg -n 'def helper\(|function helper\(|helper\(' /workspace/<repo>
```

Typical real-world discovery: Web Route A validates `arg` strictly before calling `helper(arg)`, whereas Webhook Handler B, GraphQL Mutation C, Admin Bulk Importer D, or Async Background Job E invokes `helper(raw_payload)` without validation!

## Lens 2: Semantic & Parser Differentials

Zero-days emerge repeatedly wherever Component A validates string $S$ and Component B consumes parsed output $P(S)$:

### URL & SSRF Parsing Mismatches
Validators using regex or `urllib.parse` / Node `url.parse()` often disagree with `curl`, `requests`, `httpx`, `fetch`, or Go `net/http`:
- **Authority / Userinfo Confusion:** `https://allowed.com@127.0.0.1/`, `https://allowed.com#@evil.com/`, `https://127.0.0.1#@allowed.com/`, `https://allowed.com\@127.0.0.1/`
- **IPv4 / IPv6 Encoding Bypasses:**
  - Octal / Hex / Decimal integer IP: `http://0177.0.0.1/`, `http://0x7f000001/`, `http://2130706433/`, `http://0/`
  - IPv6 mapped / shortened: `http://[::1]/`, `http://[::]/`, `http://[::ffff:127.0.0.1]/`, `http://[::ffff:7f00:1]/`
- **Redirect & TOCTOU DNS Rebinding:**
  - `validate_url()` resolves hostname `safe-check.tld` -> public IP -> passes -> `requests.get(url)` follows `HTTP 302 Location: http://169.254.169.254/latest/meta-data/` OR resolves a second TTL-0 DNS lookup returning `127.0.0.1`!

### Path Normalization & Prefix Containment Bugs
- **Trailing-Separator Prefix Bypass:**
  ```python
  # VULNERABLE: '/var/app/uploads_secret/key'.startswith('/var/app/uploads') == True
  if os.path.abspath(target).startswith(BASE_DIR):
      return open(target)
  ```
- **`os.path.join` / `Path` Absolute Segment Reset:**
  ```python
  # VULNERABLE in Python: os.path.join('/app/uploads', '/etc/passwd') == '/etc/passwd'
  full_path = os.path.join(UPLOAD_DIR, user_filename)
  ```
- **Validate-Before-Decode Ordering Bugs:** Checking `".." in path` *before* calling `urllib.parse.unquote(path)` lets `%252e%252e%252fetc%252fpasswd` pass the validator and traverse downstream.
- **Archive Slip (Zip / Tar Symlink Escape):** Entry 1 writes symlink `uploads/link -> /app/config.py`; Entry 2 writes `uploads/link` overwriting host config even when naive `../` checks block Entry 2!

### Auth Middleware vs Router Path Confusion
- Middleware checking `req.path.startswith("/public")` while framework router normalizes `..`:
  `GET /public/../admin/users HTTP/1.1`
- Trailing slash / suffix / matrix semicolon / case mismatch:
  `/admin` blocked -> test `/admin/`, `/admin;.json`, `/admin%20`, `/ADMIN`, `//admin`, or spoofed proxy headers (`X-Original-URL`, `X-Rewrite-URL`, `X-Forwarded-For: 127.0.0.1`).

### Signature / Assertion Confusion ("Validated vs Consumed Mismatch")
Look for validation routines verifying signature/HMAC/schema on one parsed object, then passing a *re-serialized* or *differently indexed* object to downstream execution:
- Duplicate JSON keys (`{"role": "user", "role": "admin"}`): JSON schema validator picks first key `"user"`, downstream parser uses last key `"admin"`.
- SAML / XML wrapping: signature validator checks assertion `#1` (with `foundValid = true`), downstream app fetches `doc.getElementsByTagName("NameID")[0]` from unsigned sibling node `#0`!
- JWT `verify(tok)` bypassed by weak key / `alg=none` / key confusion (`RS256` -> `HS256` using public key PEM).

## Lens 3: State-Machine, Numeric & Concurrency Invariants

Diagram stateful endpoints explicitly:

```text
[Unauthenticated] -> [Login / Password Verified] -> [MFA Pending] -> [Authenticated] -> [Admin]
[Cart Open] -> [Apply Coupon] -> [Create Payment Intent] -> [Webhook Confirm] -> [Order Shipped]
```

Probe systematically:
1. **State Skipping:** Acquire a pre-MFA session cookie after password verification, ignore `/mfa/verify`, and invoke `/dashboard` or `/api/me` directly! Test skipping onboarding/KYC/payment steps by calling finalization endpoints directly with crafted IDs.
2. **Double-Action & Negative Math (`TOCTOU` + Sign Flips):**
   - Negative transfers (`amount: -100`), negative item quantity (`qty: -5`), `0.0001` rounding truncation (`0.4` cents rounding to `0` cost).
   - Concurrent `asyncio.gather` HTTP burst firing 10 simultaneous requests (`redeem`, `withdraw`, `vote`, `claim_invite`) inside one barrier window before DB lock/unique-constraint enforcement (`race_conditions`).
3. **Zombie Authority:** Revoke an API key, demote an org member, or log out — then replay old access tokens, refresh tokens, password-reset tokens, and active WebSockets!

## Primitive Chaining Playbook

Never stop at documenting minor flaws separately if combining two primitives achieves High/Critical impact:
- **Path-restricted File Write + Template Directory / Cron / Config Reload -> RCE**
- **Internal SSRF (loopback only) + Unauthenticated Redis (`6379`) RESP Smuggling -> Session Forgery / RCE**
- **CRLF Header Injection + Cache Key Confusion -> Stored XSS on Cached Page**
- **Info Leak (`SECRET_KEY` / source map / internal admin email) + Weak Auth / CSRF -> Full Account Takeover**
- **Prototype Pollution (`__proto__.shell` / EJS `outputFunctionName`) + Benign Render Route -> RCE**

## Evidence Discipline

- Prove dynamic zero-days cleanly via small isolated Python reproducer scripts under `/tmp/` routed through Caido (`127.0.0.1:48080`, clearing `NO_PROXY` for localhost), collecting **both** benign control and exploit `http_exchange_ids`.
- Capture exact `file:line` traces (`entrypoint`, `broken_control`, `sink`) and record unconfirmed leads cleanly as `open_proof_gap` (`needs_follow_up`), never fabricated proof.

## Concrete Multi-Language Taint Sink Sweeps (`ast-grep` + `rg`)

Use these focused starter patterns to map zero-day backward-slice roots cleanly without flooding context:

```bash
# Python: backward slice anchors across deserialization, file ops, templates, dynamic eval, SQL
rg -n 'pickle\.loads|marshal\.loads|yaml\.(unsafe_)?load|jsonpickle|render_template_string|jinja2\.Template|os\.system|subprocess\.|shutil\.unpack_archive|tarfile\.open|zipfile\.ZipFile' /workspace/<repo>

# Node / TypeScript: SSRF fetch wrappers, archive extractors, VM/dynamic eval, merge/clone helpers
rg -n 'node:vm|vm\.runIn|Function\(|unzipper|adm-zip|tar\.extract|lodash\.merge|hoek\.merge|child_process\.(exec|spawn|fork)' /workspace/<repo>

# Go / Java: XML/YAML parsers, reflection, unsafe path joins, Spring SpEL, OGNL
rg -n 'ExpressionParser|parseExpression|Ognl\.getValue|ObjectInputStream|XMLDecoder|DocumentBuilderFactory|filepath\.Clean|EvalSymlinks' /workspace/<repo>
```

## Differential Parser Testing Harness (URL / Path Validators)

Whenever code writes a custom URL allowlist, SSRF validator, or path sanitizer helper, isolate that helper cleanly in `/tmp/fuzz_helper.py` and probe edge-case vectors directly against the target parser rather than guessing behavior from reading lines:

```python
# Test custom target SSRF/redirect validator edge cases cleanly in sandbox Python
PROBES = [
    "http://127.0.0.1:8000/",
    "http://localhost./",
    "http://0177.0.0.1/",
    "http://2130706433/",
    "http://[::ffff:127.0.0.1]/",
    "https://trusted.example@127.0.0.1/",
    "https://127.0.0.1#@trusted.example/",
    "http://trusted.example\\@127.0.0.1/",
    "http://localtest.me/",
]
# Import or invoke the repository's validator against PROBES and compare parsed host vs httpx/curl target!
```

Always check **two** follow-on invariants once a parser bypass appears:
1. Does the validator run before HTTP redirects (`302 Location: http://127.0.0.1/`)?
2. Does HTTP client socket dialing re-resolve DNS independently after validation (`TOCTOU` DNS rebinding)?

Only file findings backed by a demonstrated bypass path into an actual live fetcher, database, renderer, or authorization check (`analysis/counterevidence`).

## Archive Extraction ("Zip Slip") & Unicode Normalization Edge Cases

Zero-day vulnerabilities repeatedly hide in file upload extractors and Unicode string validators:

### 1. Archive Symlink & Traversal Checklist (`zip` / `tar` / `7z`)
Check every upload/import extractor for ALL THREE failure modes (fixing only `#1` leaves `#2` and `#3` completely exploitable!):
1. **Parent Traversal (`../`):** Member entry named `../../app/config.py` joins outside extraction directory.
2. **Absolute Path Reset (`/etc/cron.d/pwn`):** Naive `os.path.join(dest, member)` resets cleanly to `/` whenever `member` starts with `/`!
3. **Symlink Write-Through (`tar` Type `SYMTYPE` / Zip external attr `0xA000`):** Member 1 extracts benign-looking symlink `subdir/link -> /app/main.py`; Member 2 extracts `subdir/link` overwriting `/app/main.py` even though both entry names stay inside `dest` lexically!

Always check extraction helpers for pre-extraction realpath resolution (`resolve().is_relative_to`) AND symlink rejection cleanly (`tarfile` Python `< 3.12` default `extractall` lacks `filter="data"`!).

### 2. Unicode NFKC Normalization & Case-Folding Traps
When auth filters validate filenames, hostnames, or XSS tags *before* a downstream component performs Unicode NFKC normalization or ASCII lowercasing:
- `＜script＞` (`\uff1c` / `\uff1e` fullwidth angle brackets!) passes strict ASCII `<` checks cleanly and turns into `<script>` after NFKC normalization!
- Turkish dotless `ı` (`\u0131`) or German `ß` uppercasing/`lower()` transforms alter email matching (`admin@target.tld` account takeover / duplicate account collision!) and RBAC allowlist comparisons!

Build focused reproducer snippets in `/tmp/unicode_probe.py` verifying parser normalization end-to-end against real HTTP handlers cleanly via Caido.
