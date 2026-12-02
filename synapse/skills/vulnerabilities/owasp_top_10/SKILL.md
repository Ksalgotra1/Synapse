---
name: owasp-top-10
description: "Umbrella OWASP Web (A01-A10) & API methodology + Level-3 replay/matrices. Use for broad coverage; pair specialist skills."
---

# OWASP Top 10 & API Top 10 Methodology

Use this skill as the **systematic coverage map** across web applications and APIs. Never file copy-paste "OWASP A01 issue" report titles: every finding must state the exact broken security invariant, root-cause `file:line`, and reproducible baseline-vs-exploit evidence.

For specialized depth on demand, load the Level-3 resources or pair with `technologies/llm_applications`:
- **OWASP API Top 10 (API1–API10) & Evidence Matrix:** `load_skill(skills=["vulnerabilities/owasp_top_10"], resource="references/owasp_api_matrix.md")`
- **OWASP LLM01:2026–LLM10 & Agentic Crosswalk:** `load_skill(skills=["vulnerabilities/owasp_top_10"], resource="references/owasp_llm_crosswalk.md")`
- **Verified Async Caido Differential Replay Script:** `load_skill(skills=["vulnerabilities/owasp_top_10"], resource="scripts/caido_diff_replay.py")`

## Unified OWASP Web Top 10 Coverage Matrix (A01-A10)

| Category | Core Security Invariant | High-Yield Checks & Probes | Specialist Skills |
|---|---|---|---|
| **A01 Broken Access Control** | Every route, object lookup (`API1 Broken Object Level Authorization`), CORS check, and admin action enforces server-side caller identity and ownership | Swap IDs/UUIDs between Principal A & B, verb/override tampering (`PUT`/`PATCH`/`DELETE`), CORS origin reflection + credentials | `idor`, `broken_function_level_authorization`, `csrf`, `open_redirect`, `path_traversal_lfi_rfi` |
| **A02 Cryptographic Failures** | Secrets, passwords, tokens, and cookies use vetted crypto, CSPRNGs, and protected storage/transport | Hardcoded fallback `SECRET_KEY`/`JWT_SECRET`, `MD5`/`SHA1` hashes, predictable reset tokens, unencrypted cookies | `authentication_jwt`, `weak_password_detection`, `information_disclosure`, `secret_scanning` |
| **A03 Injection** | Untrusted input never crosses SQL, NoSQL, shell, template, XML, or OS argv parser boundaries unparameterized | Boolean/time SQLi, `ORDER BY` injection, `$ne`/`$regex` NoSQL coercion, SSTI, `;`/`--option` argv smuggling, XSS | `sql_injection`, `nosql_injection`, `xss`, `ssti`, `rce`, `argument_injection`, `query_language_injection`, `xxe` |
| **A04 Insecure Design** | Workflows, quotas, pricing, state machines, and concurrency limits enforce business invariants end-to-end | Skipped workflow steps (`/confirm`), negative amounts, concurrent double spends (`TOCTOU`), MFA state bypass | `business_logic`, `race_conditions`, `semantic_confusion` |
| **A05 Security Misconfiguration** | Builds disable debug consoles, default credentials, permissive CORS, open admin UIs, and verbose tracebacks | Werkzeug `/console`, Swagger/GraphQL introspection in prod, directory listing, unauth Redis/Postgres ports | `information_disclosure`, `header_injection`, `docker_containers`, `aws`, `kubernetes` |
| **A06 Vulnerable & Outdated Components** | Direct/transitive dependencies, containers, CI workflows, and runners have no reachable CVEs or hijack paths | `trivy fs --list-all-pkgs`, `govulncheck ./...`, `retire`, `npx` confusion, unpinned `@main` GitHub Actions | `dependency_cve_scanning`, `npx_confusion`, `github_actions` |
| **A07 Identification & Authentication Failures** | Login, MFA, resets, OAuth/OIDC, and session rotation bind identity unforgeably across every state change | JWT `alg=none`/confusion, unrotated sessions, leaked reset tokens, `X-Forwarded-For` throttle bypass, OAuth `redirect_uri`/`state` | `authentication_jwt`, `weak_password_detection`, `oauth`, `auth0` |
| **A08 Software & Data Integrity Failures** | Deserialized blobs, CI pipelines, signed webhooks, and packages validate provenance before evaluation | `pickle`/`yaml.load`/`ObjectInputStream`, missing webhook HMAC check, `pull_request_target` PR checkout | `insecure_deserialization`, `prototype_pollution`, `github_actions`, `infrastructure_lifecycle` |
| **A09 Security Logging & Monitoring Failures** | Auth failures, privilege mutations, and CRLF headers remain unspoofable and fail closed | CRLF log/header injection (`%0d%0a`), silent auth-middleware fail-open `catch` blocks | `header_injection`, `business_logic` |
| **A10 Server-Side Request Forgery (SSRF)** | URL fetchers, webhooks, PDF renderers, and importers validate scheme, resolved IP, and redirects | `127.0.0.1`, `169.254.169.254`, IPv6 `[::ffff:127.0.0.1]`, octal/hex IPs, `302` redirect/DNS rebinding, SVG/XXE | `ssrf`, `insecure_file_uploads`, `xxe` |

## White-Box SAST-to-DAST & Multi-Principal Verification

1. **Triage Static Leads:** Correlate `opengrep`, `gitleaks`/`trufflehog`, `trivy fs`, and bounded `ast-grep` with router/middleware entrypoints in `/workspace/<repo>`.
2. **Isolate Three Identities:** Establish Anonymous, Principal A (owner), and Principal B (peer tenant) before replaying requests through Caido (`127.0.0.1:48080`, clearing `env NO_PROXY=` for loopback targets).
3. **Compare Outcome & State, Not Just Status:** Confirm concrete access/mutation via Caido baseline + exploit HTTP History `request_id` pairs (`view_request`), using `scripts/caido_diff_replay.py` for automated multi-principal replay checks.
4. **Prevent Duplicate Causes:** File one report per smallest shared root cause, keep unguarded sibling endpoints separate when their guards differ (`source_aware_discovery`), and calibrate impact strictly via `counterevidence` and `severity_calibration`.

## Stack-to-Skill Routing Matrix

| Observed Component | Batch-Load via `load_skill` | Priority High-Signal Checks |
|---|---|---|
| **REST / JSON API** | `protocols/rest_api`, `vulnerabilities/idor`, `vulnerabilities/mass_assignment` | Cross-tenant ID/UUID swaps, `role`/`is_admin` property binding, verb/override drift |
| **GraphQL Endpoint** | `protocols/graphql`, `vulnerabilities/broken_function_level_authorization`, `vulnerabilities/idor` | Introspection schema, unguarded mutations, nested resolver BOLA, alias batching |
| **SPA (React / Next / Vue)** | `frameworks/nextjs` (or `express`), `reconnaissance/js_analysis`, `vulnerabilities/xss` | `__NEXT_DATA__`/RSC leaks, unlinked admin routes, `postMessage`, DOM XSS (`agent-browser`) |
| **Upload / Webhook / Importer** | `vulnerabilities/insecure_file_uploads`, `vulnerabilities/ssrf`, `vulnerabilities/path_traversal_lfi_rfi` | Extension/MIME bypass, polyglot SVG XSS, zip symlink extraction, internal SSRF redirects |
| **LLM / RAG / MCP Agent** | `technologies/llm_applications`, `vulnerabilities/llm_prompt_injection`, `vulnerabilities/agentic_system_security` | Indirect prompt injection, RAG cross-tenant retrieval leaks, excessive tool agency |
