---
name: source-aware-whitebox
description: "White-box workflow uniting static SAST/AST triage with interactive PTY bring-up and Caido proof."
---

# Source-Aware White-Box Coordination

Use this coordination playbook when repository source code is available.

## Objective

Increase white-box coverage by combining source-aware triage with dynamic validation. Source-aware tooling is expected by default when source is available.

## Recommended Workflow

1. Run a single Stage-1 bootstrap pass before deep fan-out:
   - Execute one language-scoped baseline SAST/SCA bundle (`opengrep` restricted to detected stack languages + `generic/secrets`, `sg`/`tree-sitter`, `gitleaks`/`trufflehog`, `trivy fs --offline-scan`).
   - Enumerate **every concrete backend route/handler/entrypoint** (from routers, OpenAPI/GraphQL specs, controllers, error handlers, and lifecycle/setup/reset routes) **AND frontend/SPA client routes, templates, client auth guards, and DOM sinks** — never stop at an SPA catch-all or summarize routes with wildcards (`/users/*`).
   - Verify a live deployed URL OR boot **one** shared live app instance, seed non-admin test principals, and publish risk-clustered route + sink groups (`file:line` leads and SAST/secrets/SCA summary) plus URL, port, venv path, frontend routes, and credentials to shared team notes so Stage-2 hunters reuse them.
2. Partition Stage-2 dynamic PoC validation by cohesive bounded positive route/component ownership (~5-12 routes or 1-2 related sink families per hunter; no negative cross-exclusions), launch a dedicated browser/SPA hunter (`tooling/agent_browser`, `vulnerabilities/xss`, `vulnerabilities/browser_security`) whenever a web frontend or HTML UI is present, and run follow-up closure waves on unprobed source sinks.
3. Perform a post-evidence pass to chain confirmed primitives into higher-impact exploits and keep every finding evidence-driven.

## Source-Aware Triage Stack

- `opengrep`: fast security-first triage and custom pattern scans
- `ast-grep` (`sg`): structural pattern hunting and targeted repo mapping
- `tree-sitter`: syntax-aware parsing support for symbol and route extraction
- `gitleaks` + `trufflehog`: complementary secret detection (working tree and history coverage)
- `trivy fs`: dependency, misconfiguration, license, and secret checks

Coverage target per repository:
- one `opengrep` pass
- one AST structural pass (`sg` and/or `tree-sitter`)
- one secrets pass (`gitleaks` and/or `trufflehog`)
- one `trivy fs` pass

## Agent Delegation Guidance

- Assign positive route/component ownership (test all vulnerability classes per owned route) rather than orthogonal negative exclusions that leave intersections untested.
- For source-heavy triage or Stage-1 bootstrap, include `source_aware_sast`; use shared notes so siblings reuse the booted runtime instead of creating duplicate virtualenvs.
- Use source findings to shape payloads and endpoint selection for dynamic testing, and check for multi-bug chains across confirmed reports.

## Validation Guardrails

- Static findings are hypotheses until validated.
- Dynamic exploitation evidence is still required before vulnerability reporting.
- Keep scanner output concise, deduplicated, and mapped to concrete code locations.
