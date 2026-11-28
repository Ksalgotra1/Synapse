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
   - Run one bounded SAST/SCA baseline (`opengrep` with `--timeout 5 --timeout-threshold 1 --max-memory 2048 --exclude ...` + fallback, decoupled `sg`/`tree-sitter`, `gitleaks`/`trufflehog`, `trivy fs --offline-scan` + `retire` fallback on `num=0`).
   - Enumerate concrete backend routes/handlers **and** frontend/SPA routes, client guards, and DOM sinks (no wildcards or SPA catch-alls).
   - Verify a live URL or boot **1** shared app, seed non-admin principals, and publish granular `5–10`-route risk groups (`file:line` leads, URL, venv, credentials, SPA routes) to team notes.
2. Execute Stage-2 discovery in two layers:
   - **Wave 1 (Tight Owners):** `6–8` backend hunters (`5–10` routes each) + `1` browser/SPA hunter (`20+` route apps). Checklist every route on turn 1, test all flaw classes before exit, keep coverage rows atomic (`attack_classes_tested`), file 1 report per broken endpoint/control.
   - **Wave 2 (Class Sweeps + Capped Closure):** Sweep uncovered classes (Mass Assignment, Direct File/Key/Log/Null-Byte Exposure, Auth/JWT/CSRF/Enum, SQL/NoSQL/Cmd/SSTI, SCA) before finishing; cap retries on runtime-blocked rows at 1 pass.
3. Run a post-evidence chaining pass and calibrate findings cleanly.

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
- Dynamic live proof is required for `confidence: high`. File `confidence: medium` (naming the exact runtime gate in `confidence_rationale`) when a complete `source -> control -> sink -> impact` trace is confirmed in shipped code but live reproduction is blocked strictly by an observed env/feature gate. Calibrate Low/Medium findings via CVSS 3.1 (`Downgrade, Don't Delete`).
- Keep scanner output concise, deduplicated, and mapped to concrete code locations.
