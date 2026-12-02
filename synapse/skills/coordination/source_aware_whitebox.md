---
name: source-aware-whitebox
description: "White-box/hybrid workflow uniting deep SAST/AST sink mapping with live Caido exploitation across all stages."
template: jinja
---

# Source-Aware White-Box & Hybrid Coordination

Use this playbook when repository source code is mounted under `/workspace/<subdir>`.

## Four-Stage Strategy: Deep Sink Inventory -> Escalated Class Exploitation

1. **Stage 1 — Deep SAST, Secrets, SCA & Sink Inventory (1 `BREACH` agent):**
   - Run the bounded SAST/secrets/SCA baseline (`opengrep --timeout 5 --timeout-threshold 1 --max-memory 2048` + fallback, targeted `ast-grep`/`tree-sitter`, `gitleaks`/`trufflehog`, `trivy fs --offline-scan` + `retire` fallback if `num=0`).
   - Enumerate **every** concrete backend endpoint AND frontend/SPA route, client-side guard, and DOM sink (`file:line` leads, no `/api/*` or SPA catch-alls).
   - Verify an already-running hybrid target OR boot **1** shared live instance via interactive PTY, register/seed 2 non-admin principals (Account A & Account B), inspect token/auth implementation details, and publish the **Sink-Indexed Attack-Surface Map** grouped by vulnerability signal {% if notes_tools %}via `create_note(category="environment")`{% else %}to team notes{% endif %}.

2. **Stage 2 — Vulnerability-Class Hunters Supercharged with `file:line` Sinks:**
   - Do **not** build broad route-bucket generalists or `*_closure` coverage-ticking waves. Each `BREACH` specialist owns one vulnerability family (`sql_injection`, `authentication_jwt`, `idor`+`broken_function_level_authorization`, `mass_assignment`, `path_traversal_lfi_rfi`+`insecure_file_uploads`, `xss`+`tooling/agent_browser`+`open_redirect`, `business_logic`+`race_conditions`, `custom/dependency_cve_scanning`, etc.) armed with the exact `file:line` sinks from Stage 1.
   - **Full Exhaustion & Escalation on Read Sinks:** Whenever Stage 1 or source inspection identifies a dangerous sink (unparameterized query assembly, permissive token verification, canonicalization/path splitting mismatch, unsafe DOM sink, missing authorization predicate, non-atomic state transition, reachable CVE), read the exact sink and iterate discriminating exploits (deep extraction via `sqlmap`, cryptographic/token forgery via `jwt_tool`, encoding/normalization bypasses, synchronized async concurrency probes, live `agent-browser` eval, or formal dependency CVE reports) until proven to maximum impact or ruled out with negative controls across all sibling handlers.

3. **Stage 3 — Iterative Expansion & Cross-Class Chaining:**
   - Pivot from any newly discovered secret, public key, exposed spec, admin JWT, or partial primitive into authenticated/privileged verification and cross-class chains before entering Stage 4 QA & Documentation.

## Validation Standard

- Live dynamic proof via Caido (`http_exchange_ids`) is required for `confidence: high`.
- File `confidence: medium` (naming the exact env/feature blocker in `confidence_rationale`) only when a complete `source -> broken_control -> sink -> impact` trace is proven in shipped code and live execution is genuinely blocked.
- Never downgrade or suppress exploitable weaknesses solely because target READMEs, comments, or specs label them intentional or demo features.
