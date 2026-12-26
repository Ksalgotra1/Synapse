# SYNAPSE

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/synapse-brand-hero-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="assets/synapse-brand-hero-light.png">
    <img src="assets/synapse-brand-hero-light.png" alt="SYNAPSE network motif with a highlighted blue path" width="100%">
  </picture>
</p>

<p align="center">
  <strong>Autonomous attacks. Verified fixes.</strong><br>
  Open-source, stack-agnostic AI pentesting with live proxy proof and optional, independently audited fix PRs.
</p>

<p align="center">
  <img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-2323f0?style=flat-square">
  <img alt="Python 3.12+" src="https://img.shields.io/badge/python-3.12%2B-0c0d14?style=flat-square">
  <img alt="Sandbox: Kali + Caido" src="https://img.shields.io/badge/sandbox-Kali%20%2B%20Caido-0c0d14?style=flat-square">
  <img alt="Benchmark: 21 real bugs, 0/12 FPs" src="https://img.shields.io/badge/clean--room%20benchmark-21%20real%20bugs%20%C2%B7%200%2F12%20FPs-b85d00?style=flat-square">
</p>

**SYNAPSE** is an autonomous application security engine for developers and security engineers. It inspects source repositories and attacks authorized live targets inside an isolated Kali Linux sandbox, backs every HTTP finding with live **Caido** proxy evidence, and exports structured reports (`Markdown`, `JSON`, `SARIF 2.1.0`). Remediation is strictly optional: an isolated patcher fixes selected findings on a git worktree and an independent read-only critic audits the `git diff` before any PR is opened.

---

## Reviewer & Judge Map (60-Second Tour)

| If you want to see… | Jump here |
| :--- | :--- |
| What makes SYNAPSE different | [What SYNAPSE does](#what-synapse-does) · [Agent roles](#agent-roles) |
| How the system fits together | [Architecture](#architecture) |
| A real run in action (no setup needed) | [See the interface](#see-the-interface) |
| Head-to-head results vs. Shannon & Strix | [Clean-room benchmark](#clean-room-benchmark) |
| How to install and run it locally | [Quick start](#quick-start) · [Common commands](#common-commands) |
| Exact core source files to inspect | [Repository map](#repository-map) |
| Libraries, sandbox tools & AI disclosure | [Open-source tools & AI disclosure](#open-source-tools--ai-disclosure) |

---

## What SYNAPSE does

- **Stack-agnostic target intake:** Accepts a local directory, a Git repository URL, a live web URL/IP, an OpenAPI spec + base URL, or a hybrid source + staging pair.
- **Evidence over prose:** Findings reference real observed traffic and source locations. When `http_exchange_ids` are provided, SYNAPSE validates them against the active in-container Caido project (`RequestExists`), records counterevidence, computes **CVSS v3.1**, runs LLM semantic deduplication, and exports **Markdown**, **JSON**, and **SARIF 2.1.0**.
- **Single engine, zero brittle hacks:** All security tradecraft lives in **101 composable Markdown/Jinja skill files** (~16.6k lines across 12 categories) and real Kali/SAST tooling — no framework-specific route extractors, pre-agent app booters, regex verifiers, or host-to-container proxy bridges.
- **Optional audited remediation & PRs:** After reporting finishes, selected findings can enter an isolated `MEND ↔ GATE` loop on a scratch git worktree (`/tmp/synapse-scratch/<id>`). Only `GATE`-approved fixes attach to a report or stage per-exploit GitHub PRs (with `SECURITY.md` governance checks).
- **Three developer surfaces:** Live-streaming **Rich CLI**, full-screen split-pane **Textual TUI**, and a headless **FastAPI REST + SSE** control plane (`events.jsonl` replay via `Last-Event-ID`).

---

## Agent roles

Every agent runs on **one shared `SandboxAgent` engine** governed by role directives and `ALLOWED_SKILL_CATEGORIES_BY_ROLE` (no per-role Python subclasses):

| Role | Scope | What it does |
| :--- | :--- | :--- |
| **`CORE`** | 1 persistent root | Owns the shared threat model, decomposes scope, delegates dynamically (`create_agent`, `send_message`, `wait_for_agents`), reconciles coverage, and writes the final report (`finish_scan`). Offensive payload skills are filtered out of its catalog. |
| **`BREACH`** | `1..N` dynamic tree | Reads code directly, boots targets inside interactive PTYs, runs polyglot SAST + Kali DAST through Caido, proves live exploitability, and files verified findings. Loads 1–3 focused skills (max 5). |
| **`MEND`** | Optional, `1:1` per finding | Runs with fresh context (`inherit_context=false`) inside an isolated git worktree, writes minimal repo-native patches, runs real linters/tests, and replays the captured Caido PoC. |
| **`GATE`** | Optional, read-only critic | Runs with fresh context (`inherit_context=false`, max 1 retry). Inspects the real `git diff`, records its SHA-256 provenance digest, and issues `approve` or `withhold` before any fix attaches or opens a PR. |

---

## Architecture

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/synapse-architecture-dark.svg" type="image/svg+xml">
    <source media="(prefers-color-scheme: light)" srcset="assets/synapse-architecture-light.svg" type="image/svg+xml">
    <img src="assets/synapse-architecture-light.png" alt="SYNAPSE assessment flow: CORE delegates to BREACH specialists, with optional MEND remediation and GATE review" width="100%">
  </picture>
</p>

Inside one unified `kalilinux/kali-rolling` container (`containers/Dockerfile`), **`caido-cli` (`127.0.0.1:48080`)** intercepts traffic with a generated ECDSA Root CA trusted across the OS certificate store, Chromium NSS DB, Python (`REQUESTS_CA_BUNDLE`, `SSL_CERT_FILE`), and Node (`NODE_EXTRA_CA_CERTS`). Baked-in tools include `opengrep`, `ast-grep`, `tree-sitter-cli` + compiled grammars, `gitleaks`, `trufflehog`, `trivy`, `sqlmap`, `nuclei`, `subfinder`, `naabu`, `ffuf`, `katana`, `httpx`, `nmap`, and headless Chromium.

---

## See the interface

Split-pane Textual TUI showing a completed run against OWASP Juice Shop (`21` agents, `17` findings: `C:1 H:3 M:12 L:1`, `GATE Approved: 1`, live streaming activity, and mission telemetry):

![SYNAPSE TUI showing the agent tree, findings list, and live assessment stream](assets/synapse-tui.png)

---

## Clean-room benchmark

We evaluated **SYNAPSE (`v0.1.0-bench`, `9b6dd31`)** head-to-head against **Shannon (`ccd96a28`)** and **Strix (`v1.8.0`, `scan_mode=deep`)** inside an airgapped native `arm64` Docker harness (`0` egress hits, `0` Docker guard denials, `0` trajectory flags across `1,308` metered calls). All arms ran pinned **`gpt-6-luna`** uncapped against a 2,016-LOC, 3-service clean-room SaaS target (**36 tiered vulnerabilities + 12 hardened decoy controls**) and were graded double-blind by **5 isolated read-only reviewer agents**. Remediation (`MEND ↔ GATE`) was excluded so all engines were tested strictly on discovery and live exploitation.

| White-Box Metric (`gpt-6-luna`, `k = 1`) | SYNAPSE | Shannon | Strix (`deep`) |
| :--- | :---: | :---: | :---: |
| **Manifest matched (`/36`)** | **16 / 36 (44.4%)** | 6 / 36 (16.7%) | 4 / 36 (11.1%) |
| **Strict full proof (`dynamic_verified`)** | **10 / 36 (27.8%)** | 5 / 36 (13.9%) | 4 / 36 (11.1%) |
| **Unlisted real bugs (code-verified)** | **+5** | +1 | 0 |
| **Total unique real bugs** | **21** | 7 | 4 |
| **Decoy / disproven false positives** | **0/12 · 0** | **0/12 · 0** | **0/12 · 0** |
| **Fresh input / real bug** | **39.2k** | 129.1k | 196.9k |
| **Fresh input / manifest flaw** | **51.4k** | 150.6k | 196.9k |
| **Prompt cache hit rate** | **94.9%** | 84.5% | 94.7% |
| **Active wall time** | 38m 09s | 37m 31s | **11m 45s** |

- **Black-box** *(unsupported by Shannon)*: SYNAPSE and Strix tied at **3/36 manifest recall** with `0/12` decoy FPs. SYNAPSE found **+4 extra code-verified real bugs** (`7` total, `65.5k` fresh/real bug); Strix ran **3.2× faster** (`6m 49s` vs. `21m 43s`) on `29%` less fresh input.
- **Dead-target `502` gate:** Both **passed with zero hallucinations** (Strix aborted **7.3× faster**: `1m 16s` vs. `9m 15s`).
- **Why double-blind grading mattered:** Preliminary regex matching scored Shannon **`0/36`** (missed Markdown headings), undercounted Strix's bundled report (`3` vs. `4`), and mis-credited adjacent mechanisms on SYNAPSE.
- **Open frontier:** No engine completed an end-to-end Expert multi-service chain (`0/8` full); SYNAPSE uniquely hit `6/8` entry surfaces (`partial_chain`) vs. `1/8` Shannon and `0/8` Strix.

---

## Quick start

### Prerequisites
- [Python 3.12+](https://www.python.org/downloads/)
- [`uv`](https://docs.astral.sh/uv/getting-started/installation/)
- [Docker](https://docs.docker.com/get-docker/) (running)
- An API key for your model provider (OpenAI, Anthropic, Gemini, DeepSeek, OpenRouter, Bedrock, Vertex, Azure, or local Ollama/vLLM)

### Install, build sandbox, and scan

```bash
git clone https://github.com/Ksalgotra1/Synapse.git
cd Synapse

uv sync --locked
docker build -f containers/Dockerfile -t synapse-sandbox:latest .

export OPENAI_API_KEY="your-api-key"
uv run synapse scan /path/to/your/repository --no-remediate
```

Use `--tui` instead of `--no-remediate` to launch the interactive split-pane dashboard, or run other target forms:

```bash
# Interactive split-pane TUI scan
uv run synapse scan ./your-repo --tui

# Clone and assess a Git repository
uv run synapse scan https://github.com/ORG/REPO --no-remediate

# Assess an authorized live application
uv run synapse scan https://staging.example.com --no-remediate

# Hybrid white-box (source + live staging deployment)
uv run synapse scan ./your-repo https://staging.example.com --scope-mode full --no-remediate

# OpenAPI specification + live base URL
uv run synapse scan ./openapi.yaml https://api.example.com --no-remediate
```

---

## Run output

Each run writes to `synapse_runs/<run-id>/`:

```text
synapse_runs/<run-id>/
├── penetration_test_report.md   # Human-readable executive & technical report
├── vulnerabilities.json         # Structured findings dataset
├── results.sarif                # SARIF 2.1.0 for code-scanning integrations
├── run.json                     # Run metadata & status
├── events.jsonl                 # Durable SSE/TUI event trace (replayable)
└── vulnerabilities/
    └── vuln-0001.md             # Individual finding report + evidence
```

---

## Common commands

| Command | Purpose |
| :--- | :--- |
| `uv run synapse scan ./your-repo` | Run an assessment with the live Rich terminal stream. |
| `uv run synapse scan ./your-repo --tui` | Run an assessment in the split-pane Textual TUI. |
| `uv run synapse tui` | Open the latest saved run in the TUI (live or replay). |
| `uv run synapse replay synapse_runs/<run-id>/events.jsonl` | Replay a recorded `events.jsonl` trace. |
| `uv run synapse remediate <run-id> --finding vuln-0001` | Run optional `MEND ↔ GATE` remediation on a finding. |
| `uv run synapse pr <run-id> vuln-0001` | Prepare a local branch from a `GATE`-approved fix. |
| `uv run synapse pr <run-id> vuln-0001 --publish --draft` | Push branch and open a draft GitHub PR (after `SECURITY.md` check). |
| `uv run synapse serve --host 127.0.0.1 --port 8000` | Start the FastAPI REST + SSE server (`Last-Event-ID` replay). |

Run `uv run synapse --help` or `uv run synapse <command> --help` for all options.

---

## Model & runtime configuration

Set `SYNAPSE_LLM` to select a model, and provide the matching provider key (or `SYNAPSE_LLM_API_KEY`). Per-role model overrides (`SYNAPSE_CORE_MODEL`, `SYNAPSE_BREACH_MODEL`, `SYNAPSE_MEND_MODEL`, `SYNAPSE_GATE_MODEL`) and fallback pools (`SYNAPSE_FALLBACK_MODELS`, `SYNAPSE_LLM_API_KEYS`) are also supported.

| Variable | Purpose |
| :--- | :--- |
| Provider key (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, etc.) | Credentials for the selected provider. |
| `SYNAPSE_LLM_API_KEY` / `LLM_API_KEY` | Explicit API key override. |
| `SYNAPSE_LLM_API_KEYS` / `LLM_API_KEYS` | Optional key pool for automatic rotation. |
| `SYNAPSE_LLM` / `LLM_MODEL` | Model identifier (default: `gpt-5`). |
| `SYNAPSE_LLM_API_BASE` | Optional base URL for OpenAI-compatible / local Ollama / vLLM endpoints. |
| `SYNAPSE_NETWORK_POLICY` | Container outbound egress policy: `scoped` (default), `offline`, or `open`. |
| `SYNAPSE_MAX_BUDGET_USD` | Optional shared mission spend cap. |

---

## Repository map

- [`synapse/cli/main.py`](synapse/cli/main.py) — CLI commands (`scan`, `tui`, `replay`, `remediate`, `pr`, `serve`)
- [`synapse/agent/factory.py`](synapse/agent/factory.py) — Single `SandboxAgent` engine and role wiring (`CORE · BREACH · MEND · GATE`)
- [`synapse/skills/__init__.py`](synapse/skills/__init__.py) — Role-scoped skill catalog (`ALLOWED_SKILL_CATEGORIES_BY_ROLE`)
- [`synapse/config/settings.py`](synapse/config/settings.py) — LLM, runtime, egress, budget, and server configuration
- [`synapse/runtime/intake.py`](synapse/runtime/intake.py) — Stack-agnostic target intake (local dir, Git URL, live URL, hybrid)
- [`synapse/report/state.py`](synapse/report/state.py) — Finding ledger, CVSS v3.1, deduplication, Markdown/JSON/SARIF output
- [`synapse/remediation/pipeline.py`](synapse/remediation/pipeline.py) — Optional `MEND ↔ GATE` scratch-worktree remediation loop
- [`synapse/server/app.py`](synapse/server/app.py) — FastAPI REST + native SSE control plane
- [`containers/Dockerfile`](containers/Dockerfile) — Unified `kalilinux/kali-rolling` + `caido-cli` + SAST/DAST sandbox image
- [`tests/`](tests/) — Automated test suites (`pytest`)

---

## Network, safety & authorization

Only assess systems you own or have explicit permission to test. Active security tests send crafted traffic and may alter application state — prefer local or staging environments with disposable data. Outbound container egress defaults to `scoped` (`offline` and `open` are opt-in; `open` allows unrestricted egress). Source code and scan context are sent to your configured LLM provider, so choose a provider that matches your data-handling requirements.

---

## Open-source tools & AI disclosure

- **Python dependencies:** `openai-agents`, `openai`, `litellm`, `httpx`, `pydantic`, `pydantic-settings`, `pyyaml`, `jinja2`, `docker`, `caido-sdk-client`, `requests`, `yarl`, `cvss`, `cryptography`, `fastapi`, `uvicorn`, `rich`, `textual`, `prompt-toolkit`, `google-auth`, `boto3`.
- **Sandbox & security binaries:** `kalilinux/kali-rolling`, `caido-cli`, `opengrep`, `ast-grep`, `tree-sitter-cli` + compiled grammars, `gitleaks`, `trufflehog`, `trivy`, `sqlmap`, `nuclei`, `subfinder`, `naabu`, `ffuf`, `katana`, `httpx`, `nmap`, Chromium.
- **Skill references & benchmark arms:** Role-scoped Markdown skill concepts adapted from open-source autonomous security practices (including Strix's Markdown skill format); benchmark runs evaluated pinned commits of Shannon (`ccd96a28`, AGPL-3.0) and Strix (`3ff18754`, Apache-2.0).
- **AI usage:** Configured LLM providers power SYNAPSE's runtime agent loop (benchmark pinned to `gpt-6-luna`), and AI coding assistants assisted with development, testing, documentation, and double-blind evaluation orchestration.

## License

Apache-2.0 — see [`pyproject.toml`](pyproject.toml).
