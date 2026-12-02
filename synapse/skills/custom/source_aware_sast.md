---
name: source-aware-sast
description: "Polyglot white-box SAST bundle via opengrep, ast-grep, gitleaks, trufflehog, trivy. Use when code is mounted."
template: jinja
---

# Source-Aware SAST Playbook

Use this skill for source-heavy analysis where static and structural signals should guide dynamic testing.

## Structured SAST Baseline

Run tools from repo root and store outputs in a dedicated artifact directory:

```bash
mkdir -p /workspace/.source-aware
```

## Baseline Coverage Bundle (Recommended)

Run this baseline once per repository before deep narrowing:

```bash
ART=/workspace/.source-aware
mkdir -p "$ART"

# Always scope opengrep to detected stack languages + generic/secrets with bounded timeouts/exclusions
# so TS/JS/monorepo taint analysis never hangs Stage 1; fall back automatically to pattern-only pass.
timeout 120s opengrep scan \
  --config /opt/opengrep-rules/<detected_lang> --config /opt/opengrep-rules/generic/secrets \
  --taint-intrafile --timeout 5 --timeout-threshold 1 --max-memory 2048 --jobs 4 --quiet \
  --exclude 'node_modules' --exclude 'dist' --exclude 'build' --exclude 'vendor' \
  --exclude 'test' --exclude 'tests' --exclude '__tests__' \
  --exclude '*.test.*' --exclude '*.spec.*' --exclude '*.min.js' --exclude '*.d.ts' \
  --json --output "$ART/opengrep.json" . \
|| timeout 90s opengrep scan \
  --config /opt/opengrep-rules/<detected_lang> --config /opt/opengrep-rules/generic/secrets \
  --timeout 3 --timeout-threshold 1 --max-memory 2048 --jobs 4 --quiet \
  --exclude 'node_modules' --exclude 'dist' --exclude 'build' --exclude 'vendor' \
  --exclude 'test' --exclude 'tests' --exclude '__tests__' \
  --exclude '*.test.*' --exclude '*.spec.*' --exclude '*.min.js' --exclude '*.d.ts' \
  --json --output "$ART/opengrep.json" . || true

# Build deterministic AST targets from opengrep scope, falling back to bounded `rg --files`
# so hypothesis-driven `ast-grep` sweeps ALWAYS execute even if opengrep times out.
python3 - <<'PY'
import json, subprocess
from pathlib import Path

art = Path("/workspace/.source-aware")
opengrep_json = art / "opengrep.json"
targets_file = art / "sg-targets.txt"
scanned = []

if opengrep_json.is_file():
    try:
        data = json.loads(opengrep_json.read_text(encoding="utf-8"))
        scanned = data.get("paths", {}).get("scanned") or sorted(
            {
                r.get("path")
                for r in data.get("results", [])
                if isinstance(r, dict) and isinstance(r.get("path"), str) and r.get("path")
            }
        )
    except Exception:
        scanned = []

if not scanned:
    out = subprocess.check_output(
        [
            "rg", "--files",
            "-g", "!node_modules/**", "-g", "!dist/**", "-g", "!build/**", "-g", "!vendor/**",
            "-g", "!test/**", "-g", "!tests/**", "-g", "!__tests__/**",
            "-g", "!*.test.*", "-g", "!*.spec.*", "-g", "!*.min.js", "-g", "!*.d.ts",
            ".",
        ],
        text=True,
    )
    scanned = [line for line in out.splitlines() if line.strip()]

bounded = scanned[:4000]
targets_file.write_text("".join(f"{p}\n" for p in bounded), encoding="utf-8")
print(f"sg-targets: {len(bounded)}")
PY
# Hypothesis-driven AST pass over bounded target files (never a ruleless whole-repo $F($$$ARGS) dump)
xargs -r -n 200 sg run --pattern 'eval($X)' --json=stream < "$ART/sg-targets.txt" \
  > "$ART/ast-grep.json" 2> "$ART/ast-grep.log" || true
gitleaks detect --source . --report-format json --report-path "$ART/gitleaks.json" || true
trufflehog filesystem --no-update --json --no-verification . > "$ART/trufflehog.json" || true
# Keep trivy focused on vuln/misconfig using the pre-seeded offline DB (TRIVY_CACHE_DIR=/home/pentester/.cache/trivy)
trivy fs --scanners vuln,misconfig --timeout 30m --offline-scan --skip-db-update --skip-check-update --skip-version-check --disable-telemetry \
  --format json --output "$ART/trivy-fs.json" . 2> "$ART/trivy.log" || true
# Mandatory offline ecosystem fallback whenever trivy scans 0 language files (e.g., lockfile absent)
if grep -q 'num=0' "$ART/trivy.log" 2>/dev/null; then
  retire --path . --outputformat json --outputpath "$ART/retire.json" || true
fi
```

## Stage-1 Triage Summary Before Handoff

Before finishing Stage-1 bootstrap, summarize deduplicated SAST/secrets/SCA signals directly in the shared Stage-1 note (`create_note`) alongside granular risk-clustered route + sink groups (`5–10` routes per group) so `CORE` can dispatch cohesive Stage-2 workers with matched vulnerability skills and concrete `file:line` pointers:
- Group top `opengrep` and `ast-grep` leads by sink family (`file:line` + rule ID) excluding obvious test/fixture noise.
- Summarize high-signal `gitleaks` / `trufflehog` secret hits (distinguishing real config/runtime credentials from unit-test fixtures).
- Execute and summarize SCA coverage visibly: if `trivy fs` logs `Number of language-specific files num=0` despite package manifests (`package.json`, `requirements*.txt`, `pyproject.toml`, `go.mod`, `pom.xml`), **always run** offline fallbacks (`retire --path . --outputformat json`, `govulncheck`, manifest dependency inspection) and assign explicit SCA follow-through in Stage 2 rather than silently dropping dependency CVEs.

## Opengrep First Pass

Use Opengrep as the default static triage pass. Rules are bundled offline in `/opt/opengrep-rules` (one directory per language, plus `generic/secrets`). Always pass `--config /opt/opengrep-rules/<lang>` for ONLY the detected stack languages + `--config /opt/opengrep-rules/generic/secrets` with `--timeout 5 --timeout-threshold 1 --max-memory 2048 --exclude ...` so scans finish quickly and reliably before Stage-1 handoff:

```bash
# Example bounded multi-stack JS/TS scoping:
timeout 120s opengrep scan --config /opt/opengrep-rules/javascript --config /opt/opengrep-rules/typescript \
  --config /opt/opengrep-rules/generic/secrets --taint-intrafile \
  --timeout 5 --timeout-threshold 1 --max-memory 2048 --jobs 4 --quiet \
  --exclude 'node_modules' --exclude 'dist' --exclude 'build' --exclude 'test' --exclude 'tests' \
  --json --output /workspace/.source-aware/opengrep.json . || true
```

If diff scope is active, restrict to changed files first, then expand only when needed.

## AST-Grep Structural Mapping

Use `sg` for structure-aware, hypothesis-driven code hunting over `/workspace/.source-aware/sg-targets.txt` (keep queries targeted to specific sink/route patterns; avoid whole-repo generic call dumps):

```bash
# Targeted AST query over deterministic target list (no sgconfig.yml required)
xargs -r -n 200 sg run --pattern '<SINK_OR_ROUTE_PATTERN>' --json=stream \
  < /workspace/.source-aware/sg-targets.txt \
  > /workspace/.source-aware/ast-grep-targeted.json 2> /workspace/.source-aware/ast-grep.log || true
```

Target high-value patterns such as:
- missing auth checks near route handlers
- dynamic command/query construction
- unsafe deserialization or template execution paths
- file and path operations influenced by user input

## Tree-Sitter Assisted Repo Mapping

Use tree-sitter CLI for syntax-aware parsing when grep-level mapping is noisy:

```bash
tree-sitter parse -q <file>
```

Use outputs to improve route/symbol/sink maps for subsequent targeted scans.

## Cross-Component Semantic Mapping

Pattern scanners find local sinks but often miss a security decision in one component followed by a different interpretation in another. For complex middleware, proxies, frameworks, and plugin systems:

1. Identify shared request/context fields and every writer/reader.
2. Order the readers and writers by lifecycle phase: parse, route, authenticate, rewrite, authorize, dispatch, render.
3. Mark fields whose semantic type changes (URL/path, MIME/handler, alias/package, external/internal route).
4. Trace normal, error, retry, subrequest, and internal-redirect paths separately.
5. Compare the representation checked by security code with the representation consumed by the final sink.

Load `semantic_confusion` when this graph reveals overloaded fields, multiple parsers, normalization steps, or protocol translation.

## Resolution and Namespace Risks

In repositories with developer tooling, plugins, templates, or package runners, inspect lookup order rather than only dependency versions:

- command runners that fall back from local binaries or `PATH` to a public registry
- scoped/private package names exposing unscoped binary or alias names
- plugin, template, module, and autoload search paths writable by a lower-privileged actor
- CI/composite actions and devcontainer/bootstrap scripts that transitively execute package commands
- missing local artifacts that silently activate a remote or broader fallback

Record candidate names and verify ownership/existence without claiming or publishing them. A namespace gap is reportable only when the target actually resolves or executes the attacker-contestable name under realistic conditions.

For npm/JavaScript, distinguish the package name from the executable name and
model the actual working directory, dependency tree, global bin directory,
cache, and registry configuration. `load_skill(["npx_confusion"])` when a bare
`npx`/`npm exec` command may fall back from a missing executable to a public
package. Trivy cannot detect this class because no installed package version
needs to be vulnerable.

Load `infrastructure_lifecycle` when source, images, firmware, or history contain abandoned domains, provider resources, package namespaces, update URLs, mail identities, telemetry, or control endpoints. Use targeted string/dataflow analysis when this is the research question; the full baseline scanner bundle is not required merely to trace one endpoint consumer.

## Secret and Supply Chain Coverage

Detect hardcoded credentials:

```bash
gitleaks detect --source . --report-format json --report-path /workspace/.source-aware/gitleaks.json
trufflehog filesystem --json . > /workspace/.source-aware/trufflehog.json
```

Run repository-wide dependency and config checks using the pre-seeded offline DB (`TRIVY_CACHE_DIR=/home/pentester/.cache/trivy`) so zero blocked registry egress occurs under scoped network policies:

```bash
trivy fs --scanners vuln,misconfig --timeout 30m --offline-scan --skip-db-update --skip-check-update --skip-version-check --disable-telemetry \
  --format json --output /workspace/.source-aware/trivy-fs.json . || true
```

Known-CVE dependency findings are the one exception to the "report only after
dynamic validation" rule below: {% if dependency_reporting_tools and reporting_tools %}report each one with `create_dependency_report`
(not `create_vulnerability_report`), setting `advisory_cvss` from the published
advisory.{% else %}report each verified advisory CVE as a dependency finding rather than a code vulnerability, setting `advisory_cvss` from the published advisory.{% endif %} `load_skill(["dependency_cve_scanning"])` for the full SCA workflow.

## JavaScript-Side Coverage

For frontends and Node services, layer these on top of the language-agnostic
passes above:

```bash
retire --path . --outputformat json --outputpath /workspace/.source-aware/retire.json || true
eslint --no-config-lookup --rule '{"no-eval":2,"no-implied-eval":2}' \
  -f json -o /workspace/.source-aware/eslint.json . || true
```

When you hit a minified bundle, run `js-beautify <file>` for a readable
view before greppping — and use `jshint --reporter=unix <file>` as a
lighter syntax/anti-pattern check when ESLint is over-eager. The
`JS-Snooper` / `jsniper.sh` tools (in `katana.md`) are the right next
step to mine those bundles for endpoint candidates.

## Converting Static Signals Into Exploits

When source contains model-provider SDKs, prompt templates, retrieval/vector stores, tool/function calling, model loading, training/feedback pipelines, or token/agent-loop accounting, load `llm_applications`. Use its OWASP 2026 LLM01-LLM10 map to trace data provenance, model output, retrieval authorization, tool authority, and resource multipliers rather than treating the provider call as the sink.

1. Rank candidates by impact and exploitability.
2. Trace source-to-sink flow for top candidates.
3. Build dynamic PoCs that reproduce the suspected issue when runtime bring-up succeeds.
4. Report live exploits at `confidence: high`; only file static `confidence: medium` (`source -> broken_control -> sink -> impact`) when runtime execution is genuinely blocked by an observed environment gate.

## Anti-Patterns

- Do not treat scanner output as final truth.
- Do not spend full cycles on low-signal pattern matches.
- Do not file source-only claims as `confidence: high` without runtime validation, or file untested heuristic alerts.
