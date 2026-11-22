---
name: ast-grep
description: "Structural AST pattern queries via sg run over target files. Use when writing polyglot SAST sink rules."
---

# ast-grep (`sg`) Structural SAST Playbook

`ast-grep` (`sg`) is natively installed inside every SYNAPSE container (`ast-grep 0.51.3`, native Rust binary wired with zero postinstall warnings). Unlike regex (`grep`/`rg`), `sg` matches concrete syntax trees cleanly across multi-line calls, reordered keyword arguments, nested expressions, whitespace differences, and method chaining — making it indispensable for satisfying the **white-box structural AST mapping floor** and performing sibling route/helper sweeps in `MEND` and `GATE`.

## Core Pattern Metavariables

| Syntax | AST Match Semantics | Practical Example |
|---|---|---|
| `$NAME` | Captures any single named AST node (identifier, literal, attribute, call) | `jwt.decode($TOKEN, $SECRET, verify=False)` |
| `$$$ARGS` | Matches zero or more sibling nodes (parameters, statements, arguments) | `subprocess.run($CMD, $$$ARGS)` |
| `$_` | Anonymous single node wildcard (no binding / equality check) | `db.execute($SQL, $_)` |
| `$$$_` | Anonymous multi-node wildcard | `app.use($$$_)` |

**Important Metavariable Rules:**
- Every metavariable name must start with `$` followed by `UPPER_CASE` letters/digits/underscores (`$REQ`, `$DB_CONN`, `$FN`). Lowercase `$foo` is treated literally!
- Re-using the same metavariable twice enforces **structural equality** (e.g., `if $X == $X` or finding duplicate comparison branches).
- Partial string fragments (like `"SELECT " + $X`) match binary expressions directly, whereas `"SELECT ${VAR}"` cannot match inside a string literal — use `regex:` inside YAML rules when inspecting string contents.

## Step 1: Bounded `sg-targets.txt` Correlation With `opengrep`

Always avoid dumping gigantic raw AST outputs across entire vendor/build trees. Correlate first with `opengrep.json` scope paths when available:

```bash
# Extract unique scanned source files from opengrep JSON into /tmp/sg-targets.txt
jq -r '.paths.scanned[]?, (.results[]?.path // empty)' /tmp/opengrep.json | sort -u > /tmp/sg-targets.txt

# Sweep high-risk sinks strictly across files in scope
xargs -r -a /tmp/sg-targets.txt sg run -l python -p 'subprocess.$FN($$$A, shell=True, $$$B)' --json > /tmp/sg_shell.json
```

If `opengrep` metadata isn't available yet, pass explicit source subdirectories (`src/`, `app/`, `server/`) cleanly to `sg run`:

```bash
# Python Sinks
sg run -l python -p 'yaml.load($X)' /workspace/<repo>/src
sg run -l python -p 'pickle.loads($X)' /workspace/<repo>/src
sg run -l python -p 'render_template_string($X)' /workspace/<repo>/src
sg run -l python -p 'cursor.execute(f"$$$_")' /workspace/<repo>/src

# JavaScript / TypeScript / TSX Sinks
sg run -l tsx -p 'dangerouslySetInnerHTML={{ __html: $X }}' /workspace/<repo>/src
sg run -l typescript -p 'eval($X)' /workspace/<repo>/src
sg run -l javascript -p '$TARGET[$KEY] = $VAL' /workspace/<repo>/src

# Go Sinks
sg run -l go -p 'exec.Command("sh", "-c", $CMD)' /workspace/<repo>
sg run -l go -p 'db.Query(fmt.Sprintf($FMT, $$$ARGS))' /workspace/<repo>
sg run -l go -p 'InsecureSkipVerify: true' /workspace/<repo>

# Java Sinks
sg run -l java -p 'Runtime.getRuntime().exec($$$ARGS)' /workspace/<repo>
sg run -l java -p 'new ObjectInputStream($STREAM)' /workspace/<repo>
```

## Step 2: Authoring Relational YAML Rules (`sg scan --inline-rules`)

Simple pattern searches cannot express **"find handlers reading user parameters WITHOUT an authorization guard"** or **"find validation running AFTER a sink."** Relational YAML rules solve this cleanly in under 25 lines without creating clutter in `/workspace`:

### Example 1: Express Route Reading `req.params` Without Ownership / Auth Middleware

```yaml
id: express-missing-auth-guard
language: typescript
rule:
  kind: call_expression
  all:
    - any:
        - pattern: app.$METHOD($PATH, $$$HANDLERS)
        - pattern: router.$METHOD($PATH, $$$HANDLERS)
    - has:
        pattern: $REQ.params.$ID
        stopBy: end
    - not:
        has:
          any:
            - pattern: requireAuth($$$)
            - pattern: authorize($$$)
            - pattern: checkOwnership($$$)
          stopBy: end
constraints:
  METHOD:
    regex: "^(get|post|put|patch|delete)$"
```

### Example 2: FastAPI Route Returning ORM Record Missing `Depends(get_current_user)`

```yaml
id: fastapi-route-no-auth-dependency
language: python
rule:
  kind: decorated_definition
  all:
    - has:
        kind: decorator
        regex: "^@(app|router)\\.(get|post|put|patch|delete)"
    - not:
        has:
          pattern: Depends(get_current_user)
          stopBy: end
```

### Example 3: Ordering Bug (`extractall` Preceding Containment Check)

```yaml
id: python-zip-extract-without-prefix-check
language: python
rule:
  kind: call
  pattern: $ARCHIVE.extractall($$$ARGS)
  inside:
    kind: function_definition
    stopBy: end
    not:
      has:
        any:
          - pattern: $P.resolve().is_relative_to($$$)
          - pattern: os.path.commonpath($$$)
        stopBy: end
```

Execute YAML rules cleanly inline from `/tmp/`:

```bash
sg scan --inline-rules "$(cat /tmp/rule.yml)" --json /workspace/<repo>/src | jq -r '.[] | "\(.file):\(.range.start.line + 1) \(.text | split("\n")[0])"'
```

## Relational Composition Combinators Reference

- **`inside`:** Constrains the primary node to live inside a specified parent/ancestor (e.g., `inside: kind: function_definition`). Always add `stopBy: end` when walking arbitrarily deep lexical scopes instead of immediate parent only!
- **`has`:** Requires an ancestor node to contain a descendant matching the sub-rule (`stopBy: end`).
- **`not`:** Negates any rule cleanly — critical for subtracting negative-control wrappers (`escapeHtml`, `sanitizePath`, `is_relative_to`).
- **`follows` / `precedes`:** Validates sibling statement ordering inside blocks — essential for spotting validate-after-use bugs (`TOCTOU` / post-extract symlink checks).
- **`constraints`:** Filter captured metavariable text by regex (`constraints: METHOD: { regex: "..." }`).

## Debugging Zero-Match Rules Quickly

Whenever an AST pattern returns zero results unexpectedly:

```bash
# Print exact CST node kinds and field names for any real snippet!
sg run --debug-query=cst -l python -p 'router.get("/items/{id}")'
```

Inspect the printed CST node labels (`call`, `attribute`, `argument_list`) and update your rule `kind:` accurately before running across the repo. Never ship raw unverified `sg` matches straight into reports — always confirm source-to-sink reachability and test live via PTY/Caido when runtime is feasible!

## Polyglot YAML Rule Cookbook (`sg scan --inline-rules`)

Save focused multi-constraint rules to `/tmp/sg_rules.yml` cleanly when hunting deeper architectural flaws:

### 1. Next.js App Router `"use server"` Actions Missing Auth Check
```yaml
id: nextjs-server-action-unauthenticated
language: typescript
rule:
  kind: function_declaration
  all:
    - has:
        kind: string
        regex: "use server"
        stopBy: end
    - has:
        any:
          - pattern: prisma.$MODEL.$OP($$$)
          - pattern: db.$OP($$$)
        stopBy: end
    - not:
        has:
          any:
            - pattern: getServerSession($$$)
            - pattern: auth($$$)
            - pattern: requireUser($$$)
            - pattern: currentUser($$$)
          stopBy: end
```

### 2. Java Spring Controller Missing Method/Class Authorization Annotation
```yaml
id: spring-mapping-missing-preauthorize
language: java
rule:
  kind: method_declaration
  all:
    - has:
        kind: modifiers
        has:
          regex: "@(GetMapping|PostMapping|PutMapping|DeleteMapping|RequestMapping)"
          stopBy: end
    - not:
        has:
          regex: "@(PreAuthorize|RolesAllowed|Secured)"
          stopBy: end
    - not:
        inside:
          kind: class_declaration
          has:
            regex: "@(PreAuthorize|RolesAllowed)"
            stopBy: end
```

### 3. Python SSRF Redirect-Enabled `requests` / `httpx` Calls
```yaml
id: python-outbound-http-with-redirects
language: python
rule:
  kind: call
  any:
    - pattern: requests.$M($URL, $$$ARGS)
    - pattern: httpx.$M($URL, $$$ARGS)
  constraints:
    M:
      regex: "^(get|post|put|request|head)$"
  not:
    any:
      - pattern: requests.$M($URL, $$$A, allow_redirects=False, $$$B)
      - pattern: httpx.$M($URL, $$$A, follow_redirects=False, $$$B)
```

Execute multi-rule bundles cleanly in one scan:
```bash
sg scan --rule /tmp/sg_rules.yml --json /workspace/<repo>/src | jq -r '.[] | "\(.ruleId) | \(.file):\(.range.start.line + 1)"' | head -n 80
```

Verify zero false positives manually before escalating matches to `BREACH` validation or formal finding reporting.
