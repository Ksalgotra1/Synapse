---
name: tree-sitter
description: "Syntax-tree parsing and S-expression queries with container grammars. Use when regex/grep misses AST structure."
---

# Tree-Sitter Polyglot CST Analysis Playbook

`tree-sitter` (`0.27.2`) and pre-compiled native grammars are baked directly into `/home/pentester/.cache/tree-sitter/lib` (and `/usr/local/bin/tree-sitter`) inside every SYNAPSE container so structural parsing works **100% offline** with zero runtime compilation or network lookups.

Use Tree-sitter whenever you need an exact, noise-free structural inventory across polyglot repositories: extracting every decorated handler, API route mount, middleware decorator, auth guard annotation, GraphQL resolver, deserialization gadget class, or custom sink wrapper cleanly across unfamiliar languages.

## Pre-Installed Offline Grammars

Verify available native `.so` grammars inside `/home/pentester/.cache/tree-sitter/lib` (mapped automatically by extension):
- **Python** (`.py`)
- **JavaScript / JSX** (`.js`, `.mjs`, `.cjs`, `.jsx`)
- **TypeScript / TSX** (`.ts`, `.tsx`)
- **Go** (`.go`)
- **Java** (`.java`)
- **Bash / Shell** (`.sh`, `.bash`)
- **JSON & YAML** (`.json`, `.yml`, `.yaml`)

## Fast Concrete Syntax Tree (CST) Inspection

When inspecting an unfamiliar framework file, run `tree-sitter parse` on one sample file first to verify node grammar names, byte offsets, and decorator nesting:

```bash
# Quick parse health & stats check
tree-sitter parse --quiet --stat /workspace/<repo>/app/routes.py

# Inspect exact syntax node labels across top 60 lines
tree-sitter parse /workspace/<repo>/app/routes.py | head -n 60
```

Look closely at the node names emitted (`decorated_definition`, `decorator`, `function_definition`, `method_declaration`, `modifiers`, `call_expression`): those exact names power deterministic `.scm` queries!

## High-Yield Polyglot S-Expression Queries (`.scm`)

Write query files into `/tmp/*.scm` (never inside `/workspace/<repo>`) and run `tree-sitter query`:

### 1. Python (FastAPI / Flask / Django Class & Decorated Routes)

```scheme
; Save to /tmp/py_routes.scm
(decorated_definition
  (decorator) @decorator
  definition: (function_definition
    name: (identifier) @handler_name)) @route_def
```

Run across Python sources:
```bash
tree-sitter query /tmp/py_routes.scm /workspace/<repo>/app/*.py
```

### 2. Express / Fastify / Hono (JS / TS Routes & Middleware Registration)

```scheme
; Save to /tmp/ts_routes.scm
(call_expression
  function: (member_expression
    object: (identifier) @router
    property: (property_identifier) @http_method)
  arguments: (arguments
    (string) @route_path)
  (#match? @http_method "^(get|post|put|patch|delete|use|all)$")) @endpoint
```

### 3. Go (`net/http`, Gin, Echo, Chi Handler Bindings & Struct Tags)

```scheme
; Save to /tmp/go_routes.scm
(call_expression
  function: (selector_expression
    field: (field_identifier) @method)
  arguments: (argument_list
    (interpreted_string_literal) @route_path)
  (#match? @method "^(Handle|HandleFunc|GET|POST|PUT|PATCH|DELETE|Group|Use|Any)$")) @binding
```

### 4. Java (Spring Boot Controllers, Annotations & PreAuthorize Guards)

```scheme
; Save to /tmp/java_routes.scm
(method_declaration
  (modifiers
    [(marker_annotation name: (identifier) @ann)
     (annotation name: (identifier) @ann arguments: (annotation_argument_list) @ann_args)])
  name: (identifier) @handler_method
  (#match? @ann "Mapping|PreAuthorize|Secured|RolesAllowed|PermitAll")) @spring_endpoint
```

## Scripting Bounded Surface Matrices into `/tmp/`

When a large monorepo spans hundreds of files, wrap `tree-sitter query` or Python `rg`/CST aggregation inside `/tmp/map_routes.py` rather than printing thousands of lines to stdout:

```python
import json, subprocess
from pathlib import Path

out = subprocess.check_output(
    ["tree-sitter", "query", "/tmp/ts_routes.scm", *map(str, Path("/workspace/repo/src").rglob("*.ts"))],
    text=True,
    errors="replace",
)
Path("/tmp/ts_routes.txt").write_text(out)
lines = out.splitlines()
print(f"Captured {len(lines)} query capture lines -> /tmp/ts_routes.txt")
```

## Cross-Referencing Code Surface vs Live Traffic

Once your `.scm` query yields all defined routes + decorators/middlewares:
1. Flag every handler lacking `@login_required` / `Depends(get_current_user)` / `@PreAuthorize` / `requireAuth` while sibling routes on the same router enforce them!
2. Compare discovered static routes against Caido `list_sitemap` to catch admin routes, internal callbacks, webhook URLs, or deprecated `v1` paths missing from UI crawls.
3. Pass targeted suspicious files into `ast-grep` YAML rules or live Caido replay cleanly, recording negative controls (`ruled_out`) when sibling routers apply global middleware cleanly!

## Hygiene Rules

- Keep all `.scm` files and intermediate parse outputs inside `/tmp/` — never pollute `/workspace/<repo>`.
- Never dump raw unfiltered `tree-sitter parse` trees for multi-hundred-line files into LLM context; use `--quiet --stat`, `.scm` captures, or `sed -n` slices on focused targets.

## Advanced Multi-Language `.scm` Queries & Python Inventory Automation

Extend basic route extraction to spot **authorization guards, file sinks, DOM XSS sinks, and SQL interpolation** cleanly offline:

### JavaScript / TypeScript Unsafe DOM & Code Evaluation Sinks (`/tmp/js_sinks.scm`)
```scheme
(assignment_expression
  left: (member_expression
    property: (property_identifier) @prop)
  (#match? @prop "^(innerHTML|outerHTML)$")) @dom_xss

(call_expression
  function: (identifier) @fn
  (#match? @fn "^(eval|Function|exec|execSync|spawnSync)$")) @danger_call

(jsx_attribute
  (property_identifier) @attr
  (#eq? @attr "dangerouslySetInnerHTML")) @react_xss
```

### FastAPI / Flask Decorator + Route Parameter Correlator Script

Run a fast Python helper combining `tree-sitter query` across mounted files to catch endpoints missing security dependencies (`Depends(get_current_user)` or `@login_required`) compared to siblings in the same router:

```python
import subprocess
from pathlib import Path

scm = Path("/tmp/py_routes.scm")
scm.write_text(
    '(decorated_definition (decorator)+ @dec definition: (function_definition name: (identifier) @fn)) @route\n',
    encoding="utf-8",
)
py_files = [str(p) for p in Path("/workspace/repo").rglob("*.py") if "test" not in p.parts and ".venv" not in p.parts]
out = subprocess.check_output(["tree-sitter", "query", str(scm), *py_files[:100]], text=True, errors="replace")
for block in out.split("pattern:"):
    if "route" in block and "Depends" not in block and "login_required" not in block:
        print(block[:300].strip())
```

## Tree-Sitter Debugging & Grammar Checks

Verify which grammar resolution paths exist inside container caches when diagnosing an unexpected extension or grammar failure:

```bash
ls -la /home/pentester/.cache/tree-sitter/lib /root/.cache/tree-sitter/lib 2>/dev/null
tree-sitter dump-languages | head -n 40
```

Remember `.scm` syntax relies on S-expressions matched against the exact grammar AST: test any new `.scm` pattern on a 10-line sample file with `tree-sitter parse <sample>` first so typos fail fast in milliseconds instead of wasting scan turns!
