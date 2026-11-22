---
name: express
description: "Express middleware order, trust proxy spoof, qs coercion, and SSTI. Use when Node Express apps are in scope."
---

# Express / Node.js Security Testing

Security assessment playbook for Express, Connect, Restify, and modular Node.js HTTP backends. Express leaves authentication, validation, parsing limits, and CORS hygiene entirely to middleware composition — subtle ordering mistakes, query-parser coercion (`qs`), and prototype pollution frequently create critical bypasses even in hardened codebases.

## Attack Surface & High-Value Source Checks

Locate application entrypoints (`app.js`, `server.ts`, `routes/*.js`, `src/app.ts`) and map middleware registration order top-to-bottom:

```bash
rg -n 'app\.use\(|router\.(use|all|get|post|put|patch|delete)|trust proxy|extended:|express\.static|render\(|eval\(|spawn\(|exec\(' /workspace/<repo>
```

Inspect critical configuration traps:
- **`app.set("trust proxy", true)` or unvalidated `trust proxy` hops:** lets external attackers spoof `req.ip`, `req.protocol`, and `req.hostname` via `X-Forwarded-For`, `X-Forwarded-Proto`, and `X-Forwarded-Host` to bypass IP allowlists, rate limiters, or poison password-reset host URLs.
- **`express.urlencoded({ extended: true })` and default `qs` query parser:** parses bracket syntax (`?filter[isAdmin]=true`, `?user[$ne]=1`, `?__proto__[polluted]=1`) into deep nested JS objects/arrays passed unvalidated to ORMs/NoSQL drivers (`nosql_injection`, `mass_assignment`).
- **`express.static(...)` + `send` options (`dotfiles: "allow"`) or fallback routers:** exposes `.env`, `.git`, source maps, or private assets when placed above auth barriers or misconfigured with path joins.
- **`cors({ origin: true, credentials: true })` or dynamic origin reflection callbacks** calling `callback(null, true)` on naive `.includes()`/`startsWith()` regexes (`evil-trusted.com`).

## Key Vulnerability Patterns

### 1. Middleware Ordering & Path Normalization Bypasses
Express checks middleware sequentially and mounts sub-routers with URL prefix matching:
- **Route shadowing & auth gap:** Unauthenticated router mounted *before* `app.use("/api", requireAuth)`, or separate `router.use()` inside one file omitted from another router sharing the same controller.
- **Trailing slash / case / URL encoding / path parameter mismatches:** When a custom auth middleware inspects `req.originalUrl` or `req.path` naively (`if (req.path.startsWith('/public')) return next();`), test:
  - `/public/../admin/users` (Node normalized inside Express downstream, skipped by naive prefix check!)
  - `/PUBLIC/..%2fadmin/users`, `/api/admin/`, `/api//admin`, `/api/admin?public=1`
  - Duplicate query params (`?id=1&id=2` producing `req.query.id = ["1", "2"]` breaking string `.replace()` or `.startsWith()` checks!)

### 2. Query (`qs`) & Body Parser Coercion (`req.query` / `req.body`)
Because Express turns `?param[a]=b` into `{ param: { a: "b" } }`:
- **Array / object confusion against string helpers:** `if (token.length === 32)` succeeds cleanly on a 32-element query array (`?token[0]=a&...`), or `.toString()`/`[0]` behaves unexpectedly.
- **NoSQL & ORM operator smuggling:** `?email[$ne]=x` -> MongoDB/Mongoose or Prisma/Sequelize `where: req.query` leaks records or bypasses password checks.
- **Deep object `qs` DoS / arrayLimit bypasses:** Sending `?a[999999]=1` or deeply nested query objects causing CPU/memory exhaustion.

### 3. Prototype Pollution & Template Gadgets
Trace recursive object merges (`lodash.merge`, `hoek.merge`, custom `deepAssign`, body/query spread into config objects):
- Payload keys: `{"__proto__": {"isAdmin": true}}`, `{"constructor": {"prototype": {"shell": "/bin/sh"}}}`.
- High-impact Node gadgets once prototype properties pollute `Object.prototype`:
  - **Template Engines:** **EJS** (`outputFunctionName`, `escapeFunction`, `destructuredLocals`), **Pug** (`block`, `line`, `self`), **Handlebars** (`allowProtoPropertiesByDefault`, `__lookupGetter__`). Test direct view-render option injection: `res.render("profile", req.body)` lets `{ "settings": { "view options": { ... } } }` trigger instant SSTI/RCE in EJS!
  - **`child_process` (`spawn`/`fork`/`execFile`):** Polluted `env`, `NODE_OPTIONS`, `shell`, or `argv0` spawns arbitrary Node code execution (`NODE_OPTIONS=--require /proc/self/environ`).

### 4. View Rendering & Path Traversal
- `res.sendFile(path.join(__dirname, "files", req.params.file))` — if `req.params.file` isn't verified via `path.resolve` prefix + trailing separator (`resolved.startsWith(baseDir + path.sep)`), `..%2f` escapes cleanly. Note: passing `{ root: SAFE_DIR }` to `res.sendFile` rejects `..` natively, whereas omitting `root` or pre-joining paths does not!
- `res.render(req.query.view)` — dynamic view selection without strict allowlist leads to arbitrary template read/SSTI/RCE.
- **Open Redirect via `res.redirect(req.query.next)`:** Express passes `//evil.com`, `/\evil.com`, and `https:evil.com` directly to `Location`.

### 5. Session & Cookie Security (`express-session`, `cookie-parser`, `jsonwebtoken`)
- Weak hardcoded session secrets (`secret: "keyboard cat"` / env fallback) allowing offline `connect.sid` HMAC forgery via `express-session` / `cookie-signature`.
- MemoryStore in production or missing `req.session.regenerate()` across login/MFA/password-reset transitions (session fixation).
- Unbound `jsonwebtoken.verify(token, key)` without `algorithms: ["RS256"]` allowing RS256 -> HS256 confusion if public key is readable.

## Live Caido Verification Checklist

1. Capture baseline `GET`/`POST` routes in Caido; inspect `Set-Cookie`, `X-Powered-By: Express`, CORS headers, and error stack traces (`NODE_ENV=development` leaks!).
2. Test `qs` object/array coercion (`?role=admin`, `?id[$ne]=0`, `?x[0]=...`) alongside path normalization (`/public/../admin`) via `repeat_request`.
3. Test mass assignment by adding extra privileged fields (`role`, `isAdmin`, `verified`, `settings`) to `POST`/`PATCH` JSON payloads and verifying persisted DB state on subsequent `GET`.
4. Prove both baseline and exploit requests via concrete Caido `request_id`s and cite exact middleware/handler `file:line` sites.
