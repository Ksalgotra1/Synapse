---
name: go-web
description: "Go net/http/Gin/Echo/Fiber traversal, SQLi, text/template XSS, SSRF. Use when auditing Go HTTP servers."
---

# Go Web Applications Security Testing

Security assessment playbook for Go HTTP services built on `net/http`, Gin, Echo, Chi, Gorilla Mux, and Fiber. Go avoids memory corruption and traditional pickle deserialization, shifting critical real-world risk to **router/middleware normalization differentials, `filepath.Join` traversal traps, `text/template` XSS, HTTP client SSRF redirects, goroutine races, and integer/slice logic bugs**.

## Attack Surface Discovery

Map routers, middleware chains, SQL builders, template engines, file serving, and HTTP clients across `/workspace/<repo>`:

```bash
rg -n 'http\.(Handle|ListenAndServe)|gin\.|echo\.|chi\.|fiber\.|filepath\.Join|text/template|html/template|QueryRow|Query\(|Exec\(|InsecureSkipVerify|os/exec' /workspace/<repo>
```

Check `go.mod` and run `govulncheck ./...` (pre-installed inside the SYNAPSE sandbox!) to catch known stdlib and dependency vulnerabilities backed by real call-graph reachability!

## High-Impact Go Vulnerability Patterns

### 1. Path Traversal & URL Normalization Differentials
- **`filepath.Join(baseDir, userPath)` Trap:** Even if `userPath` starts with `/etc/passwd`, `filepath.Join("/app/data", "/etc/passwd")` silently produces `/app/data/etc/passwd` cleanly — **HOWEVER**, `filepath.Join("/app/data", "../../../etc/passwd")` produces `/etc/passwd`! You MUST check `rel, err := filepath.Rel(baseDir, cleaned); !strings.HasPrefix(rel, "..")` (or check `strings.HasPrefix(cleaned, baseDir + string(os.PathSeparator))` AFTER resolving symlinks with `filepath.EvalSymlinks`).
- **`http.ServeFile(w, r, unsafePath)`:** Never pass unsanitized query/path parameters directly into `http.ServeFile`; it serves files outside the intended root if `unsafePath` isn't jailed inside `http.FS`/`os.Root` (`Go 1.24+`). Even `r.URL.Path` differences between `ServeMux`, Gin (`UseRawPath`), and reverse proxies allow `/..;/` or `%2e%2e` tricks depending on middleware parsing `r.RequestURI` vs `r.URL.Path`!
- **`zip.Reader` / `tar.Reader` ("Zip Slip"):** Standard `archive/zip` and `archive/tar` happily expose `../` and symlink `TypeSymlink` headers during extraction unless the app explicitly checks `filepath.Rel` on every entry before opening disk destinations.

### 2. SQL Injection & Dynamic Query Construction
Go `database/sql` prepared placeholders (`$1`, `?`, `@p1`) are safe — check places prepared statements cannot bind (column/table/direction/LIKE/IN):
- `fmt.Sprintf("SELECT * FROM users WHERE name = '%s'", name)` or `"ORDER BY " + sortBy + " " + dir`.
- `sqlx.In` / GORM `db.Where(fmt.Sprintf(...))`, `db.Order(userInput)`, `db.Select(userInput)`, `db.Raw(...)`, **AND** GORM struct query danger: `db.Where(&User{Role: userInput})` ignores empty/zero fields cleanly (`db.First(&user, req.ID)` when `req.ID == ""` or `"1 = 1"` string vs int!). If `req.ID` is unvalidated string passed directly into GORM `First(&u, id)`, numeric strings become parameterized primary-key lookups while non-numeric strings become raw SQL fragments in older GORM patterns (`gorm.io/gorm` vs `jinzhu/gorm`).

### 3. Middleware Short-Circuit Omissions & Auth Bypasses
- **`net/http` / Gin `c.Abort()` Omission:** Writing `c.JSON(401, ...); return` inside a Gin middleware **without calling `c.Abort()`** logs an HTTP 401 *and then continues executing the protected downstream handler*!
- **Method / Trailing Slash / Group Inheritance Drift:** Auth middleware registered on `r.Group()` but another route added on root router `r`, or `Use()` placed *after* route registration in Chi/Gin.
- **JWT Parsing Traps (`golang-jwt` / `dgrijalva/jwt-go`):** Accepting `token, err := jwt.Parse(...)` without enforcing `token.Method` inside the keyfunc callback (algorithm confusion RS256 -> HS256 using public PEM bytes as HMAC secret!) or reading `claims` when `token.Valid` wasn't checked.

### 4. `text/template` XSS/SSTI & `template.HTML` Bypasses
- Importing `text/template` instead of `html/template` disables all HTML contextual autoescaping -> instant stored/reflected XSS!
- Passing user-controlled strings into `template.New("x").Parse(userInput)` -> full SSTI probing struct methods (`.Config`, `.Env`, callable methods on template data objects yielding secret reads or state mutation!).
- Casting untrusted strings with `template.HTML(val)` / `template.JS(val)` explicitly bypasses `html/template` protections.

### 5. SSRF, `http.Client` Redirects & `tls.Config`
- **Default `http.Client` follows 3xx redirects automatically** and skips nothing on internal IPs (`169.254.169.254`, `127.0.0.1`, `[::1]`) unless configured with custom `net.Dialer.Control` validating resolved IP *after* DNS resolution (defeating DNS rebinding) AND rejecting unsafe `CheckRedirect` targets (`ssrf`).
- **`InsecureSkipVerify: true`** in `tls.Config` enables trivial MitM on outbound backend/webhook/OIDC traffic.
- **`os/exec.Command("sh", "-c", ...)`:** Direct RCE when user input reaches shell strings instead of fixed binary + arg vector (`exec.Command("tool", arg)` — still audit `--flag` `argument_injection`!).

### 6. Concurrency Races, Slice Aliasing & Integer Traps
- **HTTP Handler Goroutine Data Races (`go test -race`):** Shared package-level maps/caches written without `sync.Mutex`, or check-then-act balance/quota updates executed outside atomic DB transactions (`race_conditions`).
- **Slice Backing-Array Aliasing / Integer Overflow (`int` -> `uint` / `int32`):** Negative JSON integers converted to unsigned sizes or overflowing fee/quantity math.

## Verification Playbook

1. Run `govulncheck ./...` and `go test -race ./...` inside `/workspace/<repo>` (or isolated copy if modifying test flags).
2. Boot the compiled/interpreted server via interactive PTY (`go run ./cmd/...` bound on `127.0.0.1:8080`), route requests cleanly through Caido (`env NO_PROXY= curl --proxy http://127.0.0.1:48080 ...`), and verify missing `c.Abort()`, path traversals, `ORDER BY` injection, or race windows live.
3. Prove findings with captured Caido `request_id`s and exact `file:line` root controls before reporting.
