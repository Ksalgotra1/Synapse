---
name: flask
description: "Flask Jinja2 SSTI, flask-unsign cookie forgery, debug PIN, and send_file. Use when Flask/Werkzeug apps appear."
---

# Flask & Werkzeug Security Testing

Security testing methodology for Flask, Quart (async Flask), and Werkzeug-based Python web applications and APIs. Flask's minimal core relies heavily on `Blueprint` decorators, `Flask-Login`, `Flask-WTF`, `SQLAlchemy`, and `Jinja2` autoescaping — creating frequent authorization omissions across blueprints, unsafe cookie secrets, raw SQL sinks, and Server-Side Template Injection.

## Attack Surface Discovery

Map blueprints, routes, configuration, template usage, session handling, and raw SQL/file sinks in one pass:

```bash
rg -n '@[a-zA-Z0-9_]+\.route|Blueprint\(|SECRET_KEY|render_template_string|Template\(|send_file|send_from_directory|Markup\(|text\(|debug\s*=\s*True' /workspace/<repo>
```

Inspect:
- **Flask Config & Debug Mode:** `app.config`, `.env`, fallback defaults (`app.secret_key = os.environ.get("SECRET_KEY") or "dev"`).
- **Blueprints & Decorator Hooks:** `@bp.before_request`, `@login_required`, custom role decorators (checking whether `@bp.before_request` returns `None` intentionally vs falls through!).
- **Jinja2 Rendering:** `render_template(...)`, `render_template_string(...)`, `jinja2.Template(...)`, custom `Markup()` / `|safe` filters.
- **Session Serializer (`itsdangerous`):** `session["user_id"]`, signed cookies (`eyJ...`), and token helpers (`URLSafeTimedSerializer`).

## High-Impact Flask Vulnerabilities

### 1. Server-Side Template Injection (Jinja2 SSTI -> RCE)
- **Root Pattern:** Passing untrusted input directly into `render_template_string(f"Hello {name}")` or `jinja2.Template(user_input).render()`, OR using string formatting inside HTML emails/PDF generators built on Jinja2.
- **Proof Probes (Caido-verified):**
  - Benign control: `?name=alice` -> renders `Hello alice`.
  - Math probe: `?name={{7*7}}` vs `{{7*'7'}}` (`49` confirms Jinja2/Twig; `7777777` distinguishes Jinja2 cleanly!).
  - Full sandbox/config read & execution proof (in authorized sandbox only):
    `{{config.items()}}` or `{{self.__init__.__globals__.__builtins__.__import__('os').popen('id').read()}}`
    or via MRO gadget cleanly (`{{''.__class__.__mro__[1].__subclasses__()}}`).
- **Auto-escape bypass inside static templates:** Even when using safe `render_template("page.html", val=user_input)`, trace every `{{ val | safe }}`, `Markup(user_input)`, or `{% autoescape false %}` block (`xss`). Note also injecting inside `href="{{ url }}"` enables `javascript:alert(1)` cleanly even when Jinja HTML autoescaping is ON!

### 2. Flask Signed Cookie Decryption & Forgery (`itsdangerous`)
Flask stores session dictionaries client-side inside an HMAC-SHA1 signed compressed JSON cookie (`session=eyJ...` or `.eJw...`).
- **Information Disclosure (No Secret Needed):** Flask session cookies are **signed, NOT encrypted**! Base64-decode (zlib-decompress if leading `.`) the cookie first segment immediately in Python to see exposed fields (`user_id`, `role`, `is_admin`, `otp_code`, internal flags).
- **Weak / Default Secret Forgery:** Check source for hardcoded `SECRET_KEY` values, empty fallback strings (`os.getenv("SECRET_KEY", "")`), or test common wordlists offline using `flask-unsign` / Python `itsdangerous.URLSafeTimedSerializer`:
  - With the secret known/cracked, forge `{"user_id": 1, "role": "admin", "_fresh": true}` and sign cleanly, then replay via Caido `repeat_request` to confirm full admin session takeover.

### 3. Werkzeug Debugger Exposure (`/console`) & `send_file` Traversal
- **Werkzeug Interactive Console (`/console`):** Leaving `debug=True` (or `FLASK_DEBUG=1`) reachable allows direct Python console access if the PIN can be obtained/bypassed, or exposes full interactive stack traces containing secrets/locals on any triggered 500 error! Never accept `debug=True` + leaked console/PIN secrets (or weak machine-id exposure via LFI `/etc/machine-id` + `/proc/net/arp` -> deterministic PIN computation).
- **`send_file` vs `send_from_directory`:**
  - `send_file(os.path.join(UPLOAD_DIR, filename))` is **vulnerable to path traversal** (`..%2f..%2fetc/passwd` or absolute path `filename=/etc/passwd` resetting `os.path.join`)!
  - `send_from_directory(UPLOAD_DIR, filename)` uses Werkzeug `safe_join`, rejecting `..`, backslashes, and absolute paths — *unless* `UPLOAD_DIR` itself is relative and manipulated or downstream OS symlinks exist inside `UPLOAD_DIR`.

### 4. SQLAlchemy / Raw SQL & Decorator Bypasses
- **SQLAlchemy Traps:** `db.session.execute(text(f"SELECT ... {user_input}"))`, `Model.query.order_by(text(sort_col))`, `.filter(text(...))`.
- **Blueprint / Method Decorator Drift:**
  - A route decorated `@app.route("/admin/users", methods=["GET", "POST"])` checks `if request.method == "POST": check_admin()`, leaving `GET` completely unauthenticated!
  - Missing `@login_required` on exported `/api/v1/export` or batch routes (`broken_function_level_authorization`).
  - `Flask-Cors`: `CORS(app, resources={r"/*": {"origins": "*"}}, supports_credentials=True)` or invalid regex origin patterns.
- **Open Redirect (`redirect(request.args.get("next"))`):** Bypasses naive `url.startswith("/")` checks via `//evil.com` or `/\evil.com` unless validated strictly on parsed `urlparse(url).netloc == ""` and scheme `""`.

## Differential Verification Protocol

1. Capture clean baseline response + cookies via Caido (`list_requests`).
2. Decode `session` cookie payloads immediately to check sensitive field leakage and test forged cookies if a weak/default `SECRET_KEY` exists in code or env fallback.
3. Verify SQLi, SSTI (`{{7*'7'}}`), and `send_file` traversal dynamically through `http://127.0.0.1:48080` (`env NO_PROXY=`) and capture baseline vs exploit `request_id`s.
4. Before patching in `MEND`, search all blueprints for missing auth decorators, raw `text()`, and unsafe `send_file` siblings.
