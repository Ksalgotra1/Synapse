---
name: interactive-pty
description: "Interactive PTY (tty=true + write_stdin) to boot apps, seed users, debug. Use when running white-box apps."
template: jinja
---

# Interactive PTY Target Bring-Up & Stateful Operations

In SYNAPSE, **BREACH agents inspect mounted repositories directly and boot target applications inside the sandbox container** using `exec_command` + `write_stdin` — never pre-baked host guesses or fragile regex booters. Real-world applications commonly require copying `.env.example`, initializing local databases/migrations, running worker + backend pairs, registering distinct non-admin test principals, and diagnosing missing env vars from live startup stderr.

## Critical Non-TTY vs PTY Mechanics

`exec_command` runs each command inside a **fresh non-interactive pipe shell** by default. Calling `write_stdin` on a default (non-TTY) call or on an already-exited command immediately fails (`"stdin is not available"`).
- **One-shot commands (grep, SAST, pytest, curl, short Python scripts):** `exec_command(cmd="...")` (default `tty=False`).
- **Working in `/tmp/` scratch dirs:** Omit `workdir` (or prefix `cd /tmp/... &&` inside `cmd`) — `workdir` only resolves workspace-relative paths inside `/workspace`.
- **Servers, interactive CLIs, REPLs, `sqlmap` prompts, `pdb`/`gdb`, netcat listeners:** ALWAYS pass `tty=True`:
  ```python
  # 1. Start long-running server inside PTY -> returns session_id
  exec_command(
      cmd="cd /workspace/<repo> && PORT=8000 uvicorn app.main:app --host 127.0.0.1 --port 8000",
      tty=True,
  )
  # 2. Read buffered output or send stdin later
  write_stdin(session_id=<id>, chars="")
  # 3. Gracefully stop server with Ctrl-C when done or changing code/ports
  write_stdin(session_id=<id>, chars="\x03")
  ```

## Systematic White-Box Application Bring-Up

### Pre-Boot Step: Check Shared Notes Before Installing or Booting
- {% if notes_tools %}Call `list_notes()` first.{% else %}Check shared team notes first.{% endif %} If a sibling agent already booted a healthy local instance and recorded its base URL, port, virtualenv/runtime path, and seeded test accounts, **reuse that live instance** rather than spinning up a second virtualenv or colliding on default ports (only launch a separate isolated port if a destructive probe requires dedicated DB state).
- If you are the first specialist booting the target (or creating a separate destructive test instance), immediately publish its URL, port, venv path, PTY `session_id`, and seeded non-admin credentials {% if notes_tools %}via `create_note(category="environment")`{% else %}in shared notes{% endif %}.

### Phase 1: Inspect Project Manifests & Compose Files Before Installing Anything
Inspect root configs in one read batch rather than guessing entrypoints:

```bash
ls -la /workspace/<repo>
```

Check whichever manifests exist:
- **Docs & Ops:** `README.md`, `CONTRIBUTING.md`, `Makefile`, `Procfile`, `justfile`, `docker-compose*.yml`, `.github/workflows/*.yml`, `.env.example`
- **Python:** `pyproject.toml`, `requirements*.txt`, `uv.lock`, `manage.py`, `alembic.ini`, `wsgi.py`, `asgi.py`, `app.py`, `main.py`
- **Node/TS:** `package.json`, `pnpm-lock.yaml`, `yarn.lock`, `next.config.*`, `nest-cli.json`, `prisma/schema.prisma`, `tsconfig.json`
- **Go / Ruby / Java:** `go.mod`, `cmd/*/main.go`, `Gemfile`, `config/routes.rb`, `pom.xml`, `build.gradle*`

Read `docker-compose.yml` carefully even though Docker-in-Docker is disabled inside the container — it documents exact startup commands, port numbers, env var names, migration entrypoints, and whether SQLite/local Postgres/Redis adapters exist!

### Phase 2: Configure Environment & Isolated Dependencies Safely
Remember `/workspace/<repo>/.git` is mounted read-only to protect repository history, and shared `/app/.venv` belongs to SYNAPSE runtime tools:

1. **Create a temporary runtime `.env` or export vars directly in the PTY command:** Never commit secrets or scratch config files inside `/workspace`. Set clean test defaults in PTY shell commands (e.g., `SECRET_KEY=local-test-secret DATABASE_URL=sqlite:////tmp/target.db`).
2. **Isolate Python dependencies when needed:** If `/workspace/<repo>` needs packages absent from `/app/.venv`, create `/tmp/target-venv` instead of overwriting `/app/.venv` packages. System `python3` remains Kali's latest interpreter (ideal for modern repos), while pre-cached side-by-side LTS interpreters (`3.11`, `3.12`) are installed offline under `UV_PYTHON_INSTALL_DIR=/opt/uv-python` (`uv python list --only-installed`); when a repo pins legacy wheels incompatible with system Python, immediately run `uv venv --python 3.12 /tmp/target-venv` (or `3.11`) with zero network downloads:
   ```bash
   uv venv /tmp/target-venv && uv pip install --python /tmp/target-venv/bin/python -r /workspace/<repo>/requirements.txt
   ```
3. **Inspect Untrusted Install Scripts First:** Before executing `npm install` or `pip install -e .` on a third-party/unknown repository, check `package.json` `preinstall`/`postinstall` hooks and `setup.py` `cmdclass` for malicious scripts!
4. **Pick Clean Loopback Ports (`127.0.0.1`):** Bind test targets explicitly on `127.0.0.1:8000` (or `3000`, `5000`, `8080`) — avoid port `48080` (reserved by Caido!). Verify port availability first with `ss -lntp`.

### Phase 3: Initialize Schema, Seed Multi-Tenant Personas & Verify Live Socket
Run migrations and boot inside PTY:

```bash
# Common Python / Django / Flask / FastAPI DB init examples
/tmp/target-venv/bin/alembic upgrade head
/tmp/target-venv/bin/python manage.py migrate

# Common Prisma / Node init
npx prisma migrate deploy --schema /workspace/<repo>/prisma/schema.prisma
```

Wait for socket readiness cleanly before spraying requests:

```bash
ss -lntp | grep 8000
caido-curl -fsS -i http://127.0.0.1:8000/
# Equivalent explicit form: env NO_PROXY= no_proxy= curl -fsS -i --proxy http://127.0.0.1:48080 http://127.0.0.1:8000/
```

**CRITICAL CAIDO CHECK:** Use `caido-curl` (or clear `NO_PROXY`): without bypassing `NO_PROXY=localhost,127.0.0.1`, loopback requests to `127.0.0.1:8000` skip Caido completely and receive no `request_id`s! Confirm your health check appears via `list_requests` before starting exploitation.

Next, **seed two distinct non-admin test principals (Principal A & Principal B)** via the app's real signup/login HTTP APIs through Caido so tokens, cookies, CSRF tokens, and created object IDs exist in Caido's ledger! If registration emails verification tokens to an unconfigured SMTP host, inspect the app's PTY stdout logs, debug mailer output, or local SQLite DB (`sqlite3 /tmp/target.db "SELECT * FROM users;"`) to complete activation cleanly.

## Troubleshooting Common Startup Blockers

- **`Address already in use`:** Run `ss -lntp`, stop stale test PID cleanly (`kill <pid>` or `\x03` in previous PTY — never touch Caido on `48080`), or launch on another port (`8001`).
- **Missing Postgres / Redis server:** Check if `sqlite3` fallback URL (`DATABASE_URL=sqlite:////tmp/app.db`) is supported by SQLAlchemy/Prisma/Django, OR check installed local DB daemons (`which postgres redis-server mongod`) and launch a scratch instance under `/tmp/` cleanly bound to `127.0.0.1`.
- **Frontend SPA + Backend API Split:** Launch Vite/Next dev server on `127.0.0.1:3000` in PTY session #1 and backend API on `127.0.0.1:8000` in PTY session #2, then inspect cross-origin/browser flows via `agent-browser --session <name>`.
- **Binary Crash / Missing Env Var:** Read live PTY logs via `write_stdin(session_id=<id>, chars="")`, supply the missing non-secret dev config, and retry once cleanly.

## Graceful Pivot When Dynamic Bring-Up Is Unreachable

Do **not** waste 25 turns fighting proprietary cloud KMS/SaaS dependencies or missing native hardware builds that cannot boot offline inside a container:
1. Confirm structured bring-up diagnostics (missing external DB cluster/proprietary SaaS API).
2. Record the runtime gap explicitly as `open_proof_gap` ({% if coverage_tools %}`record_coverage(outcome="needs_follow_up")` / {% endif %}`agent_finish(summary=...)` listing each open proof gap clearly).
3. Perform deep complete white-box `source -> control -> sink` tracing (`analysis/source_aware_discovery` + `tooling/ast_grep` + `tooling/tree_sitter`) and report verified traces honestly at `confidence: medium` naming the blocked runtime dependency.

## Interactive Debugging & Database Inspection

- Run interactive `sqlite3`, `psql`, `redis-cli`, `python3 -m pdb`, or `nc -lnvp 4444` inside `tty=True` PTY sessions whenever verifying runtime variable values, memory corruption, OOB callbacks, or silent SQLite/Postgres table mutations.
- Clean up background test servers cleanly (`\x03`) before completing a task or switching to `MEND` worktrees so ports remain clean.

## Stack-by-Stack White-Box PTY Bring-Up Reference

| Stack Detected in `/workspace/<repo>` | Typical Install / Build Step | Canonical PTY Boot Command (Loopback-Bound) | Common Bring-Up Pitfalls |
|---|---|---|---|
| **FastAPI / Uvicorn (`pyproject.toml`)** | `uv venv /tmp/v && uv pip install --python /tmp/v/bin/python -e /workspace/<repo>` | `/tmp/v/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000` | Relative SQLite DB path when launched outside repo dir (`cd /workspace/<repo>` first!) |
| **Django (`manage.py`)** | `/tmp/v/bin/python manage.py migrate --noinput` | `/tmp/v/bin/python manage.py runserver 127.0.0.1:8000 --noreload` | Needs `ALLOWED_HOSTS=['*']` / `127.0.0.1` + `--noreload` so PTY PID stays clean |
| **Flask (`app.py` / `wsgi.py`)** | `export FLASK_APP=app.py` | `/tmp/v/bin/flask run --host 127.0.0.1 --port 5000 --no-reload` | Always avoid passing `--debug` unless testing debug flags explicitly present in repo |
| **Express / NestJS (`package.json`)** | `npm ci --ignore-scripts` (if `node_modules` absent) | `PORT=3000 HOST=127.0.0.1 npm start` | Check `prisma migrate deploy` / `.env` `DATABASE_URL` before server start |
| **Next.js (`next.config.*`)** | `npm run build` (or dev server cleanly) | `PORT=3000 HOSTNAME=127.0.0.1 npx next dev -p 3000` | SSR calls to `localhost:3000` bypass Caido unless `NO_PROXY` tested deliberately |
| **Go (`go.mod`, `cmd/...`)** | `go build -o /tmp/srv ./cmd/server` | `/tmp/srv --addr 127.0.0.1:8080` | `CGO_ENABLED=1` if using SQLite drivers (`github.com/mattn/go-sqlite3`) |
| **Rails (`Gemfile`)** | `bundle exec rails db:migrate` | `bundle exec rails server -b 127.0.0.1 -p 3000` | Remove stale `tmp/pids/server.pid` if container restarted cleanly |
| **Spring Boot (`pom.xml`/`build.gradle`)** | `./mvnw -q -DskipTests package` (or offline cached JAR) | `java -Dserver.address=127.0.0.1 -Dserver.port=8080 -jar target/*.jar` | Tune `-Xmx512m` so JVM fits inside container memory alongside Caido + Chromium |

## Database Seeding & Multi-Persona Prep Inside Container

After booting cleanly in PTY #1, open an isolated non-TTY script or second check to verify persistence & seed at least two isolated principals (`user_a`, `user_b`):

```bash
# Always probe loopback through Caido cleanly (`caido-curl` or `env NO_PROXY=`) so baseline auth tokens record!
caido-curl -fsS -X POST http://127.0.0.1:8000/api/auth/register \
  -H "Content-Type: application/json" \
  -d '{"email":"alice@test.local","password":"Password123!"}'

caido-curl -fsS -X POST http://127.0.0.1:8000/api/auth/register \
  -H "Content-Type: application/json" \
  -d '{"email":"bob@test.local","password":"Password123!"}'
```

Verify listening sockets cleanly (`ss -lntp`) and prune `/tmp/target-venv` or server logs if disk space tightens during long scans.

## Deterministic PTY Boot Watchdog & Local Service Recovery Script

When a white-box application compiles slowly (TypeScript/Next.js/Go/JVM) or emits readiness banners asynchronously inside a TTY session, avoid arbitrary multi-turn polling by pairing structured port checks cleanly:

```bash
# Quick port-readiness wait loop (up to 15s, 0.5s steps) before triggering smoke curls
for i in $(seq 1 30); do
  if ss -ltn | grep -q ':8000 '; then
    echo "Service listening on :8000 after ${i} checks"
    break
  fi
  sleep 0.5
done
```

### Handling Optional Redis / Postgres Dependencies Inside Sandbox Containers
Some targets fail cold startup solely because a local Redis or PostgreSQL daemon isn't running inside the app container:
1. Check application config first (`settings.py`, `db.ts`, `docker-compose.yml`) to see whether an in-memory/SQLite test fallback (`USE_SQLITE=1`, `fakeredis`, `SQLITE_URL`) is already built in.
2. Check if local Postgres / Redis server binaries exist inside the container (`which redis-server postgres mongod`) and launch an isolated localhost-bound test instance cleanly on `127.0.0.1` (`redis-server --bind 127.0.0.1 --port 6379 --daemonize yes`) ONLY when needed to unblock white-box live PoC verification!
3. Never start external SaaS tunnels or leave heavy orphan daemon processes running once verification finishes — clean up scratch processes cleanly with `\x03` / targeted PID `kill` before reporting.

### Verifying Clean State Transitions Inside Databases
Use one-shot `sqlite3` / `psql` inspection queries between baseline and exploit runs cleanly inside `/tmp/` to prove persistence-layer changes (e.g., forged admin flags, balance race double-spends, stored XSS payloads) objectively without relying solely on HTTP response prose!
