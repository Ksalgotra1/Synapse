---
name: secret-scanning
description: "Scan working trees, git history, Dockerfiles, and HTTP via gitleaks/trufflehog. Use when hunting leaked secrets."
---

# Secret Scanning & Credential Triage Playbook

Hardcoded credentials, signing secrets, asymmetric private keys, cloud tokens, database DSNs, and webhook HMAC secrets turn repository read access or minor leaks into total authentication bypass or infrastructure takeover. At the same time, raw secret scanners routinely emit noisy alerts on test fixtures, example `.env.example` templates, mock keys, and intentionally public frontend client IDs — **every single secret hit MUST undergo context, provenance, and impact triage before reporting**.

## Step 1: Dual Offline Scanner Sweep (`trufflehog` + `gitleaks`)

Run pre-installed scanners strictly **offline** (`--no-update`) against mounted `/workspace/<repo>` (never mutate `.git`, which is mounted read-only):

```bash
# 1. Working directory + files via trufflehog
trufflehog filesystem --no-update --json /workspace/<repo> > /tmp/trufflehog_fs.json 2>/dev/null || true

# 2. Content & git commit history via gitleaks
gitleaks detect --source /workspace/<repo> --report-format json --report-path /tmp/gitleaks.json --no-banner || true

# 3. Git commit history deep detector pass when .git exists
if [ -d /workspace/<repo>/.git ]; then
  trufflehog git file:///workspace/<repo> --no-update --json > /tmp/trufflehog_git.json 2>/dev/null || true
fi
```

Parse findings cleanly in `/tmp/` Python rather than flooding context:

```python
import json
from pathlib import Path

for line in Path("/tmp/trufflehog_fs.json").read_text().splitlines():
    if not line.strip():
        continue
    row = json.loads(line)
    meta = row.get("SourceMetadata", {}).get("Data", {}).get("Filesystem", {})
    print(row.get("DetectorName"), meta.get("file"), meta.get("line"))
```

Supplement scanners with focused `rg` sweeps for high-impact secrets scanners frequently miss (JWT signing secrets, cookie secrets, HMAC defaults, fallback literals):

```bash
rg -n '(JWT_SECRET|SECRET_KEY|SESSION_SECRET|ENCRYPTION_KEY|HMAC_SECRET|WEBHOOK_SECRET|SIGNING_KEY)\s*(=|:|\|\||or)\s*["\x27][^"\x27]{3,}["\x27]' /workspace/<repo>
rg -n -- '-----BEGIN (RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----' /workspace/<repo>
```

## Step 2: Context & False-Positive Triage Rubric

Before promoting any hit from lead to candidate (`analysis/counterevidence`), evaluate four gates:

1. **Test Fixtures & Documentation vs Production Runtime Paths:**
   - Paths matching `tests/`, `__tests__/`, `spec/`, `fixtures/`, `mocks/`, `docs/`, `examples/`, `.env.example`, or synthetic strings (`"test-secret"`, `"changeme"`, `"example-key-123"`, `"sk_test_..."`, `"00000000"`) are **NOT findings** on their own.
   - **CRITICAL EXCEPTION:** If production runtime code (`app.py`, `auth.ts`, `settings.py`, `Dockerfile`) uses that weak default as a live **fallback** (`os.getenv("JWT_SECRET") or "dev-secret"`, `process.env.SESSION_SECRET ?? "fallback"`), that IS a valid, critical authentication/forgery vulnerability whenever production deployment might omit the env var!
2. **Intentionally Public Identifiers vs Secret Credentials:**
   - *Public (NOT secret):* Stripe publishable key (`pk_live_...` / `pk_test_...`), OAuth public `client_id`, Cognito user pool/client ID, public VAPID key, public reCAPTCHA site key.
   - *Secret (High/Critical):* Stripe secret key (`sk_live_...`), Supabase `service_role`, AWS `AKIA...` + secret access key, private `.pem`/`.p8` signing keys, `JWT_SECRET`/`SECRET_KEY`, authenticated Redis/Postgres DSNs, webhook HMAC secrets, `ghp_`/`github_pat_` tokens.
3. **Git History Residue (`.git` Commits):**
   - A real secret deleted in a recent commit remains extractable forever across git history unless rotated (`gitleaks` / `trufflehog git`). Note cleanly in remediation & PR notes: **removing a secret in a commit never revokes it — immediate credential rotation at the issuer is mandatory (`fix_verification`)**.

## Step 3: Active Impact Validation (Sandbox-Safe)

Whenever a discovered credential/signing key governs the target application itself, prove concrete impact locally rather than merely pasting the leaked line:

- **Cookie / JWT Signing Secret (`JWT_SECRET` / Flask `SECRET_KEY`):**
  1. Forge an elevated admin token/cookie (`sub: 1`, `role: "admin"`) cleanly in Python (`pyjwt` / `itsdangerous`).
  2. Call a protected admin API endpoint through Caido (`repeat_request`) comparing rejected baseline (`401`/`403` using unprivileged token) vs accepted forged token (`200 OK` accessing admin data/action)!
- **Internal Database / Redis / Webhook Credential:** Confirm whether local runtime services accept it or trace its exact privilege reach in code.
- **Third-Party External SaaS Keys (`AWS`, `GitHub`, `Stripe`, `OpenAI`):** Never abuse, mutate, or exfiltrate third-party production customer accounts — verify scope structurally via source provenance or safe read-only self-check ONLY when explicitly authorized by target scope!

## Reporting Discipline

- Partially mask secrets cleanly in report prose where full disclosure isn't needed while citing exact `file:line`, commit SHA (if git history), entropy/format evidence, affected trust boundary, and live differential Caido `request_id` proof when validated locally.
- Group by distinct secret / trust boundary rather than filing 20 separate bugs for one `.env` file committed once, while splitting distinct credentials belonging to separate systems/rotators.

## High-Yield Secret Signature Reference Table

| Secret / Credential Class | Structural Pattern / Prefix | Offline Verification Check | Typical Impact When Live |
|---|---|---|---|
| **AWS IAM Access Key** | `AKIA[0-9A-Z]{16}` (+ 40-char base64 `AWS_SECRET_ACCESS_KEY`) | Correlate IAM permissions in `terraform/` or `.github/workflows` | Cloud infrastructure compromise, S3/RDS exfiltration |
| **GitHub Tokens** | `ghp_`, `gho_`, `ghu_`, `ghs_`, `github_pat_` | Check referenced repos & workflow scopes in CI docs | Repository write/backdoor, secret exfiltration |
| **Stripe Secret / Restricted** | `sk_live_`, `rk_live_` (NEVER flag public `pk_live_` alone!) | Confirm server usage vs accidental `NEXT_PUBLIC_` client bundling | Fraudulent charges, refunds, customer PII read |
| **Supabase / JWT Keys** | `service_role` JWT payload containing `"role":"service_role"` | Decode middle JWT segment (`base64 -d`) to inspect role claim! | Full Postgres RLS bypass (`technologies/supabase`) |
| **App Signing Secrets** | `SECRET_KEY`, `JWT_SECRET`, `SESSION_SECRET`, `APP_KEY` | Forge local admin JWT/Flask/Rails cookie and test via Caido | Authentication bypass & full admin impersonation |
| **Database / Cache DSNs** | `postgres://user:pass@`, `mongodb+srv://`, `redis://:pass@` | Inspect host reachability (`localhost`/compose vs external cluster) | Complete DB read/write or serialized cache RCE |

## Forensic Git Commit & Ref Inspection (Read-Only)

Remember `.git` is mounted read-only cleanly inside `/workspace/<repo>`: inspect commit diffs containing deleted or rotated credentials without changing branch state:

```bash
# Search git commit diffs cleanly for credential removals or fallback defaults
git -C /workspace/<repo> log -S "JWT_SECRET" -p -n 5
git -C /workspace/<repo> log -G "-----BEGIN .* PRIVATE KEY-----" --oneline -n 10

# Inspect a specific commit blob safely without checking it out
git -C /workspace/<repo> show <commit_sha>:<relative_file_path> | head -n 40
```

## Proving Forgery Impact Locally (JWT / Session Secret Found in Source)

When a hardcoded or fallback `JWT_SECRET` appears in `/workspace/<repo>`, demonstrate exploitability cleanly via Caido differential exchanges rather than citing the code line alone:

```python
import jwt, httpx

forged = jwt.encode({"sub": "1", "user_id": 1, "role": "admin"}, "discovered-fallback-secret", algorithm="HS256")
with httpx.Client(proxy="http://127.0.0.1:48080", trust_env=False) as client:
    r_anon = client.get("http://127.0.0.1:8000/api/admin/audit")
    r_forged = client.get(
        "http://127.0.0.1:8000/api/admin/audit",
        headers={"Authorization": f"Bearer {forged}"},
    )
    print("Baseline:", r_anon.status_code, "| Forged Admin:", r_forged.status_code, r_forged.text[:200])
```

Pair the exact code `file:line` fallback expression alongside both Caido `request_id`s and require immediate secret rotation (`Before you merge`) in remediation notes!

## Hidden Secret Locations Often Missed by Standard Scans

Expand discovery beyond `.env` and root code files into build config, CI logs, dotfiles, and SQL/dump fixtures:

| Target Artifact / Path | Common Leaked Credential Material | Targeted Quick Command |
|---|---|---|
| **Dockerfiles / Compose** | `ARG NPM_TOKEN`, `ENV DB_PASSWORD=...`, unignored `.env` bundled via `COPY .` | `rg -n '(PASSWORD\|SECRET\|TOKEN\|KEY)=' Dockerfile* *compose*.yml` |
| **Package Manager Configs** | `.npmrc` (`_authToken`), `pip.conf` (`extra-index-url` basic auth), `.pypirc`, `.netrc`, `~/.docker/config.json` | `find /workspace/<repo> -maxdepth 4 \( -name '.npmrc' -o -name '.pypirc' -o -name '.netrc' -o -name 'pip.conf' \)` |
| **DB Seed / Backup Dumps** | `.sql`, `.sqlite`, `.db`, `.dump` committed inside repo containing prod bcrypt/MD5 hashes or API tokens | `find /workspace/<repo> -maxdepth 4 \( -name '*.sql' -o -name '*.sqlite*' -o -name '*.db' \)` |
| **URL Query Parameters / Configs** | Embedded basic auth URLs (`https://user:pass@host`), signed presigned S3 links, Slack/Discord webhooks | `rg -n 'https?://[^/\s:@]+:[^/\s@]+@\|hooks\.slack\.com\|discord\.com/api/webhooks' /workspace/<repo>` |
| **Cloud & Kube Manifests** | `kubeconfig`, `terraform.tfstate` (contains plaintext outputs & DB passwords!), Ansible vaults unencrypted | `find /workspace/<repo> -maxdepth 4 \( -name '*tfstate*' -o -name '*kubeconfig*' \)` |

## Quick JWT & Base64 Payload Decoder Helper

When triage encounters opaque token strings (`eyJ...`) in configs, scripts, or logs:

```python
import base64, json, sys

for tok in sys.argv[1:]:
    parts = tok.split(".")
    if len(parts) >= 2:
        for idx in (0, 1):
            seg = parts[idx] + "=" * (-len(parts[idx]) % 4)
            print(f"part[{idx}]:", base64.urlsafe_b64decode(seg).decode("utf-8", errors="replace"))
```

Always trace **where and how** any matched token or fallback secret is consumed inside production paths before filing (`analysis/counterevidence`).
