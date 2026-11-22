---
name: docker-containers
description: "Dockerfile, Compose, Docker socket mount, capabilities, and layer leaks. Use when containers are in scope."
---

# Docker & Container Security Testing

Audit both static container definitions (`Dockerfile*`, `docker-compose*.yml`, `.dockerignore`, Helm/K8s pod specs) and live container runtime environments for privilege escalation paths, mounted host sockets/filesystems, secret baking into image layers, overly broad Linux capabilities, and unintended `0.0.0.0` port exposure.

## Static & Compose Audit (`Dockerfile`, `docker-compose.yml`)

Scan all container definitions cleanly via `trivy config` and structural searches:

```bash
find /workspace/<repo> -maxdepth 4 \( -iname 'Dockerfile*' -o -iname '*compose*.yml' -o -iname '*compose*.yaml' -o -name '.dockerignore' \)
trivy config --format json --output /tmp/trivy_cfg.json /workspace/<repo>
rg -n 'privileged:|docker\.sock|cap_add:|network_mode:\s*host|pid:\s*host|ARG .*SECRET|ARG .*KEY|ENV .*PASSWORD|ADD http|USER root' /workspace/<repo>
```

## Vulnerable Patterns & Concrete Attack Paths

### 1. Secrets Baked Into Image History (`ARG` / `ENV` / Missing `.dockerignore`)

```dockerfile
# VULNERABLE: Deleting a secret in a later RUN does NOT erase it from earlier layer blobs!
ARG NPM_TOKEN
RUN echo "//registry.npmjs.org/:_authToken=${NPM_TOKEN}" > ~/.npmrc && npm install && rm -f ~/.npmrc

# ALSO VULNERABLE when .dockerignore omits .env / .git / *.pem:
COPY . /app
```

Anyone pulling or reading layers (`docker history --no-trunc`, `tar` layer inspection) extracts `NPM_TOKEN`, `.env`, or `.git/` directly!
- **Secure alternative:** Docker BuildKit ephemeral secret mounts (`RUN --mount=type=secret,id=npm_token ...`) + strict `.dockerignore` excluding `.git`, `.env*`, `*.pem`, `*.key`.

### 2. Docker Socket Mount (`/var/run/docker.sock`) & Privileged Flags

```yaml
# VULNERABLE docker-compose.yml: complete host root equivalent!
services:
  app:
    image: webapp:latest
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
```

If an attacker gains RCE inside this container (or even arbitrary curl access to Unix sockets via SSRF!), they launch a privileged host-mounted container via Docker Engine HTTP API cleanly:
```bash
# Non-destructive verification check inside compromised container scope:
curl -sS --unix-socket /var/run/docker.sock http://localhost/info | jq '{ContainersRunning, DockerRootDir, OperatingSystem}'
```
Any readable/writable `/var/run/docker.sock`, `privileged: true`, or TCP `2375` unauthenticated Docker daemon grants **trivial host root takeover**.

### 3. Dangerous Linux Capabilities & Host Namespace Sharing
Check `cap_add` and `security_opt` in Compose/K8s manifests:
- `CAP_SYS_ADMIN` -> mount host filesystems / write cgroup `release_agent` escaping to host root.
- `CAP_DAC_READ_SEARCH` -> bypass file read permission checks / open host inodes (`open_by_handle_at`).
- `CAP_SYS_PTRACE` combined with `pid: host` -> attach/inject directly into host root processes!
- `network_mode: host` -> shares loopback `127.0.0.1` across host & all containers, letting app SSRF hit private host daemons (metadata proxies, DB admin UIs, kubelet ports) directly!
- `userns_mode: host` or omitted `USER` directive (`root` UID `0` inside container) -> amplifies arbitrary file writes into `/etc`, cron, or entrypoint tampering.

### 4. Compose Network & Port Exposure Mistakes

```yaml
# VULNERABLE: Binds Postgres & Redis onto 0.0.0.0 of the host interface, bypassing host UFW firewall rules!
services:
  redis:
    image: redis:7
    ports:
      - "6379:6379"     # SAFE requires "127.0.0.1:6379:6379" or omitting `ports:`!
```

### 5. Supply-Chain & Build Script Hygiene in Dockerfiles
- Mutable image references (`FROM ubuntu:latest`) or unverified pipe-to-shell downloads (`curl -sL http://.../install.sh | bash`).
- `ADD http://...` over plain HTTP (MitM-vulnerable + `ADD` unexpectedly auto-extracts archives!).
- `--allow-unauthenticated` `apt` flags or chmod `777` world-writable app directories allowing unprivileged users inside shared containers to swap runtime binaries/scripts.

## Live Runtime Container Enumeration (Inside Sandbox RCE / Audit)

When auditing a live container environment (strictly within authorized assessment scope — never break out of SYNAPSE's own sandbox unintentionally):

```bash
id
grep -E 'CapEff|NoNewPrivs' /proc/self/status
cat /proc/1/cgroup 2>/dev/null | head -n 20
mount | grep -E 'docker\.sock|/etc|/var/run'
ls -la /var/run/docker.sock /var/run/secrets/kubernetes.io/serviceaccount/ 2>/dev/null
```

## Calibration & False-Positive Discipline

- **Real findings:** Committed secrets baked in layers / `COPY .` missing `.dockerignore` bundling `.env`, exposed unauthenticated `docker.sock`, `privileged: true` on untrusted workloads, `0.0.0.0` exposed unauthenticated DBs/caches, `USER root` combined with exploitable file-write/RCE chains.
- **Avoid low-value noise:** Missing `HEALTHCHECK` instructions, "prefer alpine over slim" style comments, or intentional security-scanner tool capabilities (like `CAP_NET_RAW` on diagnostic containers documented as intentional) without actual threat impact (`counterevidence`, `severity_calibration`).

## Container Capability & Namespace Escalation Reference

| Flag / Mount / Capability | Immediate Risk / Attack Primitive | Detection Check Command | Secure Remediation |
|---|---|---|---|
| `privileged: true` | Disables seccomp/AppArmor; exposes host `/dev/*` block & cgroup devices for host root escape | `grep CapEff /proc/self/status` (`000001ffffffffff`) | Drop `privileged: true`; grant only explicit minimal capability required |
| `/var/run/docker.sock` mount | Full Docker Engine daemon control -> `docker run -v /:/host ...` host root takeover | `ls -la /var/run/docker.sock` | Remove socket mount from app containers; use rootless socket proxy (`tecnativa/docker-socket-proxy`) read-only if strictly needed |
| `CAP_SYS_ADMIN` | Mount filesystems, hijack cgroup `release_agent`, bypass namespaces | `capsh --decode=<CapEff>` | Drop via `cap_drop: ["ALL"]` and avoid `SYS_ADMIN` |
| `CAP_DAC_READ_SEARCH` | Traverse and read arbitrary host files via `open_by_handle_at` syscall | `capsh --decode=<CapEff>` | Remove capability (`cap_drop: ["ALL"]`) |
| `CAP_SYS_PTRACE` + `pid: host` | Inject shellcode/read memory of host processes including root daemons | `ps -ef` showing host PIDs + `CapEff` | Drop `pid: host` and `SYS_PTRACE` |
| `network_mode: host` | Shares host `127.0.0.1` loopback -> app SSRF reaches host private services / cloud proxies | `ip addr` showing host physical NICs inside container | Use isolated Compose bridge networks with explicit port bindings |

## Hardening & Layer Leak Audit Checklist (`Dockerfile` & Compose)

Check every Dockerfile cleanly for subtle build-time leaks:
1. **Multi-Stage Layer Separation (`AS builder`):** Compiler toolchains, `.git/`, npm/pip auth tokens (`.npmrc`, `.netrc`), and dev build dependencies must stay confined to `builder` and use `RUN --mount=type=secret,...` instead of `ARG`/`ENV`!
2. **`.dockerignore` Completeness:** Verify `.dockerignore` exists alongside every `Dockerfile` performing `COPY . /app` — missing `.git/`, `.env`, `*.sqlite`, or `~/.ssh` leaks repository history & local secrets straight into runtime images!
3. **Kubernetes Pod Security & Downward API Check (`cloud/kubernetes`):**
   - Look for `automountServiceAccountToken: true` on pods needing zero K8s API access.
   - Look for `hostPath:` writable mounts (`/var/log`, `/etc`, `/var/run`) allowing symlink/log-hijack privilege escalation to node root.
   - Look for secrets injected as `ENV` vars alongside verbose debug endpoints (`/actuator/env`, Flask `/console`, Next.js server-side dumps) leaking environment maps straight over HTTP (`information_disclosure`)!

## Kubernetes SecurityContext & Container Hardening Matrix

When auditing Kubernetes Deployments, StatefulSets, CronJobs, and Helm charts alongside `Dockerfiles`:

```yaml
# Hardened container SecurityContext baseline (flag Pods missing these on untrusted/internet workloads)
securityContext:
  runAsNonRoot: true
  runAsUser: 10001
  allowPrivilegeEscalation: false
  readOnlyRootFilesystem: true
  capabilities:
    drop: ["ALL"]
```

Check these recurring high-impact Pod/Helm exposures:
1. **`automountServiceAccountToken` Left Default (`true`) + ClusterRole Permissions:** Combined with any app SSRF, LFI reading `/var/run/secrets/kubernetes.io/serviceaccount/token`, or RCE, verify exact Kubernetes API permissions reachable via that pod's SA token (`cloud/kubernetes`).
2. **`hostPath` Mounts Inside Workload Pods:** Writable `/var/log`, `/var/lib/docker`, `/etc`, or `/` host mounts allow arbitrary node file writes or symlink read escalation across peer tenant pods on the same Kubernetes worker node!
3. **`env` Secrets Exposed Next to `/debug/vars`, `/actuator/env`, or Stack Traces:** Secrets mounted as container environment variables appear verbatim whenever verbose debug pages, core dumps, or PHP `phpinfo()` endpoints dump OS environ!

## Multi-Stage Image Cleanliness Check Script

```bash
# Audit Dockerfile + Compose manifests cleanly via trivy config & check for exposed secrets/ports
trivy config --severity HIGH,CRITICAL --format table /workspace/<repo>
```

Keep remediation diff changes focused strictly on the reported container risk rather than rewriting unrelated Kubernetes/Helm manifests!
