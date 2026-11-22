---
name: redis
description: "Redis unauth RESP, SSRF-to-RESP smuggling, Lua EVAL, and queue pickles. Use when Redis/Bull/Celery exists."
---

# Redis & Cache/Queue Security Testing

Redis frequently serves as an unauthenticated high-trust internal bus holding user sessions, password reset tokens, OTPs, rate-limit counters, Celery/BullMQ/RQ job queues, and cached API fragments. Because older or default Redis deployments lack per-key multi-tenant ACLs and parse line-oriented RESP commands tolerantly, **network/socket exposure, cross-protocol SSRF-to-RESP smuggling, cache key collisions, or cached-object deserialization** escalate swiftly into account takeover and remote code execution.

## Attack Surface Discovery

Search Redis clients, URL schemes, queue configurations, cache key formatters, and Lua scripts inside `/workspace/<repo>`:

```bash
rg -n 'redis://|rediss://|aioredis|ioredis|StrictRedis|Redis\(|Bull|Celery|RQ|pickle\.(loads|dumps)|Marshal\.(load|dump)|evalsha|lua|X-Forwarded-For' /workspace/<repo>
```

Check runtime exposure:
- Port `6379` open unauthenticated (`PING` -> `+PONG` without `AUTH`) or mapped `0.0.0.0:6379` in `docker-compose.yml`!
- Outbound URL fetchers / webhooks / HTTP clients / headless browser / CRLF injection points reaching `127.0.0.1:6379` (`ssrf`).

## High-Impact Redis Attack Vectors

### 1. Cross-Protocol SSRF-to-Redis (RESP Protocol Smuggling)
Because Redis reads TCP streams line-by-line cleanly ignoring unparseable HTTP lines until hitting valid commands:
- Any SSRF allowing `gopher://127.0.0.1:6379/_...`, raw HTTP `POST` body control (`HTTP/1.1` body forwarded cleanly after headers!), or HTTP header CRLF (`\r\n`) injection can inject raw RESP commands directly into loopback Redis!

```text
# RESP commands injected via gopher:// or multiline HTTP POST body targeting 127.0.0.1:6379
*3\r\n$3\r\nSET\r\n$15\r\nsession:forged1\r\n$28\r\n{"user_id":1,"role":"admin"}\r\n
*1\r\n$4\r\nQUIT\r\n
```

Look closely at what Redis powers in that target repo before choosing safe sandbox proof:
- **Session Store Override:** Inject `SET flask_session:...` or `SET session:...` -> authenticate cleanly as admin in one HTTP request!
- **Celery / RQ / Sidekiq / Bull Queue Poisoning:** Push a serialized background task JSON/pickle into the worker queue key -> worker pops and runs attacker payload asynchronously (`rce` / privilege escalation)!

### 2. Unsafe Cached Object Deserialization (Redis -> RCE)

Audit every `redis.get(...)` return value passed into deserializers:

```python
# VULNERABLE (common in Django-Redis, Celery Python pickle serializer, custom Flask caches):
cached = redis_client.get(f"profile:{user_id}")
if cached:
    return pickle.loads(cached)   # Any key write (shared Redis / SSRF / key collision) -> immediate RCE!
```

Check Ruby `Marshal.load`, PHP `unserialize()`, Java `ObjectInputStream`, and Python `pickle.loads`/`yaml.load` across cache decorators and job consumers!

### 3. Cache Key Collisions, Colon Delimiter Injection & Tenant Contamination

Audit how developers construct cache, OTP, session, and rate-limit keys:

```python
# VULNERABLE 1: Unbounded delimiter injection inside key templates
# If username contains `:` -> `user:alice:reset` collides cleanly with `user:alice:role` or another prefix!
key = f"cache:{tenant_id}:{req_path}"

# VULNERABLE 2: Missing tenant/user discriminator in response cache key!
cache_key = f"api_report:{report_id}"   # Returns Admin's cached JSON report to unprivileged User B!

# VULNERABLE 3: Rate limit keyed on spoofable X-Forwarded-For!
client_ip = request.headers.get("X-Forwarded-For", request.remote_addr)
attempts = redis_client.incr(f"login_fail:{client_ip}")
```

**Dynamic PoC Checks:**
1. **Rate-Limit Bypass:** Fire repeated invalid OTP/login requests rotating `X-Forwarded-For: 198.51.100.1`, `.2`, `.3` cleanly through Caido -> verify unlimited attempts stay `401` instead of locking at `429`!
2. **Tenant Cache Poisoning / Deception:** Trigger User A (`Admin`) reading `/api/report/1` (cache warm -> `200`), then have User B replay `/api/report/1` (or spoof `X-Original-URL` / `Accept` / trailing query normalization differences) observing User A's private data served straight from Redis cache!

### 4. Lua `EVAL` / `EVALSHA` String Concatenation Injection

```python
# VULNERABLE: User argument concatenated straight into Redis Lua source code!
lua_script = f"return redis.call('GET', '{user_prefix}:balance')"
redis_client.eval(lua_script, 0)
```

Escaping single quotes (`' .. tostring(redis.call('KEYS', '*')[1]) .. '`) executes arbitrary Lua atomically inside Redis, dumping cross-tenant tokens/keys or bypassing atomic checks cleanly! Always use Redis `KEYS[1]` and `ARGV[1]` bound parameter arrays cleanly instead of format strings.

### 5. Live Unauthenticated Redis Inspection (Authorized Scope Only)

```bash
redis-cli -h 127.0.0.1 -p 6379 PING
redis-cli -h 127.0.0.1 -p 6379 INFO server
redis-cli -h 127.0.0.1 -p 6379 ACL LIST
redis-cli -h 127.0.0.1 -p 6379 --scan --count 25
```

Never execute destructive `FLUSHALL`, `FLUSHDB`, or production host file overwrites (`CONFIG SET dir ...`); limit dynamic Redis tests cleanly to sandbox-safe non-destructive keys and capture reproducible evidence.

## Verification Checklist

1. For rate-limit, session override, or cache-key poisoning findings, attach clean Baseline vs Exploit Caido `request_id`s (`http_exchange_ids`).
2. Cite exact Redis client helper `file:line`, key template / deserializer / Lua script lines, and check all sibling cache decorators cleanly before patching.

## Worker Queue & Cache Serialization Formats

Audit background job serializers and cache wrappers closely in Python, Ruby, and Node stacks:

| Library / Framework | Default / Risky Configuration | Safer Defensive Standard | Static Search Pattern |
|---|---|---|---|
| **Celery (Python)** | `CELERY_ACCEPT_CONTENT = ["pickle", "json"]` or `pickle` task serializer | Restrict strictly to `["json"]` with HMAC message signing when shared broker exists | `rg -n 'accept_content\|task_serializer\|pickle' /workspace/<repo>` |
| **Django / Flask-Caching** | `RedisCache` using default `pickle` serializer on untrusted/shared Redis DB | Configure JSON serializer (`JSONSerializer`) or isolated Redis ACL key prefixing per tenant | `rg -n 'RedisCache\|PickleSerializer\|pickle\.loads' /workspace/<repo>` |
| **Rails ActiveSupport** | `config.cache_store = :redis_cache_store` serializing Ruby `Marshal` payloads | Audit every untrusted write vector into Redis keys; enforce ACL user key patterns (`~app:*`) | `rg -n 'redis_cache_store\|Marshal\.load' /workspace/<repo>` |
| **BullMQ / Sidekiq** | Attacker-controlled job arguments (`cmd`, `url`, `template`) enqueued without validation | Enforce schema validation inside **both** enqueue endpoint and worker processor | `rg -n 'Queue\.\|Bull\|\.perform_async' /workspace/<repo>` |

## Cache Key Collision & Deception Audit Script

Test multi-principal response caching systematically via Caido-proxied Python requests:

```python
import httpx

base = "http://127.0.0.1:8000"
with httpx.Client(proxy="http://127.0.0.1:48080", trust_env=False) as client:
    # 1. Warm cache using Principal A's authenticated token
    r_a = client.get(f"{base}/api/analytics/summary", headers={"Authorization": "Bearer TOKEN_A"})
    # 2. Replay exact URL (plus trailing slash / query cache-buster variant) as Principal B
    r_b = client.get(f"{base}/api/analytics/summary", headers={"Authorization": "Bearer TOKEN_B"})
    print("A len:", len(r_a.content), "B status/len:", r_b.status_code, len(r_b.content))
```

Compare response headers (`Cache-Control`, `X-Cache: HIT/MISS`, `Vary`, `ETag`) alongside returned tenant identifiers cleanly; if `Vary: Authorization` or per-tenant cache key scoping is missing, document both the cached leak and exact code key-formatter `file:line`.

## Safe vs Unsafe Lua & Key Scoping Verification Reference

Compare vulnerable Lua / cache-key implementations directly against fixed patterns when auditing Redis consumers (`BREACH`) or verifying patches (`MEND` / `GATE`):

### 1. Safe Parameterized Redis Lua Script (`KEYS` + `ARGV`)
```python
# VULNERABLE: Attacker-controlled user_key formatted directly into Lua source!
# redis.eval(f"return redis.call('GET', '{user_key}')", 0)

# SAFE: Zero string interpolation; pass keys via KEYS[] and user values strictly via ARGV[]!
SAFE_LUA = """
local current = redis.call('GET', KEYS[1])
if not current then
  return redis.call('SET', KEYS[1], ARGV[1], 'EX', tonumber(ARGV[2]))
end
return current
"""
redis_client.eval(SAFE_LUA, 1, f"v1:tenant:{tenant_id}:quota:{action}", "1", "60")
```

### 2. Hash-Prefixed Cache Key Isolation (Anti-Collision)
```python
import hashlib

def safe_cache_key(namespace: str, tenant_id: str, route_path: str, query: str) -> str:
    # Hashing variable attacker components stops colon `:` delimiter injection completely!
    raw_input = f"{route_path}?{query}".encode("utf-8")
    digest = hashlib.sha256(raw_input).hexdigest()[:24]
    return f"syn:{namespace}:{tenant_id}:{digest}"
```

### 3. Redis ACL & Network Exposure Diagnostic Checks
When validating a target's Redis configuration locally or via source config (`redis.conf`):
- Verify `bind 127.0.0.1 ::1` (not `bind 0.0.0.0`), `protected-mode yes`, and explicit non-empty `requirepass` / `ACL` rules restricting dangerous admin commands (`CONFIG`, `FLUSHALL`, `SLAVEOF`, `EVAL`, `DEBUG`) for app service users!
- Check Redis client TLS configs (`rediss://` vs `redis://` + `ssl_cert_reqs="required"`) when caches traverse external untrusted VPC subnets.
