---
name: websocket
description: "WebSocket/Socket.IO CSWSH origin checks, frame authz, and room leaks. Use when ws:// or Socket.IO exists."
---

# WebSocket & Real-Time Protocol Security Testing

WebSockets upgrade an HTTP/1.1 connection (`GET /ws`, `Upgrade: websocket`) into a persistent stateful full-duplex channel (`ws://` / `wss://`). Security layers written for standard stateless HTTP requests — CORS restrictions, CSRF tokens, route-level auth decorators, HTTP rate limiters, and HTML sanitizers — frequently **do NOT apply automatically** inside `on_connect`, `on_message`, or Socket.IO room handlers.

## Attack Surface Discovery

Locate WebSocket servers, Socket.IO namespaces, ActionCable channels, GraphQL subscription engines, and event handlers:

```bash
rg -n 'WebSocket|ws://|wss://|socket\.io|ActionCable|@SubscribeMessage|websocket_route|channels\.routing|Upgrade' /workspace/<repo>
```

Also inspect Caido `list_requests` for HTTP `101 Switching Protocols` upgrades alongside Socket.IO long-polling fallbacks (`/socket.io/?EIO=4&transport=polling`).

## High-Impact WebSocket Vulnerabilities

### 1. Cross-Site WebSocket Hijacking (CSWSH)
Browsers **automatically send cookies** (`session`, `connect.sid`, JWT cookies) on cross-origin `new WebSocket("wss://target.com/ws")` handshakes, and **Same-Origin Policy / CORS does NOT block cross-origin WebSocket upgrades**! The server itself MUST strictly check the `Origin` header AND/OR enforce a CSRF token inside the WebSocket handshake/first frame.

**PoC Test Steps:**
1. Inspect the legitimate `GET /ws` HTTP Upgrade request in Caido (`view_request`):
   - Does it rely solely on cookies (no Bearer header, no unpredictable ticket/nonce inside URL query/first frame)?
2. Replay the upgrade via Python with a victim's cookies and forged **`Origin: https://attacker.example`**:

```python
import asyncio, aiohttp

async def test_cswsh() -> None:
    async with aiohttp.ClientSession() as sess:
        headers = {
            "Origin": "https://attacker.example",
            "Cookie": "session=VICTIM_SESSION_COOKIE",
        }
        async with sess.ws_connect("ws://127.0.0.1:8000/ws", headers=headers) as ws:
            print("CONNECTED CROSS-ORIGIN! status=101")
            await ws.send_json({"action": "get_profile"})
            reply = await asyncio.wait_for(ws.receive(), timeout=3.0)
            print("LEAKED DATA:", reply.data)

asyncio.run(test_cswsh())
```

3. If `101 Switching Protocols` succeeds AND sensitive frames stream or victim-authenticated mutations succeed, demonstrate clean HTML/JS PoC execution across origins in `agent-browser --session <name>`!

### 2. Handshake Authentication & Revocation Gaps
- Connect with **missing cookie / empty Authorization header / expired JWT / revoked session**.
- Test **Session Termination Latency ("Zombie Sockets"):** Open an authenticated WebSocket for User A, then revoke User A's session (log out, rotate password, remove org role via HTTP). Verify whether the already-open WebSocket connection continues emitting confidential tenant events or accepting admin commands indefinitely!

### 3. Missing Per-Frame & Per-Channel Authorization (IDOR / BFLA over WS)
Handshake auth establishes *who connected*, **not** *which room, tenant, or RPC action each WebSocket frame may perform*:

- **Tenant / Room Subscription Hijacking:**
  ```json
  {"type": "subscribe", "channel": "tenant:102:audit"}
  {"event": "join", "room": "admin-alerts"}
  ```
  Send Principal B's valid socket subscribing to Principal A's room/document ID (`org_A`, `doc_A`, `user_A`) and monitor incoming broadcasts!
- **Identity Spoofing in Frame Payloads:** Send `{"type": "chat", "sender_id": 1, "text": "spoofed"}` verifying whether the handler takes `sender_id` from client JSON instead of the authenticated server session (`socket.user.id`).
- **Admin Frame BFLA:** Replay privileged message events (`{"action": "broadcast_all"}`, `{"event": "user:delete", "id": 5}`) from a standard user WebSocket.

### 4. Injection, XSS & ReDoS Over WebSocket Frames
WebSocket payloads frequently skip HTTP request-body validators and WAF rules:
- **SQLi / NoSQLi / Command Injection / SSTI:** Fuzz string/dict values inside WS message fields (`/ws` DB lookups, room filters, export commands) -> monitor DB errors, socket crashes, or timing differences.
- **Cross-User Stored / Broadcast XSS:** If another client's dashboard renders chat/alert/notification frames using `innerHTML`, `dangerouslySetInnerHTML`, or `$(...).html()`, inject `<img src=x onerror=alert(document.domain)>` over WebSocket and verify DOM execution cleanly inside a second `agent-browser` session!
- **Prototype Pollution / Frame Flooding:** Test `{"__proto__": {"isAdmin": true}}` against JSON handlers merging frames into session objects.

### 5. Rate-Limit & Concurrency Bypass Over Persistent Sockets
HTTP rate limiters (`10 req/min` in Nginx or `express-rate-limit`) protect the initial TCP Upgrade request once, **leaving unlimited message frames inside an upgraded socket unthrottled** — allowing high-speed OTP brute-forcing, spam, or `TOCTOU` race conditions (`asyncio.gather(*[ws.send_json(...) for _ in range(20)])`) cleanly over one open tunnel!

## Verification & Evidence Checklist

1. Capture HTTP `101 Switching Protocols` upgrade request in Caido (`env NO_PROXY=` / `http://127.0.0.1:48080` for initial handshake where client supports HTTP proxy, plus verbatim Python test script + stdout logs showing Principal B receiving Principal A frames or attacker `Origin` handshake succeeding).
2. Cite exact server upgrade handler and per-frame dispatch `file:line` locations (both vulnerable missing checks and safe sibling handlers where verified).

## Protocol-Specific Wire Framing Patterns

### Socket.IO Engine.IO v4 Frames
Socket.IO rides on top of WebSockets (`ws://host/socket.io/?EIO=4&transport=websocket`) or long-polling HTTP POSTs using prefix codes (`0` connect, `40` namespace connect, `42` JSON event emit):

```python
# Probe Socket.IO namespace & event authorization bypass via aiohttp
import asyncio, aiohttp

async def probe_socketio() -> None:
    url = "ws://127.0.0.1:3000/socket.io/?EIO=4&transport=websocket"
    async with aiohttp.ClientSession() as s:
        async with s.ws_connect(url, headers={"Origin": "https://evil.example"}) as ws:
            print("OPEN:", await ws.receive_str())      # Expect "0{sid...}"
            await ws.send_str("40/admin,")              # Attempt unauthenticated /admin namespace join!
            print("ADMIN NS:", await ws.receive_str())
            await ws.send_str('42/admin,["dump_users",{}]')
            try:
                print("EVENT REPLY:", await asyncio.wait_for(ws.receive_str(), timeout=2.0))
            except asyncio.TimeoutError:
                print("No immediate reply")

asyncio.run(probe_socketio())
```

### GraphQL Over WebSocket (`graphql-transport-ws` / `subscriptions-transport-ws`)
Check subscription endpoints (`ws://host/graphql`):
1. Send `{"type": "connection_init", "payload": {}}` (omitting auth headers/tokens) -> check whether `connection_ack` returns anyway!
2. Subscribe to another tenant's resource stream:
   `{"id": "1", "type": "subscribe", "payload": {"query": "subscription { orderUpdated(orgId: \"ORG_A\") { id total customerEmail } }"}}`
3. Trigger a benign update as Principal A via HTTP and observe whether Principal B's WebSocket receives Principal A's sensitive notification frame!

## Browser CSWSH Verification With `agent-browser`

When proving **Cross-Site WebSocket Hijacking** against a cookie-authenticated browser victim cleanly:
1. Spin up a minimal one-page listener on `127.0.0.1:9999` (`python3 -m http.server 9999 --directory /tmp/poc`) serving `/tmp/poc/cswsh.html` containing:
   ```html
   <script>
   const ws = new WebSocket("ws://127.0.0.1:8000/ws");
   ws.onopen = () => ws.send(JSON.stringify({action: "whoami"}));
   ws.onmessage = (e) => { document.body.dataset.exfil = e.data; };
   </script>
   ```
2. Log in to the target app inside `agent-browser --session cswsh-victim`, then open `http://127.0.0.1:9999/cswsh.html` (cross-origin `localhost` vs `127.0.0.1` or distinct port!) and inspect `document.body.dataset.exfil` proving cookie-authenticated WebSocket hijacking cross-origin!
3. Close the temporary HTTP server and `agent-browser --session cswsh-victim close` when finished.

## Concurrent WebSocket Race-Condition Harness (`TOCTOU` Over Frames)

WebSocket connections skip per-request HTTP connection-pool throttling cleanly, creating wide concurrency race windows inside balance transfers, game/auction bids, or voucher claims:

```python
import asyncio, aiohttp

async def concurrent_ws_claims(url: str, cookie: str, count: int = 15) -> None:
    headers = {"Cookie": cookie}
    async with aiohttp.ClientSession() as sess:
        async with sess.ws_connect(url, headers=headers) as ws:
            barrier = asyncio.Event()

            async def fire(idx: int) -> None:
                await barrier.wait()
                await ws.send_json({"action": "redeem_voucher", "code": "WELCOME50", "seq": idx})

            tasks = [asyncio.create_task(fire(i)) for i in range(count)]
            await asyncio.sleep(0.05)
            barrier.set()
            await asyncio.gather(*tasks)

            for _ in range(count):
                try:
                    msg = await asyncio.wait_for(ws.receive(), timeout=2.0)
                    print("FRAME:", msg.data)
                except asyncio.TimeoutError:
                    break
```

Verify database balance/usage count afterward via HTTP GET (`http://127.0.0.1:8000/api/me`) routed through Caido so persistence proof accompanies the WebSocket transcript!

## Framework-Specific WebSocket Security Checks

- **Django Channels (`AsyncWebsocketConsumer`):** Inspect `self.scope["user"]` inside `connect()` AND verify `group_add(f"room_{room_id}", ...)` validates tenant/room ownership rather than trusting URL kwargs blindly!
- **FastAPI / Starlette WebSockets (`@app.websocket("/ws")`)**: Note `Depends()` inside Starlette WebSocket endpoints raises `WebSocketDisconnect` inconsistently or runs after `websocket.accept()` if placed inside handler body!
- **CSWSH Defense Verification (`counterevidence`):** Before filing CSWSH, verify both `Origin` validation cleanly **AND** check whether auth arrives via query/subprotocol token vs automatic browser `Cookie` headers (a pure Bearer-in-query WebSocket without cookies is **not** vulnerable to ambient browser CSWSH, though Bearer-in-URL has token-in-log leakage tradeoffs!).
