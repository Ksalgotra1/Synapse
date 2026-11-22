---
name: grpc
description: "gRPC reflection, grpcurl fuzzing, interceptor gaps, and metadata spoofing. Use when .proto or gRPC ports exist."
---

# gRPC & Protobuf Security Testing

Security testing playbook for gRPC services (`HTTP/2 + Protobuf`), gRPC-Web gateways, and REST-to-gRPC transcoding layers (`grpc-gateway`, Envoy JSON-to-gRPC transcoding). Developers frequently treat binary protobuf encoding as implicit security — overlooking Server Reflection leaks, missing per-RPC interceptors, trust-boundary gaps between Envoy/REST gateways and internal gRPC servers, and insecure mTLS/metadata trust.

## Attack Surface Discovery

Locate `.proto` definitions, service registrations, gRPC interceptors, and gateway configs inside `/workspace/<repo>`:

```bash
find /workspace/<repo> -name '*.proto'
rg -n 'Register.*Server|UnaryInterceptor|StreamInterceptor|grpc\.NewServer|reflection\.Register|insecure\.NewCredentials|google\.api\.http' /workspace/<repo>
```

Check live endpoints dynamically via `grpcurl` (install/run if target exposes gRPC port; otherwise script via Python `grpcio` / HTTP/2):

```bash
# Enumerate exposed services & RPC methods when Server Reflection is enabled
grpcurl -plaintext 127.0.0.1:50051 list
grpcurl -plaintext 127.0.0.1:50051 describe <package.ServiceName>
```

Note that `grpc-gateway` / Envoy transcoders frequently run alongside gRPC (mapping HTTP JSON to internal protobuf RPCs on separate ports). Test **both** the REST transcoder and direct gRPC port whenever reachable!

## High-Impact gRPC Vulnerability Classes

### 1. Authentication & Interceptor Bypass
- **Missing ServerInterceptor or Per-Method Exclusion:** Unary interceptors enforce auth on normal RPCs (`UnaryServerInterceptor`) while **Streaming RPCs** (`StreamServerInterceptor` for server-stream/bidi-stream) or Health/Admin services are registered without auth wrappers!
- **Method Path Match Pitfalls in Interceptors:** Interceptors excluding paths via naive substring checks (`strings.Contains(info.FullMethod, "Login")` or `"Public"`) can be bypassed if another package/method shares that substring or differs in casing!
- **Metadata Trust Spoofing (`grpc.metadata`):** Interceptors accepting internal headers forwarded by gateways without mTLS verification:
  - Test sending `x-user-id: 1`, `x-authenticated-user: admin`, `x-role: admin`, `x-forwarded-user: admin` directly in gRPC metadata against exposed gRPC ports:
  ```bash
  grpcurl -plaintext -H "x-user-id: 1" -H "x-role: admin" -d '{"target_id": 1}' 127.0.0.1:50051 app.AdminService/GetUserSecret
  ```

### 2. BOLA / IDOR & Privileged Field Injection (Protobuf)
- **Protobuf Default Values (`0`, `""`, `false`):** Proto3 omits zero-value scalar fields cleanly on the wire. If code checks `req.TenantId` without checking presence (`optional` wrapper or auth context), omitted `tenant_id` (`""` or `0`) can bypass checks, fall back to tenant `0`/default org, or match unscoped queries!
- **Oneof / Any / Struct (`google.protobuf.Struct`, `Any`):** Dynamic `Struct` / `Value` / `Any` fields deserialize arbitrary JSON trees into backend structs — probe prototype pollution / SQLi / path traversal / type confusion payloads right inside protobuf string and `Struct` fields.
- **Unprivileged RPC Accessing Admin Entities:** Swap `user_id` / `org_id` / `invoice_id` across two valid tokens in `Get*` / `Update*` / `Delete*` RPC calls.

### 3. gRPC-Gateway / Transcoding Security Differentials
When HTTP REST clients hit `grpc-gateway` or Envoy transcoders forwarding into internal gRPC servers:
- **Unknown JSON Field Handling vs Unknown Protobuf Fields:** Check whether `protojson` rejects unknown fields cleanly or allows field masks (`google.protobuf.FieldMask`) to overwrite read-only fields (`paths: ["role", "is_admin", "password_hash"]`)! Testing writable **`FieldMask`** abuse in `UpdateUserRequest` is one of the highest-yield gRPC bugs — if a service passes `req.UpdateMask` straight into an ORM/DB update without an explicit field allowlist, callers can overwrite **any** column on the model!
- **HTTP Header-to-Metadata Forwarding:** HTTP gateway headers may strip `Authorization` or rewrite headers differently than direct gRPC calls, OR forward user-supplied headers like `Grpc-Metadata-X-Admin: true` straight into trusted gRPC metadata!

### 4. Injection, Traversal & Streaming Resource Exhaustion
- **Injection inside Protobuf String Fields:** Strings inside binary protobuf are no safer downstream than JSON strings — probe SQLi, command injection, path traversal, and SSRF URLs in every protobuf string field.
- **Unbounded Streams & MaxRecvMsgSize:** Test bidirectional/client-streaming RPCs lacking message count limits or oversized `bytes` allocations (`MaxRecvMsgSize`) triggering server OOM cleanly (record bounded safe reproduction — never crash shared target permanently before completing other checks).
- **Cleartext / Missing TLS (`insecure.NewCredentials()`, `SslCredentials` skipped):** Document insecure plaintext or unverified internal mTLS transport when internal credentials or PII traverse untrusted network planes.

## Verification & Proof Hygiene

Since `caido-cli` targets HTTP/1.1 & HTTP/2 web flows primarily while raw gRPC uses HTTP/2 binary frames, capture:
1. Full reproducible `grpcurl` / Python `grpcio` command invocations with exact request protobuf JSON, injected metadata headers, and server response JSON / status code (`codes.PermissionDenied` vs `codes.OK`) comparing Principal A vs Principal B (differential control!).
2. Exact server interceptor and RPC handler `file:line` citations showing missing ownership/field-mask/auth enforcement.
3. For `grpc-gateway` HTTP transcoding endpoints, also capture HTTP exchanges cleanly through Caido (`127.0.0.1:48080`).
