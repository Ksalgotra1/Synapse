---
name: mongodb
description: "Mongoose select:false .aggregate() leaks, $lookup, .populate(), and $set. Use for Mongoose; not generic NoSQL loops."
---

# MongoDB & Mongoose Security Playbook

Use this specialist guide for **MongoDB, Mongoose, PyMongo, and Motor architecture-specific vulnerabilities**. For generic operator authentication-bypass payloads and blind `$regex` extraction loops across drivers, pair with `vulnerabilities/nosql_injection`.

## Attack Surface Discovery

```bash
rg -n '\.findOne\(|\.findOneAndUpdate\(|\.updateOne\(|\.aggregate\(|\.populate\(|select:\s*false|MongoClient|ObjectId|strictQuery|sanitizeFilter' /workspace/<repo>
```

Inspect **Mongoose schemas** (`select: false`, virtuals, subdocuments), **Express query parsing** (`qs` bracket coercion `?token[$ne]=x`), and **aggregation/update handlers**.

## MongoDB & Mongoose Specific Failure Modes

### 1. `select: false` Bypassed by `.aggregate()`
Mongoose schemas frequently mark secrets hidden via `passwordHash: { type: String, select: false }` or `apiKey: { type: String, select: false }`. While `.find()` / `.findOne()` strip those keys automatically, **`.aggregate([{ $match: ... }])` ignores Mongoose `select: false` constraints** and returns every raw BSON field unless explicitly stripped via `$project`!

### 2. `$lookup` Pipeline & `.populate()` Path Traversal Leaks
- **User-Controlled Aggregation Stages:** Forwarding client JSON into `$lookup` (`{"$lookup": {"from": "users", "localField": "author", "foreignField": "_id", "as": "leaked"}}`) joins private collections (`users`, `sessions`, `auditLogs`) straight into public responses.
- **Unfiltered `.populate(req.query.populate)`:** Letting callers supply arbitrary populate path specs leaks hidden referenced models (`organization.billingSecret`, nested user hashes) that primary serialization omitted.

### 3. Update Operator Escalation (`findOneAndUpdate` / `updateOne`)
Passing raw `req.body` into `.updateOne({_id: id}, req.body)` permits atomic operator injection even when `strict: true` is enabled:
- `{"$set": {"role": "admin"}}` escalates privileges despite top-level DTO allowlisting.
- `{"$unset": {"lockoutUntil": ""}}` erases security lockouts cleanly.
Always require server-built `{$set: allowed_scalar_fields}` after strict type checks (`typeof v === "string"` / Pydantic `StrictStr`).

### 4. `$function`, `$accumulator` & BSON `ObjectId` Predictability
- In MongoDB `4.4+`, check user-controlled aggregation pipelines for **`$function` / `$accumulator`** enabling server-side JavaScript execution alongside legacy `$where`.
- BSON `ObjectId` values pack a 4-byte Unix timestamp, random/machine prefix, and monotonic counter — endpoints relying on `ObjectId` secrecy without server-side ownership predicates allow adjacent document harvesting (`vulnerabilities/idor`).

## Verification & False-Positive Checks

1. Capture clean Baseline (scalar mismatch `401`/empty OR protected read) vs. Exploit (coerced dict/`$lookup`/`$set` mutation followed by privileged read) through Caido (`http_exchange_ids`).
2. Confirm in source whether Express query coercion is neutralized by `typeof val === "string"`, Zod `z.string()`, or global `mongoose.set("sanitizeFilter", true)` before filing (`analysis/counterevidence`). Remember `sanitizeFilter` does **not** automatically protect raw `.aggregate()` pipelines or custom `Driver.collection` calls!
