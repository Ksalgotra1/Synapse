---
name: postgresql
description: "Test PostgreSQL RLS, SECURITY DEFINER search_path, COPY PROGRAM, and SQLi dialects. Use when Postgres/Supabase is in scope."
---

# PostgreSQL Security Playbook

Use this specialist playbook for PostgreSQL-specific internals: RLS multi-tenant policies, PL/pgSQL privilege boundaries, PgBouncer pooling leaks, and Postgres SQLi execution/exfiltration sinks. For general UNION/boolean SQL injection workflows and generic web payloads, load `vulnerabilities/sql_injection`; for PostgREST/Supabase Edge Functions, pair with `technologies/supabase`.

## Attack Surface Discovery

```bash
rg -n 'psycopg|asyncpg|pg\.Pool|CREATE POLICY|ROW LEVEL SECURITY|SECURITY DEFINER|COPY .*PROGRAM|dblink|quote_ident|format\(' /workspace/<repo>
```

Inspect SQL migration directories (`migrations/`, `alembic/`, `prisma/migrations/`, `supabase/migrations/`) alongside application DB drivers.

## Postgres-Native Vulnerability Classes

### 1. Row-Level Security (RLS) Multi-Tenant Bypasses
- **Missing `FORCE ROW LEVEL SECURITY`:** Table owners (and default migration/app superuser roles) silently bypass `ENABLE ROW LEVEL SECURITY` unless `ALTER TABLE ... FORCE ROW LEVEL SECURITY` is declared!
- **Missing `WITH CHECK` Clause:** `CREATE POLICY ... FOR ALL USING (tenant_id = ...)` constrains `SELECT`, not `UPDATE`/`INSERT` — permitting a user to reassign `tenant_id` into another tenant!
- **Partial Command Policies & Security Barrier Leaks:** Policies defined only `FOR SELECT` leave `UPDATE`/`DELETE` open; non-`security_barrier` views leak filtered rows via divide-by-zero error expressions evaluated before row predicates.
- **PgBouncer Session Contamination:** Using session-scoped `SET app.tenant_id = ...` instead of transaction-scoped `SET LOCAL app.tenant_id = ...` on pooled connections leaks tenant context across requests.

### 2. `SECURITY DEFINER` & `pg_temp` `search_path` Hijacking
PL/pgSQL functions marked `SECURITY DEFINER` execute with the **defining owner's privileges** (often superuser). Without `SET search_path = pg_catalog, public` locked in the function definition, an unprivileged caller who can create temp functions (`CREATE FUNCTION pg_temp.lower(text) ...`) hijacks unqualified helper/operator calls at superuser privilege!

### 3. Dynamic PL/pgSQL `format()` & Postgres Dialect Sinks
- **PL/pgSQL `format()` Specifiers:** `EXECUTE format('SELECT * FROM %s', tbl)` interpolates **raw unquoted SQL** (`%I` is required for identifiers, `%L` for literals).
- **Driver Differences:** `psycopg2` and unparameterized `node-postgres` `.query()` execute stacked statements (`; SELECT pg_sleep(2)--`), whereas `asyncpg` extended protocol forbids semicolons and requires subquery/type-cast errors (`1=CAST(version() AS int)`) or `ORDER BY (CASE WHEN ... THEN (SELECT 1 FROM pg_sleep(2)) ELSE 1 END)::int`.
- **High-Privilege Builtins (`usesuper` / `pg_execute_server_program`):** Check role flags first (`SELECT current_user, usesuper, usebypassrls FROM pg_user WHERE usename = current_user;`) before testing `COPY tmp FROM PROGRAM '...'`, `pg_read_file('/etc/passwd', 0, 8192)`, `lo_import`, or `dblink_connect` OOB DNS. Never claim `COPY PROGRAM` RCE for unprivileged roles without escalation proof.

## Live `psql` Introspection Reference

When authorized sandbox DB access exists (`psql` is pre-installed in the container):

```sql
SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class c
  JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'public' AND c.relkind = 'r';
SELECT n.nspname, p.proname, p.prosecdef, p.proconfig FROM pg_proc p
  JOIN pg_namespace n ON n.oid = p.pronamespace
  WHERE p.prosecdef = true AND n.nspname NOT IN ('pg_catalog', 'information_schema');
```

Always check ORM safety (`prisma.$queryRaw` tagged templates are safely parameterized; `$queryRawUnsafe` is raw SQL) before filing (`analysis/counterevidence`).
