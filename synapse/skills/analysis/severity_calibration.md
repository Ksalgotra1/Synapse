---
name: severity-calibration
description: "Impact-driven severity/CVSS rubric curbing noise. Use when scoring severity or vetting low-signal findings."
---

# Severity Calibration

CVSS gives you a number once you have chosen the metrics. This skill is
about choosing them honestly — deciding what class of issue genuinely
belongs at each severity before you fill in the vector.

Calibrate severity **after** you have established reachability and run
the counterevidence pass, never before. Severity is a conclusion, not an
opening position.

## The Test That Matters

Before rating anything high or critical, ask:

> Would this be accepted as high/critical in serious audit or bug bounty
> triage, by a firm putting its reputation on the line?

If the honest answer is "only if you accept a chain of assumptions", it
is not high. Rate the weakness you proved, not the worst case you can
imagine reaching from it.

## Critical

Reserve for findings where a realistic attacker gets decisive control or
mass data access, with evidence:

- Unauthenticated remote code execution, or command/code execution
  reachable by any user on internet-exposed surface.
- Full authentication bypass, or trivially forgeable authentication
  (accepted unsigned tokens, `alg: none`, signature not verified).
- Mass extraction of other users' or other tenants' sensitive data.
- Compromise of signing keys, control-plane credentials, or credentials
  granting broad infrastructure access.
- Complete cross-tenant isolation failure in a multi-tenant system.

Factors that push a high up to critical: no authentication required,
internet reachable, zero user interaction, wormable/self-propagating,
or the impact spans all tenants rather than one.

## High

- Authenticated RCE, or RCE requiring a common non-privileged role.
- Privilege escalation crossing a real trust boundary (user → admin,
  tenant → tenant, read → write on protected objects).
- Object-level authorization failures exposing or modifying other users'
  sensitive data at scale.
- SQL injection or equivalent injection reaching real data.
- SSRF that demonstrably reaches internal services, cloud metadata, or
  credentials.
- Sensitive credential or PII exposure that an attacker can actually
  reach.

## Medium

- Stored XSS in a limited context, or reflected XSS requiring user
  interaction.
- CSRF on a meaningful state-changing action.
- Authorization gaps on lower-value objects.
- Information disclosure that materially aids a further attack.
- Findings whose high-impact version is blocked by a real constraint you
  confirmed (internal-only exposure, a required privileged role, a
  narrow precondition).

## Low (CVSS 0.1-3.9)

- Open redirect with no credential/token leakage (`AV:N/AC:L/PR:N/UI:R/S:U` with at least `C:L` or `I:L`, e.g., victim phishing/origin trust abuse — do NOT score `C:N/I:N/A:N` when real trust-boundary abuse is proven).
- Self-XSS, or XSS requiring the victim to paste a payload.
- Limited information disclosure or constrained CSRF with minimal integrity impact (`I:L`).
- Rate-limiting and enumeration issues with a demonstrated low-impact security effect.

## Informational (CVSS 0.0)

Reserve `C:N/I:N/A:N` (`0.0 Info`) strictly for zero-impact hardening observations:
- Missing security headers, cookie flag nits, or verbose stack traces with no exploitable impact.
- Defense-in-depth gaps with no reachable exploitation path.

## Usually NOT High or Critical

These are over-rated constantly. Each needs unusual, demonstrated
circumstances to exceed medium:

- Self-XSS and clickjacking on non-sensitive actions.
- Missing headers, cookie attributes, TLS configuration nits.
- Open redirect on its own.
- Theoretical memory-safety issues with no reachable attacker input.
- "Could matter if chained with several unproven assumptions."
- Anything already requiring admin, shell, or physical access — if the
  attacker already has that, the finding adds little.
- Session-management weaknesses that require the attacker to already
  hold a victim secret (a stolen cookie, an intercepted link). The
  acquisition of that secret is not free; unless the *same* finding shows
  how to obtain it, this is usually low/medium.
- Enumeration that only confirms an account, domain, or version exists.

## Downgrade, Don't Delete

A finding that turns out to be constrained gets a lower severity — not a
silent drop. Internal-only reachability, a required privileged role, or a
narrow precondition are all reasons to reduce severity and say so in the
report. They are not reasons to withhold the finding.

Equally: missing evidence about deployment or exposure lowers your
**confidence**, not the severity floor. Do not treat "I could not confirm
this is internet-facing" as if it were "this is internal-only".

## Safe PoC Scope vs. Architectural Blast Radius (FIRST CVSS v3.1)

Under the official FIRST.org CVSS v3.1 specification, the Base Score evaluates
the **reasonable worst-case impact** of the demonstrated vulnerability
primitive across the vulnerable component — **not** the number of records or
volume of damage a tester chose to inflict during a non-destructive proof of
concept.

- **Rules-of-Engagement PoC Bounds vs. Architectural Controls:** When rules of
  engagement constrain testing to synthetic accounts, single test objects, or
  bounded metadata/schema reads, score the **capability of the broken
  control**, never the tester's restraint. If the vulnerable path itself has no
  per-user, per-tenant, or privilege boundary, proving an unbounded primitive on
  one synthetic target still warrants `C:H` / `I:H` under reasonable
  worst-case impact. Only downgrade `C`/`I` to `L` when an **independent
  server-side architectural constraint** genuinely restricts the primitive to
  own-session state, victim-supplied input, or a single non-sensitive attribute.
- **Independent Trust-Boundary Evaluation:** Evaluate each broken privilege or
  authentication boundary on its own authority. Never discount a flaw that
  grants elevated/administrative role assignment or forged authentication solely
  because unrelated lower-privilege endpoints in the same target also lack
  authorization checks.

## Acceptance Checklist for High / Critical

All of these must be true. If any is not, drop a level:

- [ ] The attack path is realistic and in scope — not a lab-only
      condition, not dependent on an unproven prior compromise.
- [ ] The attacker position required is one an attacker can actually
      obtain, and the CVSS `privileges_required` / `attack_complexity`
      reflect that honestly.
- [ ] The demonstrated primitive has systemic or high-authority blast radius
      under CVSS v3.1 reasonable worst-case impact — proving an unbounded
      control failure safely on a single synthetic account, synthetic object,
      or bounded metadata read satisfies this bar; an architecturally
      single-record or self-only flaw does not.
- [ ] The counterevidence pass found no constraint that meaningfully
      limits exploitation, or you have explained why the constraint does
      not hold.
- [ ] You have concrete evidence of reachability, not an assumption
      about how the application is deployed.
- [ ] You would defend this rating in a client debrief.

## Output

Severity still comes from the CVSS vector — this rubric decides which
vector is honest. Note that CVSS 3.1 evaluates `C:N/I:N/A:N` to `0.0` (`info`):
if a confirmed finding has genuine (even constrained) security impact such
as open redirect, limited disclosure, or constrained state change, set at
least one CIA impact metric to `L` rather than leaving `C:N/I:N/A:N`. When
your intuitive rating and the computed CVSS severity disagree, re-examine
the metrics: usually one of `privileges_required`, `attack_complexity`, or
the impact triad was set optimistically or all `N`. Fix the metric, do not
override the result.
