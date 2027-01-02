---
name: multi-tenant-logic
description: Multi-tenant authorization and business-logic runbook for role/tenant matrices, state transitions, differential testing, invariants, safe test data, and minimal impact proof.
---

# Multi-tenant authorization and business logic

Companion to `idor-bola` and `race-business-logic`. Use this when the target has tenants, organizations, workspaces, role hierarchies, or approval/fulfilment workflows.

Scope and safety first:
- Confirm a fresh authorized scope and an owner-approved active-testing grant covering every host/path/method you touch; fail closed when scope or grant is missing, stale, ambiguous, paused, or non-paying.
- Use only test accounts, tenants, and objects you create or are authorized to control. Never read, change, or delete real customer data, balances, or records.
- Keep request volume low and change one variable per test; no bulk enumeration, scraping, or identifier guessing.
- Pre-register the test object, expected result, cleanup plan, and stop conditions before sending state-changing requests.
- Redact tokens, cookies, identifiers, PII, and tenant names in notes and evidence; keep any unavoidable raw responses in private workspace storage only.
- Never submit a report autonomously; findings require independent review and per-report owner approval.

Build the model before probing:
1. Identity and role matrix: unauthenticated, tenant A member, tenant B member, elevated roles inside each tenant, and platform/support/admin roles only if in scope. Use the minimum account set; never create or compromise extra real accounts.
2. Object and action matrix: resources, ownership, tenant derivation (JWT/session claim, host/subdomain, header, path, body, GraphQL input), nested associations, bulk/batch/export/search/report endpoints, background jobs, webhooks, and admin routes.
3. Expected-decision table: record allow/deny/expected data scope for each identity × object × action before testing. Mark intentionally public or shared resources explicitly so they are not reported as bugs.

Checklist:
1. Tenant boundary differentials: baseline with owner A, then replay as same-role tenant B using A's object or tenant identifiers. Vary one field at a time (path, query, JSON body, header, cookie, GraphQL variable). Compare semantic content and side effects, not only status code or length.
2. Role and hierarchy checks: horizontal (same role, other tenant) and vertical (member -> admin) access; role changes, invitations, approvals, ownership transfer, support/impersonation paths, and stale role claims after change or removal.
3. Aggregate and indirect leaks: search/filter/autocomplete, counts, pagination, export/download/print, dashboards, audit logs, notifications, error messages, timing, cache/CDN behavior, and file/attachment URLs. Confirm real data exposure rather than intentional metadata.
4. Tenant confusion and mass assignment: duplicate or aliased tenant fields, nested JSON/GraphQL inputs, headers trusted over the session, subdomain/workspace switching, cross-tenant object graphs (org -> project -> member), and server-side versus client-side authorization gaps.
5. State-machine logic: enumerate states, allowed actors/transitions, required evidence, and side effects. Test skipped steps, out-of-order transitions, replay of old IDs/tokens/versions, cancellation/refund/approval reversal, quantity/price/discount/tax/credit/limit inputs (negative, zero, fractional, overflow, stale price), and server-side trust in client values.
6. Invariants: write testable assertions such as "no cross-tenant read/write", "rejected transition leaves state unchanged", "per-tenant quota cannot be exceeded", "approval requires its prerequisite", "one action consumes at most one entitlement", and "totals conserve value". Verify against authoritative server state after each test.
7. Impact proof: demonstrate the smallest concrete unauthorized read, write, state change, or privileged action using your test objects. Capture before/after state and rule out expected sharing, feature flags, duplicate-role expectations, or UI-only gaps. State measured impact only; never invent counts or victim data.
8. Cleanup: revert or delete only test objects you created when the API/program allows it; record cleanup status and any residual test artifact.

Evidence expectations:
- Redacted identity/role/tenant matrix with expected versus observed decisions.
- Minimal request/response pairs per identity and action with timestamps, plus authoritative before/after state for the affected test object.
- Exact invariant violated, reproduction steps, affected endpoint/method, and scope reference.
- Honest limitations and false-positive checks; never raw victim PII, real tenant names, working sessions, tokens, cookies, or unrelated records.

Stop / abort conditions:
- Scope or active grant is missing, stale, ambiguous, paused, non-paying, or lacks the needed host/path/method.
- Real customer data, credentials, PII, or financial records appear unexpectedly.
- A test would create real financial liability, notify real users, or change production state beyond reversible test objects.
- Sustained 429/5xx, latency pressure, or signs of load impact appear.
- Cleanup or rollback is impossible, or the test would require a real user account or social engineering.
- Stop immediately, preserve private logs, and follow the abort procedure in `docs/FIELD_TRIAL.md`.

Escalate to operator:
- Park scope/authorization ambiguity, intrusive state-change permission, credential or PII exposure, or cleanup failures in the operator inbox (`bounty-hunter inbox park ...`).
- Request an owner decision before any public report or disclosure; parking never approves submission. Report sensitive findings privately through the program channel and never paste secrets into tickets or notes.
