---
name: race-stateful
description: Race-condition and stateful-workflow runbook using minimal bounded concurrency, synchronization barriers, idempotency and one-time-use checks, anomaly proof, and cleanup.
---

# Race conditions and stateful workflows

Companion to `race-business-logic`. Use when a state transition, single-use token, balance, quota, approval, or side effect depends on timing or ordering.

Scope and safety first:
- Confirm a fresh authorized scope and an owner-approved active grant that explicitly permits state-changing methods and bounded concurrency; fail closed otherwise.
- Test only with owned test accounts, sandbox plans, or reversible test objects. Never create real financial liability, real orders, spam, or irreversible customer state.
- Bound all concurrency: minimal burst size (start with 2–3 parallel requests) and hard caps on total requests, attempts, wall-clock time, and cost. No sustained load, distributed flooding, retry storms, or DoS patterns.
- Plan cleanup/rollback before starting; stop when the minimal proof is obtained. Do not repeat a successful race at scale "for confidence".
- Redact tokens, cookies, identifiers, PII, and secrets from timelines and responses.

Checklist:
1. Model the state machine: states, transitions, actors, guards, storage writes, side effects, idempotency keys, version/ETag/lock checks, and one-time artifacts. Write the invariant and expected outcome (single winner versus duplicate-safe).
2. Choose race targets selectively: redeeming coupons/gift cards, withdraw/transfer/refund/credit, check-then-act quota/inventory/ownership, approval or role change, invite acceptance, signup uniqueness, reset/verification token consumption, order/payment/webhook handling, and concurrent delete/update.
3. Design synchronized minimal concurrency: use a local barrier or start gate so N requests fire against the same state, changing one variable at a time. Start at 2, increase only if evidence requires it, keep per-account test data isolated, and record the concurrency count.
4. Test idempotency and one-time use: compare the same idempotency key with identical versus different payloads, distinct keys with identical payloads, sequential replay versus parallel replay, and stale version/ETag reuse. Verify exactly-once side effects or a well-defined idempotent response.
5. Detect duplicate-state anomalies: two successful winners, double credit/debit, duplicate objects, lost updates, orphaned side effects, partial rollback, negative or over-quota values, skipped approvals, or one-time tokens accepted twice. Correlate responses to request indices and timestamps.
6. Confirm server truth: read authoritative server state before and after, and compare it with client responses. Rule out expected idempotency, eventual consistency, caches, or client retries. Confirm the invariant is genuinely violated, not a UI artifact.
7. Cleanup and report honestly: undo/cancel/refund test objects where the program permits and record residual state or cleanup failures. State that races may be timing-dependent; report observed reproduction count and limitations without claiming determinism or live efficacy.

Evidence expectations:
- State map, invariant, expected versus observed behavior, and scope reference.
- Minimal request timeline with timestamps, request indices, concurrency count, and sanitized response summaries.
- Before/after authoritative state for test objects, cleanup/rollback notes, and reproduction steps.
- Honest reproducibility and limitations; no raw secrets, PII, or unrelated customer data.

Stop / abort conditions:
- Scope or grant lacks state-changing methods, explicit concurrency permission, or target/path coverage.
- Any 429/5xx, latency degradation, availability pressure, or sign of DoS or shared-state impact.
- Real financial liability, real customer data/state affected, or irreversible side effects appear.
- Cleanup/rollback fails, the test spreads beyond owned objects, or a retry/storm loop is not bounded.
- Stop immediately, revoke active work, preserve private logs, and follow the abort steps in `docs/FIELD_TRIAL.md`.

Escalate to operator:
- Park concurrency/state-change authorization questions, cleanup failures, real-impact observations, or sensitive-data exposure in the operator inbox (`bounty-hunter inbox park ...`).
- Escalate before repeating or expanding any race that showed real impact; never submit or disclose autonomously.
