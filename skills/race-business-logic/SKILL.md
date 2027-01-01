---
name: race-business-logic
description: Race-condition and business-logic testing checklist with bounded concurrency and safe state evidence.
---

# Race conditions / business logic

Scope and safety first:
- Test only in-scope applications and use test accounts, sandbox plans, or program-approved flows.
- Keep concurrency bounded (small bursts, not sustained load) and avoid denial-of-service patterns.
- Do not create real financial liability, spam real users, or alter production data beyond reversible test objects.
- Stop if a test risks real money, real customer records, or irreversible state; report privately per policy.

Checklist:
1. Map stateful flows and invariants: balances, coupons, discounts, refunds, withdrawals, credits, quotas, approvals, invitations, and account lifecycle.
2. Test duplicate/parallel submissions at key transitions: checkout, payment confirmation, coupon redeem, password reset, email change, role change, and webhook handling.
3. Check idempotency keys, replay protection, sequence enforcement, and server-side trust in client-supplied prices, quantities, roles, or states.
4. Probe boundary values and negative/overflow inputs; verify limits are enforced server-side, not just in the UI.
5. Test TOCTOU between validation and use (e.g., inventory, ownership, quota), using the minimum number of parallel requests needed.
6. Review multi-step workflows for skipped steps, out-of-order calls, stale tokens, and cancellation/refund abuse.
7. Rule out expected idempotency and race-safe behavior; confirm measurable state delta.

Evidence expectations:
- Before/after balances, counts, or object state for each test account.
- Request timeline with timestamps, concurrency count, and server responses (redact secrets).
- Clear invariant violated and safe reproduction steps.
- Scope reference and impact statement without real customer data or financial harm.
