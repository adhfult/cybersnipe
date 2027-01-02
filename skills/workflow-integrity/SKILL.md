---
name: workflow-integrity
description: Manual-approval workflow integrity checklist for privacy requests, payment returns, email changes, sibling sessions, and account lifecycle state transitions.
---

# Workflow integrity (manual checklist first)

Manual approval is required before any state-changing test. Use tester-owned accounts, mailboxes, orders, and payment sandboxes where possible.

Pre-checks:
- Confirm fresh scope and owner-approved grant for each state-changing action.
- Record request type, expected state change, confirmation step, token binding, expiry, replay protection, step-up auth, audit email to the old address, and session invalidation expectations.

Stop conditions (abort immediately):
- Deletion is scheduled or executed.
- A real payment is captured.
- Email/identifier changes without confirmation.
- Another user's data appears.

Evidence:
- State before, action, state after, confirmation messages (redacted), and cleanup result.
- Never include live payment data, real PII, tokens, or confirmation links that grant access.
- Use `workflow_integrity` module to enforce manual approval and tester-owned resource preconditions before running.
