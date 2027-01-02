---
name: mass-assignment-merge
description: Mass assignment and JSON merge guardrail runbook covering registration, anonymous create, ticket create, profile update, GraphQL mutations, field inventory, benign probing, and impact verification.
---

# Mass assignment and merge guardrails

Use for registration, anonymous create, ticket create, profile update, GraphQL mutations, and JSON merge endpoints.

Scope and safety first:
- Confirm fresh scope and an owner-approved grant; use synthetic accounts and benign values only.
- Build field inventory from forms, JS bundles, API docs/OpenAPI, and GraphQL schema.
- Harmless extra field first to learn ignore-versus-reject behavior; privileged-looking field names second, only with benign values.
- JSON merge tests start in local fixtures. Live merge tests are limited to reversible tester-owned fields and require explicit authorization.
- Clean up test accounts/objects and record cleanup status.

Impact rule:
- An accepted or echoed field name is NOT impact.
- Actual impact requires stored role, changed tenant, changed owner, or a verified permission gain, confirmed by re-reading authoritative state.
- Record a killed-false-positive reason when a field is echoed but ignored.

Stop / abort conditions:
- Real user data appears, field change affects production permissions/users, cleanup fails, or grant/scope is absent/stale.
