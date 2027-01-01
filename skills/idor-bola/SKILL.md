---
name: idor-bola
description: IDOR and broken object-level authorization checklist for safe, evidence-backed testing.
---

# IDOR / BOLA testing

Scope and safety first:
- Confirm the target asset, role, and object IDs are inside the authorized scope.
- Use two test accounts you control (A and B), or objects created by you. Never touch other real users' data beyond the minimum needed to prove access.
- Keep request volume low; no bulk enumeration or scraping of identifiers.
- Redact PII and secrets from every captured response before storing evidence.

Checklist:
1. Map object identifiers: numeric IDs, UUIDs, slugs, filenames, emails, order/invoice IDs, nested resources, and bulk/batch endpoints.
2. Baseline reads/writes with account A, then repeat with account B using A's identifier.
3. Test all verbs and surfaces: GET/PUT/PATCH/DELETE, query aliases, JSON body IDs, headers, GraphQL node/edge IDs, exports, downloads, webhooks, and admin routes.
4. Vary identifier encodings and placement (array/duplicate params, nested JSON, path vs body) and compare status, length, and semantic content, not just status code.
5. Check write and state-changing impact (profile, email, password, ownership transfer) using only test data.
6. Rule out false positives: public data, intentional sharing, and data already accessible to B.

Evidence expectations:
- Minimal request/response pairs for A and B with timestamps and redacted object values.
- Clear before/after state for write access and a short impact statement.
- Exact reproduction steps and scope reference (URL, role, object owner).
- Never include raw victim PII, valid session tokens, or unrelated user records.
