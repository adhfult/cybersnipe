---
name: response-semantics
description: Response semantics classification runbook to prevent status-code false positives and false negatives across GraphQL, REST lists, errors, auth flows, and CORS.
---

# Response semantics classification

Use before promoting any tip. Never rely on HTTP status alone.

Classes to distinguish:
- GraphQL: `data` null, data object, data list, partial data with errors, errors only, and field-level nulls. Optional public fields with partial errors are not proof of unauthorized access.
- REST list: empty list, own records, other-owner markers, public records, sample records, and pagination total mismatch.
- Errors: validation error, authorization error, not found, parser error, and reflected input only. Reflection of your own marker is not a data leak.
- Auth flow: redirect to approved host, redirect to external host, consent page, error page, and code/token issued or not issued. Redact codes, tokens, state, and session values.
- CORS: preflight allowed versus actual response allowed, credentials allowed, `Vary` present, and cacheable authenticated response.

Evidence output:
- Store a compact semantic summary, not raw bodies by default.
- Keep raw bodies only in private evidence when necessary and redact secrets, cookies, tokens, PII, and third-party data first.
- Include the semantic class, identity label, owner-marker result, record-count delta, error class, and promotion decision.

False-positive discipline:
- Public or shared data, guest checkout/capability links, GraphQL partial errors on optional public fields, empty filters returning own/sample/public records, echoed-but-ignored fields, CORS reflection without credentials/sensitive data, OAuth error/consent pages, escaped/self-only markers, stripped email markers, payment return pages without signed webhook state change, privacy delete options that do not schedule deletion, intentional sibling SSO, timing delays, and opaque fields rejected by signature/schema are killed false positives with recorded reasons.
