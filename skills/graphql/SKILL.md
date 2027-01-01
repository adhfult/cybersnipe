---
name: graphql
description: GraphQL authorization, schema, and input-handling testing checklist with bounded queries.
---

# GraphQL testing

Scope and safety first:
- Confirm the GraphQL endpoint and operations are in scope.
- Use test accounts you control and avoid resource-exhaustion payloads (deep recursion, huge aliases, expensive queries).
- Do not dump or modify other users' data; keep mutations limited to objects you own.
- Treat schema snippets and tokens as sensitive; redact credentials and PII.

Checklist:
1. Discover the schema via introspection or error/suggestion behavior; list queries, mutations, subscriptions, and custom scalars.
2. Compare field and resolver authorization between two accounts/roles: object IDs, nested fields, and mutations often miss checks even when top-level queries enforce them.
3. Test batching/aliasing and GraphQL-specific input tricks: duplicate fields, query aliases, GET vs POST, content-type confusion, and CSRF on cookie-authenticated endpoints.
4. Review input handling: injections into filters, sorting, search, URLs, and nested input objects; validate scalar coercion boundaries.
5. Check mutations for mass assignment, IDOR, state-machine bypass, and missing ownership checks using test objects only.
6. Check exposure controls: introspection policy, playground/sandbox on production, field suggestions, and error verbosity.
7. Rule out false positives: confirm response data differs by identity and is not intentionally public.

Evidence expectations:
- Minimal query/mutation and response pair with tokens redacted and timestamps.
- Clear comparison between account A and account B (or admin/user) with affected field/object.
- Endpoint, operation name, headers (redacted), and reproduction steps.
- Impact statement and scope reference; no raw secrets or unrelated user records.
