---
id: web-authorization-differential
name: Web authorization differential check
category: Web/Authorization,API
description: Verify object and function-level authorization with controlled identities and minimal reads.
---

Goal: determine whether a lower-privileged or different identity can access or change data that belongs to another role, using only controlled test objects and authorized scope.

Constraints:
- Confirm the target asset, HTTP method, and path are in the current active scope and grant.
- Use accounts and objects owned by the tester; never enumerate real users or bulk identifiers.
- Prefer read-only requests. State-changing checks require explicit operator approval and cleanup.
- Redact cookies, tokens, PII, and raw authorization headers from evidence.

Procedure:
1. Baseline the request with the owning identity and record status, semantic summary, and a stable fingerprint.
2. Repeat with a non-owner identity, an empty-account identity, and anonymous access.
3. Compare status, body semantics, field ownership markers, and state changes; do not rely on status code alone.
4. Rule out public content, intentional sharing, cached responses, and client-side hiding.
5. Record one minimal request/response pair per observed difference and state the limitation of what was tested.
