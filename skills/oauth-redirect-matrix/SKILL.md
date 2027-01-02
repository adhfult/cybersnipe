---
name: oauth-redirect-matrix
description: OAuth/OIDC redirect_uri parser matrix runbook covering exact match, path/query/fragment tricks, duplicate parameters, userinfo confusion, trimming differences, and code/token delivery proof.
---

# OAuth redirect parser matrix

Test redirect parsing in fixtures first, then only within fresh authorized scope and an owner-approved grant. Never follow unapproved redirect hops or collect real user codes.

Matrix:
- Approved redirect exactly.
- Approved host with extra path.
- Approved host with traversal-like path segment.
- Approved host with added query or fragment.
- Duplicate `redirect_uri` parameter: first approved/second external, and reverse order.
- Userinfo confusion where one parser treats the approved host as userinfo.
- Whitespace/control-character trimming differences.
- Localhost redirect only for tester-owned native/dev clients.

Promotion rule:
- Reportable only when an authorization code or token would be delivered to an unapproved origin, or an open redirect chain reaches an unapproved origin with code/token present.
- Error pages and consent pages are NOT proof; plain external redirect without code/token is a note at most.
- Redact `code`, `token`, `state`, `nonce`, `verifier`, and session values before storage.

Stop / abort conditions:
- Real user code/token appears, redirect chain leaves scope, parser behavior cannot be confirmed in fixtures, or grant/scope is missing/stale.
