---
id: web-auth-session-oauth
name: Authentication, session, and OAuth redirect check
category: Web/Authentication,Web/OAuth
description: Review session handling, token trust, and OAuth redirect validation using controlled test accounts.
---

Goal: verify authentication and redirect boundaries with test accounts and the application's declared client configuration.

Constraints:
- Only test redirect URIs and clients you are authorized to use; never target third-party clients.
- Use test accounts and low request volume; do not brute force credentials or tokens.
- Never paste real tokens or session cookies into notes or reports.
- Redirect or callback listeners must be owned by the operator.

Procedure:
1. Map login, callback, refresh, logout, and remember-me flows.
2. Compare redirect URI validation against exact allowlists: scheme, host, port, path, query, and duplicate parameters.
3. Inspect token handling indirectly (header/claim names, expiry behavior) without dumping raw values.
4. Test authorization differences using fresh tokens issued to test accounts rather than tampering with captured tokens.
5. Record redacted request/response pairs and a bounded impact statement.
