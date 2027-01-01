---
name: auth-oauth
description: Authentication, OAuth/OIDC, session, and JWT review checklist with safe evidence practices.
---

# Auth / OAuth / JWT testing

Scope and safety first:
- Stay inside the authorized program scope and account boundaries.
- Use test accounts and test clients you own. Do not brute-force real accounts, cause lockouts, or hijack live sessions.
- Never print, store, or report real bearer tokens, cookies, or private keys; immediately redact them.
- Stop and report privately if you encounter real credentials or third-party data.

Checklist:
1. OAuth/OIDC flows: validate redirect_uri matching (open redirect, path tricks, wildcard), state/CSRF, PKCE downgrade, mix-up, implicit/hybrid flows, and token leakage via Referer/history/logs.
2. Tokens: inspect JWT header and claims; test alg confusion/none where relevant, signature validation, iss/aud/exp/nbf, kid/jku/x5u injection, and token lifetime/revocation.
3. Sessions: cookie flags (HttpOnly, Secure, SameSite), fixation, rotation after login/logout, cross-subdomain scope, and session expiry.
4. Account flows: signup duplicate/race, email verification, password reset token strength and reuse, MFA bypass, social linking/unlinking, and impersonation paths.
5. Authorization checks: compare role and tenant boundaries after login; verify every API route enforces identity and tenant, not just UI visibility.
6. Logout: confirm server-side invalidation of sessions, refresh tokens, and API keys.

Evidence expectations:
- Sanitized flow trace (authorize -> callback -> token use) with redacted codes/tokens.
- Decoded JWT header/claims (redact signatures and sensitive values) and server-side response differences.
- Exact setup, accounts/roles used, timestamp, impact, and reproduction steps.
- Do not include working credentials, cookies, session IDs, or tokens in any note or report.
