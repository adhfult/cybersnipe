---
name: auth-chain
description: Multi-step authentication, session, and OAuth/OIDC chain runbook with isolated identity jars, state/nonce/PKCE checks, replay tests, and redacted evidence.
---

# Authentication and session chains

Companion to `auth-oauth`. Use when authentication spans multiple requests, parties, redirects, or session states. Test the whole chain, not isolated endpoints.

Scope and safety first:
- Confirm fresh authorized scope and an active grant; test only accounts, clients, and redirect URIs you own or the program provides for testing.
- Keep one isolated session jar/context per identity (cookies, localStorage/sessionStorage, token cache, headers). Never copy a live user's session or reuse jars across identities.
- Never brute-force credentials, trigger account lockouts, bypass MFA/CAPTCHA/anti-abuse walls, or hijack live sessions. Stop at any login/2FA/CAPTCHA wall and record the structured blocker.
- Redact codes, tokens, cookies, session IDs, state/nonce/verifier values, private keys, and signatures before storing or reporting; keep only fingerprint or prefix metadata.
- Fail closed on ambiguous scope or redirects outside scope; every redirect hop must be authorized.

Map the chain:
1. Pre-auth: signup/invite, email verification, password recovery, account linking.
2. Auth: password/SSO/OIDC/OAuth, consent, MFA/step-up, device/remember-me.
3. Session: cookie issuance, rotation, domain/path/scope, expiry, concurrent sessions.
4. Post-auth: refresh, logout, revocation, re-auth for sensitive actions, role/tenant claim changes.

Record accounts/roles, client IDs, redirect URIs, expected session artifacts, and stop conditions first.

Checklist:
1. Isolated identity jars: create per-identity cookie jars and storage contexts in ephemeral private storage, and tag requests by identity. Capture only cookie names/attributes/expiry/scope and token metadata (issuer, audience, scopes, expiry) with values redacted.
2. Authorization request: validate exact `redirect_uri` matching (path/query/fragment tricks, trailing slash, encoded characters, lookalike hosts, wildcard/subdomain, open redirect, path traversal) and response type/mode. Verify `state` is high-entropy, session-bound, and single-use; `nonce` is bound to the ID token; PKCE uses `S256`, rejects `plain` or downgrade, and binds the verifier to the original client/request.
3. Scope and consent: test scope elevation, consent reuse/mix-up, unrequested scopes, client confusion, multi-tenant or issuer mix-up, and cross-client code redemption. Confirm the server validates client authentication, redirect URI, and issuer/audience server-side.
4. Callback and token handling: inspect code/token placement (query, fragment, form_post), Referer/history/log leaks, error/cancel handling, login CSRF, and redirect chains. Verify the app rejects unsolicited callbacks and redirects outside authorized scope. Never follow unapproved redirect hops.
5. Session lifecycle: test fixation (session ID before/after login), rotation on login, privilege change, password reset, and MFA; cookie flags (`HttpOnly`, `Secure`, `SameSite`, `Domain`, `Path`), idle/absolute expiry, concurrent session behavior, and logout invalidation of server sessions and refresh tokens.
6. Token lifecycle and replay: authorization codes, state, nonce, PKCE verifiers, reset/verification/MFA tokens, remember-me cookies, access/refresh tokens. Replay immediately, after use, after expiry, and after logout/revocation; check one-time consumption and rotation/reuse detection. Refer to `auth-oauth` for baseline JWT alg/claim checks without unsafe brute force.
7. Account chains: email change, password reset, social linking/unlinking, invite acceptance, MFA enrollment/reset, and role/tenant claim changes. Run out-of-order, skipped-verification, stale-token, and cross-identity variants using only owned test accounts; verify each step re-checks identity and authorization.
8. Verify server-side state: confirm logout/revocation invalidates old cookies/tokens at the server, not just in the client. Confirm sensitive actions require fresh re-authentication where expected.

Evidence expectations:
- Sanitized chain trace: ordered requests/states, in-scope redirect chain, callback outcome, and replay results with timestamps.
- Per-identity session/jar summary (names, flags, scope, expiry only) and server-side before/after invalidation proof.
- Exact setup, accounts/roles, clients and redirect URIs used, replay window, impact statement, and scope reference.
- Never include working credentials, codes, cookies, session IDs, tokens, private keys, or raw signatures.

Stop / abort conditions:
- Scope or grant is missing, stale, or ambiguous, or a redirect target leaves authorized scope.
- Real user credentials/tokens/sessions or third-party data appear; stop and notify privately.
- A test would lock out accounts, bypass MFA/CAPTCHA/anti-bot, impersonate a real user, or alter production identity settings.
- A human-action wall, CAPTCHA, or 2FA challenge appears: halt with `submission_only_human_action` and never bypass it.
- Target pressure (429/5xx), unexpected account state, or uncertainty about revocation or cleanup.

Escalate to operator:
- Park unclear scope, the need for program-provided test clients or accounts, credential/token exposure, or sensitive identity impact in the operator inbox.
- Request owner review before reporting; never submit autonomously. Rotate exposed secrets at the issuer, preserve private logs, and never paste secrets into incident notes or tickets.
