---
name: cors-proof
description: CORS actual-response proof runbook separating preflight from actual responses and promoting only browser-readable authenticated leaks or proven cross-user cache leaks.
---

# CORS actual-response proof

The scanner CORS check is only a first signal. Prove browser-readable impact.

Steps:
1. Separate the preflight (`OPTIONS`) result from the actual response result.
2. Test the approved origin, an unapproved origin, `null` origin only where relevant (for example dev/native or credentialless), and no `Origin`.
3. Record `Access-Control-Allow-Origin`, `Access-Control-Allow-Credentials`, `Vary`, `Cache-Control`, and whether authenticated/sensitive field names are present. Summarize fields; do not store raw bodies or tokens.
4. Check cache behavior for authenticated responses (cacheable + sensitive fields + missing/unsafe `Vary` or reflected origin) as a possible cross-user leak.

Promotion:
- Promote only when an unapproved origin can read an authenticated response under browser rules (specific/unapproved or wildcard? wildcard never carries credentials), or cache behavior proves a cross-user leak with sensitive data.
- Downgrade wildcard public APIs and reflected origin without credentials to notes unless sensitive data is proven. Record a killed-false-positive reason for those cases.
- Never treat a permissive header on a public endpoint as a vulnerability without sensitive-data proof.

Stop / abort conditions:
- Request leaves scope, credentials/tokens appear in output, rate limits are hit, or the response contains third-party user data.
