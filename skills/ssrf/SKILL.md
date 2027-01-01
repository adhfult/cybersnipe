---
name: ssrf
description: Server-side request forgery testing checklist emphasizing scoped, non-destructive callback evidence.
---

# SSRF testing

Scope and safety first:
- Only test assets listed in the authorized scope, and only with allowed callback/collaborator infrastructure.
- Do not scan internal networks, pivot into third-party systems, or access cloud metadata unless the program explicitly permits it.
- Prefer a benign callback you control; stop at proof of request receipt and never exfiltrate data.
- Keep payloads minimal and avoid stress or amplification.

Checklist:
1. Identify URL-accepting and fetch features: webhooks, image/PDF/export importers, link previews, URL shorteners, proxies, RSS/feeds, avatars, integrations, and admin diagnostics.
2. Test URL parsing and validation bypasses: redirects, DNS rebinding, alternate IP encodings (decimal/hex/octal), IPv6-mapped addresses, URL userinfo tricks, and scheme handling (file, gopher, dict, ftp, jar).
3. Test parameter placement: query, JSON body, headers (Host, X-Forwarded-For, Referer), multipart fields, GraphQL inputs, and nested redirect chains.
4. Look for partial response reflection, timing differences, error messages, and blind callback confirmation.
5. Check whether the server strips credentials, restricts ports, and enforces allowlists after DNS resolution.
6. Rule out false positives: confirm the request originated from the target server, not your browser or a proxy.

Evidence expectations:
- Callback logs showing timestamp, source, method, and path (redact secret callback IDs if required).
- Minimal request that triggers the fetch and any sanitized response/timing proof.
- Impact statement (blind vs response-bearing, reachable internal surface) without dumping internal data.
- Scope reference, review timestamp, and safe reproduction steps.
