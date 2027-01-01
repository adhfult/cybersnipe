---
name: xss
description: Reflected, stored, and DOM XSS testing checklist with benign payloads and clear evidence.
---

# XSS testing

Scope and safety first:
- Test only in-scope applications and use accounts you own.
- Do not attack real users, steal sessions, inject into shared production content, or use destructive payloads.
- Use a unique benign canary marker per test and clean up stored data you create.
- Do not bypass CSP just to escalate beyond the authorized proof.

Checklist:
1. Map input reflection and sink contexts: HTML body, attributes, URLs, JavaScript strings, CSS, template expressions, and JSON embedded in pages.
2. Test reflected, stored (profile, comments, support tickets, filenames, imports), and DOM sources/sinks (location, postMessage, eval, innerHTML, document.write).
3. Check encoding and filter behavior across contexts; test double encoding, Unicode normalization, mutation XSS, and sanitizer bypasses (attribute, tag, protocol).
4. Verify execution with a benign payload such as a marker that calls a harmless alert/console log; capture context and browser details.
5. Review CSP, Trusted Types, HttpOnly/SameSite cookies, and output encoding for impact assessment.
6. Rule out self-XSS, non-executable reflections, and input blocked by server-side sanitization.

Evidence expectations:
- Exact request/URL or stored field, payload, and step-by-step reproduction.
- Screenshot or DOM/console capture proving execution in the target origin, with timestamp and browser.
- Context analysis showing which characters/sinks are reachable and CSP effects.
- Impact statement and scope reference; never include real cookies or victim session data.
