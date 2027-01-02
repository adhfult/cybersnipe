---
id: web-input-injection
name: Web input-handling and injection check
category: Web/Input,Web/Injection
description: Screen input-handling surfaces for injection semantics using low-impact differential probes.
---

Goal: find evidence of unsafe input handling (query construction, command/template evaluation, expression evaluation, or path handling) without causing service disruption.

Constraints:
- Use read-only or benign no-op probes inside the authorized scope and method allowance.
- Do not use destructive payloads, data exfiltration, or reverse shells as proof.
- Stop if the target responds with errors indicating an excluded path or service instability.
- Redact secrets and internal paths from captured responses.

Procedure:
1. Identify parameters, headers, JSON fields, and path segments reflected or consumed by the server.
2. Capture a baseline response fingerprint and status.
3. Apply one minimal differential probe per surface at a time (quoting, boolean toggle, benign expression marker).
4. Confirm the effect reproduces without changing state and rule out WAF generic error pages.
5. Record the request, redacted response excerpt, and why the observation is or is not reportable.
