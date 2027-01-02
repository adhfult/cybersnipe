---
name: high-risk-surfaces
description: Safe detection-only runbook for command injection, unsafe deserialization, sandbox escape, code runners, template engines, and file parsers; detects surfaces and recommends manual authorized validation.
---

# High-risk class detection only

CyberSnipe detects and classifies high-risk surfaces; it does not automate exploitation for command injection, unsafe deserialization, sandbox escape, and similar classes.

Detection:
- Identify command-like parameters, opaque round-tripped fields, code-runner features, template engines, and file parsers.
- Classify the trust boundary and likely impact.
- Recommend manual authorized validation using a benign canary or local fixture.
- Block promotion until program-approved proof exists.

Hard prohibitions:
- Never write output files to target web roots.
- Never use stolen credentials or real user sessions.
- Never access cloud metadata services (for example `169.254.169.254`) unless the program explicitly allows it and the proof is minimal.
- Do not generate exploit payloads that execute commands, read files, or contact metadata services.

Escalate to operator:
- Park the surface and recommended benign manual validation in the operator inbox. Keep evidence compact and redacted.
