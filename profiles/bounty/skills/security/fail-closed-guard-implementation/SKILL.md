---
name: fail-closed-guard-implementation
description: Review policy changes against the project safety requirements.
---

# Review policy changes against the project safety requirements

Follow PIPELINE.md and the repository safety rules. Stop when authorization,
scope, freshness, cash eligibility or isolation is missing or ambiguous.
Keep dispatch paused and use offline synthetic fixtures for validation.
Do not contact targets, bypass access controls, or store credentials in artifacts.

Require independent review and fresh, single-use owner approval bound to
the exact report and scope. Never submit autonomously or retry an ambiguous
submission. Leave personal history, program notes and operator settings out
of shared profiles.
