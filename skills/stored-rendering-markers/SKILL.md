---
name: stored-rendering-markers
description: Second-order stored rendering marker workflow for template injection, stored XSS, email template XSS, collaborative linkification, and promotion based on victim-reachable or privileged surfaces.
---

# Stored rendering marker workflow

Use for profile, display name, comment, leaderboard, ticket, filename, email template, chat linkifier, admin preview, export, PDF, and email render surfaces.

Safety and evidence:
- Use unique benign markers. Arithmetic markers (for example `{{7*7}}`) are enough for template evaluation; XSS markers must prove context without data theft or exfiltration.
- Render only in a tester-owned workspace or mailbox first. Do not target real users, real mailboxes, or admin production surfaces without explicit authorization.
- Inventory stored fields and their render surfaces before testing.
- Capture DOM context (attribute/text/script/comment/unsafe tag), sanitizer result, CSP, Trusted Types, and cleanup result.

Promotion:
- Promote only when the rendered marker is reachable by a victim or a privileged render surface (admin preview, email, export, PDF) with executable/unsafe context.
- Self-only reflection, escaped output, sanitizer neutralization, or markers stripped by the mail client are killed/downgraded false positives with reason.
- Never use payloads that steal cookies, tokens, or data.
