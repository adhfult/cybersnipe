# Authorized HackerOne automation project

Status: planning/reference only. The automation has not been built, configured, or verified. No target testing or submissions have been performed during setup.

## Intended architecture

Four isolated Hermes profiles: bounty-scout (public directory and official policy research only), bounty / bounty-researcher (authorized research), bounty-reviewer (independent verification), and bounty-submitter (final gate and official submission). Use a durable bug-bounty Kanban board, with parent/child links, idempotent handoffs, and bounded concurrent workers. The shared workspace defaults to `~/bounty-workspace` (configurable via `BOUNTY_WORKSPACE`).

Use exactly glm-5.3-flash via mistral-vibe if available; do not silently substitute. Researcher, reviewer, and submitter terminal commands must use Bubblewrap. Profile instructions and configuration must be applied by the owner. Do not change existing unrelated profiles, credentials, hooks, or files.

## Core safety requirements

- Only verified cash-paying programs and explicitly bounty-eligible assets. Fail closed on ambiguous, paused, non-paying, or excluded scope.
- Scouting must not contact target assets. No account creation, login assistance, CAPTCHA, verification codes, payment, or other human dependence during hunting and review. Submission-only human verification may be requested after all gates pass.
- No denial of service, authentication bypass, guessed credentials, unnecessary data access, destructive testing, or fabricated research, evidence, duplicate checks, or submissions.
- Scope guard must validate every active HTTP destination including redirects; source-only cases deny target HTTP. Obey published limits; absent a limit, at most one request per second per host with no bursts.
- A finding needs real evidence, reproducible impact, documented duplicate searches, and independent review. Submission requires fresh scope and program-state checks, duplicate prevention, exact-browser authentication verification, and explicit approval for any trial report. Never retry an ambiguous submission automatically.

## Required deliverables

PIPELINE.md; scripts/scope_guard.py; scripts/pipeline_guard.py; bounty_scout_tick.py; bounty_progress_watch.py; case directories; automated tests; profile skills bug-bounty-research-preflight and hackerone-submission-gate; four role instructions; a dedicated Kanban board; an hourly no-agent Scout job and five-minute no-agent watcher. The watcher must be silent on empty/no-finding events, report concise substantive events, and deduplicate submission-only human blockers by fingerprint.

Scout should enumerate accessible public HackerOne directory pages, record coverage and exclusions, compare qualifying finalists, and choose at most one program each run. Research should be hypothesis-led, preserve a ledger, try distinct autonomous approaches, and make a second pass after no finding. Zero findings is acceptable.

## Completion checks

Compile scripts and run full tests; demonstrate same-hour scheduler idempotency; run an inactive offline scope smoke test and synthetic Scout-to-Researcher-to-Reviewer handoffs; test browser navigation, forms, sessions, and local-only attachment upload; verify worker ownership and fresh heartbeats, board and cron state, and watcher delivery through the real cron path. No real target testing or submission during setup.

This file is a concise reference, not a complete copy of the original detailed request. Consult the original conversation for the full acceptance criteria before implementation.
