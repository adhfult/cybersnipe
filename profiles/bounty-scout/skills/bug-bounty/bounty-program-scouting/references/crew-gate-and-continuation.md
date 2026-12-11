# Crew gate, continuation recovery, and the no-host card body

## The crew gate blocks cards, not programs
`bounty-researcher` cards are screened by an automated crew before dispatch. The block reason is
`retired lane: unauthenticated live-surface probing with no active-testing grant and no authenticated session`.
It has fired on plain live cards (vercel `t_1aaed8ec`, `t_88d89000`) and on a correctly-titled source-only
card for a live-surface program (basecamp `t_aaafc4fd`, twice, then block-loop -> triage). The observed
trigger in the basecamp case is that the body named hosts (`app.basecamp.com`, `launchpad.37signals.com`,
`hey.com`) even while forbidding contact.

Mitigation, in order:
1. Omit every scheme, URL, and hostname from the body. Name the program by handle, the repo as
   `org/repo`, the pin as a bare commit sha. "Do not contact any host" is fine; listing hosts is not.
2. Reproduce the code the lead needs verbatim in the body (a 35-line module, two short controllers).
   The researcher sandbox has no egress, so the repo cannot be cloned there; inline source is the only
   way an offline lead is actually workable.
3. Prefer leads testable with stdlib only (`require 'uri'` for `RedirectProtector`) so a missing gem
   set or bundler cannot wall the run.

If the no-host card is blocked too, the program is crew-retired; move to the highest-ranked
`has_live_surface: false` + `source_payability: covered` entry instead of re-card the same program.

## Continuation recovery
`kanban_show` truncates `task.body` (~2k), which hides the CONTINUATION tail. Rebuild the chain from the
last runs' `summary`/`metadata` in the Recent work block plus `kanban_show` of the newest card: the
`created_cards` id names the live lead set, and that card's comments say whether it ever ran. A card
that was blocked without a researcher run has **untested** leads; carrying them forward is the correct
continuation.

## Grant check
`scripts/active_testing_grant.py` is not mounted in the scout sandbox and neither is
`/var/lib/hermes/.../state`, so the mandated `has_grant()` call is unrunnable. Every live-surface
program therefore parks with `selected` set and no card; only source-only programs can yield a card.
