# Selecting a live-testing card from program_shortlist.json

Lessons from a tick that carded a live lane after two null ticks (2026-12-02T22, deriv).

## The selection chain that actually terminates

Work down the ranked `eligible` array and close each entry on ONE leg read from its own
policy text. A program is workable only when all four hold:

1. **Affirmative authorization sentence** exists verbatim (safe harbor / "authorised
   conduct" / CFAA). `active_testing_evidence` must quote it. Payout tables are NOT
   authorization; a policy that only lists prices and prohibitions cannot be carded as live
   (this closed portswigger, rank 2, despite it being the friendliest target technically).
2. **An exact bare host is named in the policy prose.** Wildcard-only scopes
   (`*.grammarly.com`) are unquotable under the no-wildcard origin rule; do not promote a
   wildcard into a host you guessed.
3. **The surface needs no account** for the lane you name. "use test accounts" is fine when
   it constrains only authenticated paths; "self sign up" plus `@wearehackerone.com` blocks
   authenticated paths entirely (this pipeline creates no accounts).
4. Cash with a stated ceiling.

Write each skip into `handoff.json.skipped[]` with the rank and the quoted leg. That is what
makes "took the highest rank I can work" auditable instead of a re-rank.

## The H1-username header is universal, not a skip criterion

Most paying programs require an identifying header on every request
(`X-HackerOne-Research: <h1 username>`, `X-H1-Username`, `X-Hackerone`). Grepping for it will
match half the shortlist, so it cannot discriminate between programs. This pipeline has no
HackerOne account: tell the researcher to send a stable identifier and record the deviation
in its handoff rather than claim a handle it does not own.

## Grant check is unrunnable in the scout sandbox

`scripts/active_testing_grant.py`, `/var/lib/hermes` and even `python3 -c` are absent or
refused in bwrap single-query mode (`/proc/self/mountinfo` shows only the case dir, toolchains,
shared home and `/run/scope-proxy`). `has_grant()` cannot be evaluated either way.

Substitute a STEP 0 arming probe as the first instruction of the card: one GET to
`https://<origin>/robots.txt`; a 403 whose body is the 61-byte
`denied by scope proxy: active HTTP testing is not authorized` means the case is unarmed, and
the researcher must stop, write the refusal verbatim and spend nothing. That converts a
potential four-hour burn into a one-minute honest report.

## Live lanes are not gated the way source lanes are

A card body that names hostnames was refused on a **source-only** lane (t_b6ca6e04, which
forced a compliant twin). The same shape on a **live** lane is accepted and dispatched
(t_2bfe2151). Decide the lane before writing the body; do not paste origins into a source-only
card.

## Prove the scout touched no target

Direct `CONNECT` to a program host through `/run/scope-proxy/proxy.sock` is denied, so the
scout cannot contact an asset even by accident. Run the probe once per tick
(`app.superhuman.com`, `3.basecamp.com`, `www.portswigger.net` were all refused) so
`target_host_requests: 0` in the handoff is measured, not asserted.

## Cheapest policy screen that works

Fetch `https://hackerone.com/<handle>?format=json` for every eligible handle once into a cache
dir, then compute flags in one pass: authorization sentence, identity-header requirement,
account requirement, named apex hosts (drop hackerone.com / wearehackerone.com / github.com),
automated-scan ban, resolved count. Print one table row per rank — the answer is visible in
the first ~20 rows. Structured scopes are NOT available (`policy_scopes` and the program page
are JS shells of 1.7-3.7 KB), so scope must be read from policy prose and the limitation
recorded.
