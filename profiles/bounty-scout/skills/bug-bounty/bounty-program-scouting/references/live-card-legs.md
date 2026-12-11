# The four legs a live card needs, and how to measure them cheaply

A selection is not a ranking decision. Every live card needs four independent legs to hold, and
in practice they almost never all hold. Screen them explicitly and record which one failed, so
the next run does not re-derive it.

| leg | what it means | how to measure |
|---|---|---|
| A cash | policy pays, not just the `offers_bounties` flag | quote a payout/reward sentence; cross-check `resolved_report_count` |
| B origin | an exact host is named in **readable prose** | regex `https?://host` over `policy`, subtract third-party links |
| C autonomy | no account, credential request, or owner help needed | scan prose for sign-up / trial portal / request-credential / "your own account" |
| D grant | an active-testing grant exists for that origin | `scripts/active_testing_grant.has_grant()` — see the caveat below |

## Structured scope is not readable. Only prose counts.

`https://hackerone.com/<handle>/policy_scopes` answers **200** but is a ~1.8 KB JS shell with no
scope data; `/<handle>/scopes` answers **302**. Verify by byte count before believing a 200.
Consequence: every program that writes "In scope assets are listed at .../policy_scopes" fails leg
B no matter how large its payout. The programs that DO name hosts in prose are usually small,
account-gated, or have no authorization sentence. Expect B and C to be mutually exclusive at the
top of any ranking.

## Leg ordering that actually discriminates: D (permission) before price

A price list is not a permission slip. PortSwigger (rank 2, $15,000 critical stated) names an exact
host and a full severity table but contains **zero** authorization or safe-harbor sentences — only a
"strictly forbidden" list. Without a sentence you can quote, `active_testing_evidence` is empty and
the program is unworkable no matter what it pays. Screen in the order A cash -> D authorizing
sentence -> B exact prose host -> C autonomy, and read the D hit before the price.

Likewise, ``"test only on accounts you own"`` is a *constraint*, not necessarily an account
requirement (Snapchat has it plus a real CFAA safe harbor), so do not reject on the C regex alone —
but Snapchat still fails B: "in-Scope ... defined in the 'Scope' tab in the HackerOne portal" gives
no exact host in prose. Wildcard-only scope (`*.grammarly.com`, `*.coda.io`) is a B failure even
when the program is huge; never convert a wildcard into an origin.

## What worked: a full mechanical pass beats a curated shortlist

One fetch per eligible program at ~0.55 s (153 policies, ~2 min, zero failures) then a leg score
per row turns "I couldn't find one" into a table of "this rank failed this leg, here is the quote".
Keep the cached JSON (`policies/<handle>.json`) in the case dir: the same tick can then quote
policy lines verbatim without re-fetching, and the next run can diff `last_policy_change_at`.

## When the top ranks all fail, the pick is the highest one that names a testable host

Airtable (rank 4) won on a single sentence — "Only perform testing against our web staging
environment at staging.airtable.com" — even though its policy prose carries no dollar figure at all
(the shortlist's `max_payout` came from elsewhere). An exact authorized host plus a real payment
record beats a bigger number with no permission and no readable scope.

## Leg D is unrunnable in the scout sandbox — and the source-only fallback is now dead too

There is no `scripts/` directory, no `/var` mount, and no `active_testing_grant` module anywhere
reachable; `python3 -c` is refused by single-query mode as a dangerous inline script (`-c`/`-e` are
blocked outright — put the code in a named `.py` and run that). So the check is *unrunnable*, not
False. Do not fake it.

State as of 2026-11-23: route (b) — "take a source-only program" — **no longer works**. The
researcher sandbox 403s `raw.githubusercontent.com`, `api.github.com`, `github.com` and
`codeload.github.com` (probed by card `t_758907b7`), so a source-only card blocks after doing
work with no path to a pin (`t_f6b716e1` vercel and `t_758907b7` phabricator both died this way).
Parking every live program and every source program leaves nothing.

So the working route is: **select the live program, declare exact `in_scope_assets` +
`active_testing_evidence` in `handoff.json`, and record the grant check as UNRUNNABLE (not False)**,
with the card telling the researcher that its own `researcher-scope.json` is the only authority —
probe only if `allow_active_testing: true` and the origin is listed, otherwise block capability
naming the origin. Precedent that the host provisions that file from the handoff: card
`t_350ec1fe` (priceline) had `allow_active_testing: true`, `in_scope: ["www.priceline.com"]`
written before its first probe. A researcher that 403s then reports an actionable wall; a withheld
card produces nothing at all.

## A restated CONTINUATION block is not evidence of open leads

The generator restates the previous card's leads verbatim every tick, including leads that a
finished research card already closed. Before carrying them, open the research card the leads came
from and read its verdict. A block of lines like "4 commands accepted", "attacker envelopes dropped
at postis.js:58", "msgCount=0", "hasTarget=false" is a **negative-control record** — it is the
falsification, not a set of open vectors. In the 8x8/jitsi-meet case the same S1-S8 block was
carried for five ticks after `t_521495e6` had closed it with zero findings, and two ticks burned a
selection re-selecting the settled program before the closure was written to `lead_settlement.md`.
Write the closure to `lead_settlement.md` yourself, with the pin, the verdict and the reason each
line looks open, then move to a new program in the same run.

## Confirm the live route is still live before trusting precedent

The route above depends on the researcher's proxy opening the target's own host. That is
program-specific: `t_a1d77dc5` (udemy, `www.udemy.com`) ran 16 GETs inside a real grant, while the
source-only lane was simultaneously 403ing GitHub for every card. Read the most recent research
task's compliance block before assuming either lane works today.

## `scope_client.get()` vs `fetch()`: CONNECT is refused

The scout proxy is in **directory mode**. `scope_client.fetch()`/`connect_tunnel()` send `CONNECT`
and every call dies with `Denied: scope proxy denied hackerone.com:443` — even for an allowed host.
Use `scope_client.get(url)` (absolute-URI GET). This costs a whole screening pass if you get it
wrong.

## Bulk screening is cheap — do the whole list, not a sample

All 153 eligible policies fetch in about three minutes (~0.6 s spacing, zero failures) via
`scope_client.get()`. Cache under `policies/<handle>.json`, then screen mechanically for A/B/C and
walk the shortlist's **own rank order** to find the highest-ranked program that clears them. This
turns "I couldn't find one" into "these ranks failed and here is the leg each failed", which is a
handoff the operator can act on.

## Source-only picks: prefer a fresh release and diff it

Reading stable, well-audited code confirms nothing (25 falsified hypotheses in 15 runs). A release
published days ago is the least-reviewed code in the repo: pin the newest stable tag, then use
`api.github.com/repos/<o>/<r>/compare/<prev>...<new>` to get the changed-file list with churn, and
point the researcher at the highest-churn files on trust boundaries. Verify the tree is readable at
the tag with `git/trees/<tag>?recursive=1` and check `truncated: false`.

## Build-check before pinning a compiled target

`proxy.golang.org` is refused by the sandbox proxy, so `go mod download` cannot work for a large Go
monorepo; npm/registry hosts are refused likewise. Check with one fetch before committing the
researcher to a language. Available: `go1.24.5` (`/sandbox/toolchains/bin/go`), `gcc`, `make`,
`git`; `GOMODCACHE` is empty. A stdlib-only extraction harness is the workable route — and the card
must say so, or the researcher discovers it at minute 40.

## Programs whose prose refuses code-level findings (skip for source-only)

Enjin: "We will not accept any reports revolving around code analysis" + production demonstration
required. Databricks: open-source MLflow/Redash findings are redirected upstream. Cite the sentence
when skipping, so the skip is evidence rather than taste.
