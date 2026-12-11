# Operator lane retirement: unauthenticated live probing (measured 2026-12-04)

On 2026-12-04 the operator profile `crew` began blocking every research card whose work is
unauthenticated live-surface probing, on the card's creation, before the researcher runs:

> BLOCKED: retired lane: unauthenticated live-surface probing with no active-testing grant and no
> authenticated session. 46 such runs produced zero findings. Re-scope this card to source review or
> close it.

Two blocks per card, then `block_loop_detected` and the card sits in `triage`. Measured sequence that tick:

- 12:23Z `anthropic` live card (t_14275738) ran normally: grant probe passed, 38 GET/HEAD requests, zero findings.
- 13:20Z `hyatt` live card (t_2d7407e4) blocked twice — despite hyatt's policy naming 17 in-scope hosts and
  carrying Safe Harbor. The block is not a policy verdict; it is a lane retirement.
- 14:41Z `udemy` live card (t_746b2733) blocked twice, same text.

## What to do in a tick while this holds

1. Check the two most recent research cards (`kanban_show` the previous scout task, then its
   `children`). If a live card from the last hour is blocked with that exact `crew` comment, treat live
   probing as retired for this tick as well — do not card it "because the policy allows it". A blocked
   card burns the selection and produces nothing.
2. Re-scope to source review. The contract allows `selected` with `active_testing_evidence: null`,
   `in_scope_assets` **absent** (not an empty list), and `scope.json` `allow_active_testing: false`.
3. Prefer the program whose policy names its source repositories as Product Assets *and* states that
   code-only reports are rated rather than rejected. On that tick the only one in the whole eligible
   array was `8x8-bounty`: "* Source Code: https://github.com/jitsi", "Open source repositories that
   support [Jitsi]", "Code-only vulnerabilities without proof of exploitation in production
   environments will typically be assessed at a lower severity level".
4. `source_repos` in `program_shortlist.json` is an extraction artefact, not an in-scope signal. Measured
   on 2026-12-04: enjin bars code analysis outright; databricks redirects MLflow/Redash upstream;
   toolsforhumanity bars source-only reports (and calls AI-assisted source reading its top false
   positive); plaid makes GitHub "accepted at Plaid's discretion but not guaranteed"; fetlife's
   android/ios repos sit in its OUT OF SCOPE list; basecamp makes non-listed repos ineligible;
   wordpress has 0 resolved reports. Read the sentence, never the row.

## Delivery when the researcher may not reach the repo

The scout can read `raw.githubusercontent.com`; transcribe the decisive files into `lead_settlement.md`
(§6 pattern: `file:line` header per span, bytes assembled by script from the downloaded file so nothing
is retyped). Pin form used: release tag → annotated tag object → `object.sha` commit, then
`raw.githubusercontent.com/<owner>/<repo>/<commit>/<path>`. Put the STEP 0 fetch URL in a card comment
and tell the researcher to work from the transcript if the proxy refuses it — a capability wall reported
is useful; a wall retried for an hour is not.
