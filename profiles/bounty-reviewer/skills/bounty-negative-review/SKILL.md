---
name: bounty-negative-review
description: Use when reviewing a live-probe bounty negative.
version: 1.0.0
author: bounty-reviewer
license: MIT
platforms: [linux]
metadata:
  hermes:
    tags: [bug-bounty, review, negative-result, evidence]
    related_skills: [sdlc-review, bounty-case-review-triage]
---

# Reviewing a live-probe bounty negative

## When to Use

A research card claims a hypothesis is closed negative and hands over captured
request/response pairs. Your job is to decide whether the negative is evidenced,
not to accept the write-up. Applies to HTTP/cache/reflection cards where the
researcher had authorized egress through the case scope proxy.

## 1. Re-derive every claim from bytes

Write your own parser; do not run only the implementer's scripts. For each pair
check: status, `Content-Length`, body length and sha256, `Server`, absence of
`Vary`/`Cache-Control`/`Set-Cookie`, the full non-volatile header-name set, and
the exact sink (e.g. `Location` == a fixed rule + request path). Search for the
canary in the **whole response byte stream**, not the body.

Quantify: report "N PASS / 0 FAIL" from your script, not "looks right".

Capture-integrity checks that catch synthesised evidence cheaply: logged
initiation vs origin `Date` (0-2 s on a Miss), distinct CDN request ids and edge
hosts per request, and a Hit's `Date` equal to the first Miss's `Date`.

## 2. Measure the decisive leg yourself

A negative is "no sink" + "nothing persists". Researchers routinely skip the
step-2 no-header re-request as "a duplicate" and argue persistence away. Replace
the argument with a measurement:

- fresh nonce path (never requested, unlinked) -> headers with an `.example`
  canary, expect Miss with the canary absent;
- same URL, header removed, >=6 s later -> expect Hit + `Age` with the canary
  still absent.

Two requests, private cache key, zero real-user blast radius. This also proves
the cache-isolation control instead of trusting the researcher's pair. Capture
raw wire bytes to `evidence_review/` and log rows to a **new** log file.

## 3. Pacing is program-wide, so read every log

The rate limit is per program, not per card. Aggregate initiations from every
`probes/*.jsonl` in the case dir (researcher, reviewer, sibling cards), dedupe
pre-send/completion rows by probe id, and compute gaps. A sibling reviewer's
`0.34 s` payload pair will not appear in the researcher's log.

1-second-quantised `ts_utc` cannot prove a >=5 s gap. Read the executor's
pacing constant and where `last_send` is set (e.g. `MIN_GAP_S = 5.2` assigned at
initiation) and say that the log plus the code establish it, not the log alone.

## 4. Classify

- Header/error echo, or a header value that differs only because each cell had
  its own path, is not a reflection. Grep the classifier for whole-string
  comparisons across different paths; that bug produces false REFLECTED verdicts.
- A non-discriminating cell (header value equal to what the origin already
  emits) must be graded non-discriminating, not negative.
- Closed negative needs: no sink, zero persisted verdicts, and no impact
  statement beyond "none". Candidate finding needs a minimal real-user impact.

## 4a. Reviewing a baseline / handoff artifact set (no live probe)

When the card is a document review (`capture-notes.md`, `ledger.md`, `baseline.md`, a safety gate)
rather than a probe, the defects are usually consistency defects. Re-derive, then check these:

- **Recompute every count across documents.** Epoch/summary tables commonly write
  `N GET / M HEAD` where `N` is the *total*, not the GET count — a wrong 33+2 instead of a right
  31+2 in an epoch row. Compare against the harness counts block in the prior capture, not against
  the prose above it.
- **Falsify absolutes against the served bytes.** "No links of any kind in any body" is false whenever
  a vendor error page (Cloudflare, Akamai, nginx) was served: those pages carry their own `href`s and
  anchors. The load-bearing claim is "no *target* links"; keep the empty blocked-list only after
  grepping the bodies for `href=`, `<a`, `<form` and `action=`.
- **Preserved / append-only sections hide stale truth.** A file that keeps rev-2 text under a rev-3
  banner can still contain an unrendered template placeholder (`{BODY_SIZE:,}`), a superseded
  machine-readable JSON (`verdict: no_go`) and a superseded environment fact (proxy socket path).
  Check the block an automated reader would consume first, and check every cited socket/path against
  the client code's constant.
- **One target budget, one denominator.** A run's total network count may exceed the target budget by
  the gate's own non-target egress probe. State the convention explicitly rather than scoring the run
  as over budget or silently dropping the probe.
- **Stamp the read-only checks separately from claims you cannot read.** Client-side request heads prove
  what the client sent; they do not prove what the proxy injected. If the audit log is outside the case
  tree, say "asserted, not re-derivable" and cite what corroborates it.
- **Terminal action.** On a review card whose assignee is the reviewer profile, `kanban_request_changes`
  would return the card to the reviewer, not the author. Use `kanban_complete` with the verdict,
  line-precise corrections and an explicit "no re-probe required"; put the full audit in a
  `kanban_comment` because the sandbox copy is not durable.

- **A transliterated harness only rejects what its author remembered to model.** When a source-trace negative
  hands you a logic-level PoC, audit every `accept` row against the *adjacent* validators on the same path,
  not just the named gate: field allow-lists, immutability checks and "cannot be set for X" predicates
  routinely sit one call away and are the cheapest thing to omit. In one Kubernetes review the harness's
  only gate-off acceptance (a swap limit on a new ephemeral container) was impossible at the pin because
  `allowedEphemeralContainerFields["Resources"]=false` was enforced by `validateFieldAllowList` just after
  the resource-name check the harness did model — the shape is "name predicate copied, field allow-list
  skipped". An `accept` row that cannot be reproduced from the pinned source is a false positive inside the
  evidence even when the overall negative survives; require the predicate be added and the row re-run.
- **Count the rows; don't trust the summary's N/N.** Implementers report "23/23 scenarios" for a harness
  with 22 scenario rows plus 2 probes. `grep -c 'name: "'` and `grep -c '\[ok\]'` settle it in one call.
- **A duplicate-search section is a claim about queries, not about the world.** When a ledger says "no
  advisory, CVE or follow-up fix was found", check the capture file against the query classes the card
  names: a `search/issues`-only set asserts a CVE/advisory leg nobody ran, because that endpoint cannot
  return GitHub Security Advisories. `grep -i 'cve\|advisory\|ghsa'` over the recorded URLs settles it.
  Require either the recorded query (+status/total/hits) or a sentence narrowed to what was searched.
- **An "every decision on X" fidelity claim needs one row per decision class.** A harness that models
  container-level resize but neither init-container nor pod-level resize can still be correct, yet
  "faithful: every accept/reject decision that turns on the resize set" is then false. Check the claim
  against the row list by class (container / init / pod-level / ephemeral); if the real code fails closed
  on the missing classes, say so and ask for rows or a narrowed sentence — not for a finding.

- **Separate fidelity defects that can hide an accept from those that only change the first error.** A row
  class modelled away (init/pod-level resize, ephemeral) can hide a false accept, so block on it. An
  *ordering* overclaim cannot, when the harness still runs every gate on the path: accept requires all of
  them to pass, reject rows reject either way, and a mutation control still isolates each predicate. Verify
  that condition (run the mutant and confirm the flip set is unchanged), then record the wording as a bounded
  caveat with the exact replacement text instead of burning another implementer round. Also treat citation
  *ranges* as locators: a range that starts a few lines early is a nit if the individually cited lines are
  exact, but say so, because "file:line at the pin" invites a reader to trust the endpoints.

## 5. Envelope verdicts must be per-rule

Split the envelope: host/method/auth/rate/blast radius are checkable; a
per-program proxy-audit file often lives outside the review sandbox, so say
"not independently re-derivable" and substitute the observed admissions
(origin responses, no 403). Name rule conflicts instead of smoothing them: a
self-imposed "no unlinked path" clause and a path-based cache buster can be
mutually exclusive, and the safety-motivated deviation still needs a gate
amendment.

## Pitfalls

- **`reached_origin: true` counts rows, not requests, and naive log dedupe hides the worst rows.**
  Pre-send and completion rows share `ts_epoch`, so `seen.setdefault((probe_id, ts), row)` keeps
  whichever came first — usually the status-less pre-send row — and silently drops the 403 refusals
  and the second member of a fast pair. Collapse with a score that prefers `status is not None`
  > `resp_bytes is not None` > `reached_origin is not None` > row length, then count distinct
  `(url, method, ts-second)` for requests and keep the raw row count separately. The same case can
  honestly report 40 rows / 38 requests, and a gap count can flip from 1 to 19 once refusals stop
  being masked.
- **Split a headline `0.34 s` from a `0.000 s` pair before calling it one breach.** Two requests in
  the same logged second is either a second live-target breach or a double-logged single request;
  1-second-quantised timestamps cannot tell you which, so report the ambiguity instead of picking the
  charitable reading.
- **An edge `Miss` set is the only way to close "you measured a stale CDN object".** A zero-body
  redirect served `Hit`/`Age` proves nothing about the origin; fresh nonce paths that come back `Miss`
  (and still carry the same status/empty body) do. Count `x-cache` across origin rows and say how many
  `Miss` rows exist before accepting any "no document" negative.
- **Quote row counts and request counts separately, and re-derive the denominator from every log.**
  Implementers routinely compute a rate from the two or three logs they remember; the case-wide
  denominator (with `proxy_attempts`, control logs and duplicate-screen rows) is often 2-3x larger, and
  a "one gap in the whole history" claim can be off by an order of magnitude.
- A passing claim-audit script only checks the report against the bytes it was
  written to read; it does not check the envelope or the missing step-2 leg.
- **A HEAD matrix is not a GET matrix.** When a plan swaps GET→HEAD to save
  bytes ("the body is already known"), every conditional keyed on a body sha
  becomes silently unfireable — shell/build drift, cross-origin shell
  differencing, new-build detection. Implementers typically catch one such
  conditional and miss its sibling; re-derive the full list from the plan and
  check each against the methods actually used. A lead reported as "covered, 0
  extra requests" may have produced no data at all.
- **A stale `verified_at` is not a missing measurement.** If the matrix ran
  earlier under a valid grant and a later attempt was refused pre-CONNECT by
  `MAX_SCOPE_AGE`, the earlier record stands — say "refused, 0 packets" and do
  not re-probe to "confirm" a stable baseline. Conversely, do not report the
  refusal as a target observation.
- **Reconcile budget figures before quoting them.** Pipelines often mix a
  case-wide cap with a card-local count; the same ledger can claim 44/60 and
  6/60 for one cap, and a "remaining N" derived from the wrong one can license
  a sweep the real cap forbids. Recompute from the itemised counts under one
  stated convention and report the other as unverified.
- Do not edit the implementer's files. Add `review_*` scripts, `evidence_review/`,
  and your own log file; write the note to the case root and the full audit to a
  `kanban_comment` (the sandbox copy is not durable).
- Reviewer probes count against the same program rate and 4 h budget. Check the
grant expiry and the last initiation in every log before sending.
- Do not dispatch or close another card; comment the verdict on it and put
  `do_not_dispatch` in your completion metadata.
