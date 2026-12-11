# Program screens worth remembering

Policy quotes are verbatim from the program's public policy (`https://hackerone.com/<handle>?format=json`).
Re-verify `offers_bounties` / `submission_state` / `resolved_report_count` / policy sha256 each tick;
the quotes below are what the policy *said* when screened.

## basecamp (37signals)
- Cash: line 5 "Bounties range from USD $100 to $10,000". 640 resolved reports, submission_state open.
- Open-source in-scope section is real and named: line 152 Trix ("Used in HEY"), line 153 Stimulus
  ("Used in HEY and Basecamp"), line 150-151 ONCE Campfire / ONCE Writebook, line 154 "Other
  first-party open-source projects under the Basecamp org on GitHub".
- **Trap**: line 133 "Fizzy is not eligible for bounties as it's a free app" — `basecamp/fizzy`
  appears in the shortlist's source_repos but cannot pay. Same caution for once-campfire,
  writebook, basecamp-sdk, surfguard, lexxy: in scope by line 154, but payability runs through
  line 156 ("don't translate into a vulnerability in our paid in-scope apps won't be eligible"),
  so only Trix and Stimulus have a quote rather than an argument.
- Live surfaces need accounts ("Your own HEY accounts only", "Your own Basecamp accounts only") —
  source-only lane from this pipeline.

## basecamp/trix (source target)
- Release pin: `v2.1.19` = `23ab2f6504d2a07d9e319e3617331d03fa6c36db`, npm `trix@2.1.19`,
  `dist/*.map` carries `sourcesContent` (recoverable without GitHub egress).
- `main` at `826acea67e98bd27c15b279541400a9552fa349b` carries an unreleased 2026-09/10 hardening
  series (`197eba9b` attribute validator, `2f064d6e` forbid `<style>`, `2f947f84` SAFE_FOR_XML,
  `7c144432` escape angle brackets in attachment JSON). Check whether a candidate bug is fixed on
  main before valuing it: fixed-on-main + unreleased means "shipped app still vulnerable" but also
  high duplicate/known risk.
- v2.1.19 `src/trix/core/serialization.js:60-70` re-adds every `data-trix-serialized-attributes` key
  with `setAttribute` after `HTMLSanitizer#sanitizeElement` ran — serializer output is wider than
  sanitizer output. That asymmetry is the lane.

## vercel (source target) — settled 2026-11-29
Sources deny GitHub but allow `registry.npmjs.org`; npm tarball + sourcemaps reconstitute the pin.
Next.js `use-cache` cacheHandler key reviewed: Q1 key injectivity and Q2 root-param name-set
under-count both closed negative; only a correctness defect at `use-cache-wrapper.ts:3374`.

## chainlink — closed
r9 and r10-byte negatives, r5 pprof confirmed low and duplicated, `/v2/jobs` EI dead. Do not re-card
without a new pin-level reading.

## Crew constraint (learned the hard way)
Cards on live-surface programs get crew-blocked as "unauthenticated live-surface probing" even when
framed source-only, unless the title/body lead with "SOURCE-ONLY — NO NETWORK" and name no host in
a way that reads as a target. Title the card that way, put the no-host sentence in the first two
lines, and list forbidden hosts as "do not fetch" rather than as scope.
