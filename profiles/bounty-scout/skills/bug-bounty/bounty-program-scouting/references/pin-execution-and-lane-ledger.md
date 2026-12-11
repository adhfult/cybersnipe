# Pin execution and lane ledger

## Read the exclusion list before you invest in a mechanism

A proven mechanism is worth zero if the class is excluded. Before spending a run on a crash/DoS/leak idea,
grep the policy for the class: WordPress core, for example, says verbatim "Brute force, denial of service
(DoS), memory exhaustion, phishing, text injection, or social engineering attacks are not in scope" — so the
whole `comment_parent` cycle path (`get_page_of_comment` recursing without a visited set) is unpayable no
matter how well it is demonstrated. Check the exclusion list first, then decide whether the mechanism matters.

## Settling a source lead by executing the pin's own bytes

When a researcher leaves a lead open because it "needs a runnable site", the constraint is often the
framework, not the function. Extract the function verbatim and stub only its dependencies:

1. `awk 'NR>=START && NR<=END' file.php > fn.php`, then `php -l fn.php`.
2. **Prefix `<?php`.** An extracted function body has no opening tag, so PHP *prints the source* and the
   function is never defined — the symptom is the whole function appearing in stdout followed by
   "Call to undefined function".
3. Stub `get_comment`, `get_option`, `wp_parse_args`, `apply_filters`, and any query class; keep the target
   function's bytes untouched.
4. **Match DB types.** `wpdb` returns numeric strings, and WordPress code compares with `!==`, e.g.
   `'0' !== $comment->comment_parent`. A fixture using int `0` makes a *top-level* comment recurse and the
   control case returns NULL. Cast fixture ids/parents to string and re-run.
5. **Always run a positive control** (well-formed input) and require it to terminate with a sensible value.
   That is what makes "the cycle is unbounded" evidence rather than a broken harness.
6. Cap depth for a clean trace (count frames in the stub, abort at 500, print first/last ids and the count of
   distinct ids), then re-run uncapped with `php -d memory_limit=64M` to capture the real fatal text.

## Confirm which tree you are reading

A raw ref can silently give you another tree. `comment.php` was byte-identical at `7.1.4` and the `7.1.5` pin
(`sha256` match) while the REST controller differed (2194 vs 2233 lines) — so a file that never appears in a
security release keeps old line numbers valid at the new pin, and you can say so. Verify with `version.php`
(`$wp_version = '7.1.4-src'` vs `'7.1.5-src'`) plus a line-count comparison of a file known to have changed.

## Lane ledger (as of 2026-11-28)

- **wordpress — CLOSED.** L8 killed (admin screen grants the same transition to the same actor). L9: REST
  `parent` is copied unvalidated and a cycle is unbounded, but memory exhaustion is policy-excluded; REST
  rejects `comment_type` changes, so no note→comment flip. Do not re-card without a new core security change.
- **8x8-bounty (Jitsi) — open, source-only, card `t_2a0046a4`.** Pin `81cc5227ae98b4087f997935bd91febdb5edabaa`
  (mediated-invite moderator gate, 2026-11-20; release 11509 of 2026-11-16 predates it). Code-only reports are
  "assessed at a lower severity level", and a submission needs a demo on meet.jit.si / 8x8.vc / a self-hosted
  deployment. No canonical `prosody/prosody` GitHub repo exists (404), so Prosody-core questions are
  unanswerable in-pipeline — declare them, never guess.
- **superhuman (rank 1, $100k)** — skip: scope is wildcard-only (`*.grammarly.com`, `*.coda.io`,
  `*.superhuman.com`) and the policy requires self-created test accounts.
- **toolsforhumanity / enjin / plaid / databricks / doppler / fetlife / crypto** — every source row fails its own
  policy text (source-review-only excluded; report upstream; repos "not guaranteed"; repo mention is only an
  exclusion note; mobile apps listed out of scope).
