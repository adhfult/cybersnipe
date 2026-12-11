# Stale-gate walls, per-origin verification, and invariant replay

Lessons from a live-sandbox run (six hosted origins, anonymous GET/HEAD) where the first two
sends were refused by the scope proxy and the run was still reportable.

## 1. A refusal is a datum, not a verdict — classify it before writing anything

Three refusals look identical in a log and mean opposite things:

| body | meaning | action |
|---|---|---|
| `denied by scope proxy: destination not in scope: <host>` | host is outside the grant | capability result; do not retry, do not re-stamp |
| `denied by scope proxy: active HTTP testing is not authorized` | grant exists but testing is off | capability result; needs a human |
| `denied by scope proxy: scope verification is stale (age A > 1 day)` | grant is right, its verification aged out | **re-probe before concluding** |

For the third kind, `verified_at = request_time - A`, so the expiry is pure arithmetic and can be
quoted to the operator. Never re-stamp the scope file yourself.

## 2. Verification is per-origin, so a wall on one host says nothing about the others

In the observed case `oauth-sandbox` and `api-sandbox` shared one aged `verified_at` while the other
four origins answered normally in the same second. Two consequences:

- **Map the origins first** with one root GET each, before planning hypotheses. A five-request map
  costs 25 s and decides which hypotheses are even executable.
- **Re-probe a wall once, later, before declaring the hypothesis unreachable.** In the observed run
  the host refreshed verification within ~2 minutes of the first refusal, entirely on its own. A
  zero-findings ledger written at 07:29 would have reported two *capability walls* as if they were
  two *refutations* — the single most damaging error available in this workflow.

## 3. Assert invariants in the replay harness, never raw body hashes

Modern front-end origins inject a per-request trace id (sentry-trace meta, `x-request-id`), an
asset build id, and a feature-flag revision. Byte-identical responses do not exist, so a hash
equality harness fails every run for reasons that mean nothing and trains you to ignore it.

Encode the claim instead, one invariant per row:

- `html-shell-no-data` — 200 + HTML + **no `Location` header** + visible text under a few hundred chars
- `html-escaped-param` — payload appears as `\u003c…\u003e` and **not** as a raw tag
- `json-401` / `json-400-version` — status plus the machine-readable `error.errors[0].reason`
- `empty-200`, `plain-404`, `js-200`

Keep the hash as a snapshot and report drift as informational. Give the harness **three distinct
exit codes**: `0` invariants hold, `1` behaviour changed (re-analyse), `78` (EX_CONFIG) a wall
refused the probe so the hypothesis was not tested. Collapsing 78 into 0 is how a blocked probe
becomes a fabricated clean result.

## 4. A challenge page is not an application 403

A payload that trips an edge rule returns `403` with `Cf-Mitigated: challenge`, a nonce-based CSP,
no `x-request-id`, and ~6 KB of interstitial. Report it as *not observed — edge challenge*, not as
`403 = rejected by the app`. Do not retry it, do not try to satisfy the challenge, and pick a
non-triggering probe (e.g. `"><b>x</b>` instead of a script tag) to test output encoding.

## 5. Re-list the workspace before you finalise

The scope record itself can appear mid-run (host-written after verification). `ls` the workspace
again at the end, read the `eligible_http_assets` entries, and check `grant_expires_at` against the
wall clock. If `eligible_http_assets` lists `paths: ["/"]` per origin while the card directs
path-level probes, write **both** readings into the ledger and let a reviewer rule: never resolve
an authorization ambiguity in your own favour and never leave it unmentioned.
