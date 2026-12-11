# Capability continuations, and the 2026-11-18T01 live sweep

## A continuation block made of reachability probes is settled by the grant clock

When every `traced so far` line is a fetch/egress question and every `why it is still open` line cites a
probe row or a proxy artefact (`probes/request_log.jsonl r1-cap-01`, `state/researcher-proxy/scope.json`),
the block is a *capability* continuation: it carries no vulnerability hypothesis. Settle it with two facts
before selecting anything:

1. `date -u` against the grant expiry recorded in the case's own cards. Once past, the lane cannot resume
even if the harness is fixed.
2. whether a research card for that program is already open (`kanban_show`). If it is, a second card
duplicates the pin and breaks the exactly-one-card contract.

A scout must **not** re-probe the target to confirm a denial: contacting a target origin is the
researcher's job, so quote the lane's audit row and label it `[RESEARCH-LANE]`.

Measured 2026-11-18T01 on `sorare`: C1-C4 were all harness questions; the proxy held a `kiwicom` grant
(`program_name: "kiwicom"`, in_scope `www.kiwi.com`); 86 + 54 attempts were refused at the destination
check (`destination not in scope: www.sorare.com`); zero origin bytes were ever banked (every path string
in the case was `/`); and the grant expired `2026-11-18T01:11:02.984161Z`, eight minutes before the tick.
Card `t_670af5f3` was already open. Result: no re-card, fresh selection screen, null tick.

Corollary: `ALL_PROXY`, `HTTPS_PROXY` and `HERMES_SCOPE_PROXY_SOCKET` all point at the proxy run
directory, which the host now populates with a **per-case** socket name (`research-<case>.sock`) rather than
`proxy.sock` — so "default socket" versus "explicit socket env var" is not two experiments, it is one, and a
client that hardcodes `/run/scope-proxy/proxy.sock` dies with `FileNotFoundError` on every request. Resolve by
`os.listdir('/run/scope-proxy')` and assert exactly one match.

## The 2026-11-18T01 live sweep: five test-env programs, nine low-account programs

Re-fetched all 88 `has_live_surface` programs (0 failures, per-handle captures + sha256). Test-environment
origins appear in exactly five, and two testnets:

| program | test-env origin | why it still fails |
|---|---|---|
| affirm | `sandbox.affirm.com` | `## To register an Affirm test user` -> "Click “Create Account” to finish"; **zero** authorization sentence in 6,071 chars |
| airbnb | `www.hoteltonight-test.com` | `In Scope assets are listed https://hackerone.com/airbnb/policy_scopes` — scope-table-only |
| airtable | `staging.airtable.com` | carded `t_b3a782e3` |
| gocardless_bbp | six `*-sandbox` origins | carded `t_96233141` |
| krisp | `stage.app.krisp.ai` | carded `t_23a06329` (blocked, K3 untested) |
| bybit_fintech | `testnet.bybit.com` | `* Sign Up using your HackerOne email alias` |
| deribit | testnet only | `Testing directly on www.deribit.com will make you ineligible for bounty` + accounts |

Only nine live programs mention accounts at most once — `phabricator`, `ruby`, `wordpress`, `crypto`,
`palantir_public`, `airtable`, `s-pankki`, `sorare`, `automattic` — and every one is carded or dead on
policy (`ruby` pays nothing; `crypto` needs KYC; `palantir_public` names only `disclose.io`).

Do not re-derive either result; the full 88-row table lives in the `scout-2026-11-18T01` case dir as
`live_sweep_table.md`.

## A prior card that is `blocked` is not a running card — re-card it and mine its comment

A blocked card with `kind: capability` (e.g. `SandboxIsolationError` on foreign `research-*.sock` files, 0
requests sent) holds no worker and no live claims: a fresh card duplicates nothing, and withholding it
wastes the continuation. Two rules when re-carding:

1. **Reuse the same case dir.** The prior `ledger.md`, `probes/` and captured response headers are the run's
   real starting capital; a new `research-<program>-<timestamp>` dir throws them away.
2. **Transcribe what the blocked run queued but never sent**, plus the harness fix that unblocked the
   tooling, into the new card body. A blocked run plans more than it executes — its comment is usually the
   richest source of untried axes on the program — and a card that re-dispatches the same plan without the
   fix reproduces the same zero.

Also carry the envelope bound the blocked run discovered: when the grant is GET/HEAD only and the policy
pays for *modifying* server state, the confirmed impact is unreachable by construction. State that in the
card so the researcher does not build a PoC that cannot land.
