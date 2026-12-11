# The source lane is exactly 19 programs — map it once, then stop sweeping

> 2026-12-01T14 update: re-scanned all 152 eligible policies for `github.com`. Seventeen now
> name it — 8x8-bounty, basecamp, chainlink, crypto, databricks, deriv, doppler, elastic, enjin,
> fetlife, gocardless_bbp, hilton, phabricator, pingidentity, plaid, ruby, wordpress. `vercel`
> has left the eligible set (all four lanes closed) and `toolsforhumanity` no longer names a live
> repo. The only open seam is 8x8's `static/sso.html`, carded as `t_7f95dae4`; see
> `tick-2026-12-01T14-8x8-sso-refresh.md`. Do not re-run the 152-fetch sweep before that card
> reports.

Read this before any github.com sweep; it closes handles that look fresh but are stubs, excluded
code or docker-only, and it records elastic's current Go ceiling.

Measured 2026-11-21T22. `program_shortlist.json`'s `source_repos` field only captures
`owner/repo` links, so it misses org-level references: 8x8's policy says
`* Source Code: https://github.com/jitsi` (L40) and the shortlist still shows `source: []`.
Never trust `source_repos` to answer "does this program have in-scope code" — scan the policies.
All 153 eligible policies scanned for `github.com` at any depth → **19 name GitHub**:
basecamp, chainlink, crypto, databricks, deriv, doppler, elastic, enjin, fetlife,
gocardless_bbp, hilton, phabricator, pingidentity, plaid, ruby, toolsforhumanity, vercel,
wordpress, 8x8-bounty. Re-deriving this costs ~12 minutes of proxy time; read this list instead.

## Two handles that look like stubs but are not

`gocardless` returns `{"handle": null, "name": "Oscar", …}` — a person stub. **`gocardless_bbp`**
is the real program: id 39750, `open`, `offers_bounties: true`, **138 resolved**, 10,861 B policy.
The same split may exist elsewhere: when a handle 404s or stubs, try `<handle>_bbp` before writing
"no program".

## gocardless_bbp looks perfect for one paragraph — then kills itself twice

L70 invites source review: *"Our publicly supported GitHub repositories … explicitly belonging to
the GoCardless organisation and defining a security file are **IN** scope."* Then:

- L12 `For source code repositories, you must include a Proof of Concept on a running instance of
the service; unit tests will not be accepted.`
- L74 `When reporting findings related to our source code repositories, please provide a PoC on a
  running service. Unit tests will not be accepted as sufficient PoC.`
- L22-23 own accounts + `@wearehackerone.com` alias; L49 all research in the sandbox.

Live testing is also thin: L51-53 allow manual testing only on `ob.gocardless.com` /
`mcp.gocardless.com`, and L88 pre-declares the MCP `/register` endpoint not-a-vulnerability.

## pingidentity: the only in-scope code needs docker

L74 puts all `github.com/pingidentity` code out of scope *except* the docker images in
`pingidentity/bug-bounty-server-profiles`; L76 excludes on-prem downloads. The in-scope path
(L7-11: clone the profiles repo, use the issued devops creds, run their images) needs a docker
daemon, which neither sandbox has. Dead on toolchain, not policy.

## fetlife's `source_repos` are out of scope — the shortlist field can point at excluded code

`fetlife/android` and `fetlife/ios` appear under `# Out of Scope` (heading L69, entries L95-96),
while the shortlist lists them as `source_repos`. Same shape as plaid. Always locate the repo URL
inside the policy's scope section before pinning it.

## elastic's Go lane narrowed: go.mod now demands 1.26.10

At `v9.5.6` both **`elastic/elastic-agent`** (`468451e5…`) and **`elastic/beats`** (`9c384311…`)
declare `go 1.26.10` against the image's go1.24.5 (`elastic/fleet-server` at the same tag was the
last buildable one). A card there is span-lift + a copy-and-relax model harness, never the real
binary — state that up front. Seams already read and hardened, do not re-derive:

- `.../upgrade/artifact/download/fs/verifier.go:42-45` refuses an empty key and verifies the
  `.asc` against Elastic's **embedded** key; `localremote/verifier.go:20-47` composes fs → snapshot
  → http, and `skipDefaultPgp`/`pgpBytes` come from the caller, never from the drop dir. The drop
  dir itself needs root write, and Elastic L43 excludes root-required findings.
- `x-pack/filebeat/input/http_endpoint/validate.go:48-61` uses `subtle.ConstantTimeCompare` for
  basic-auth and secret-header; `:88-97` HMACs the body through a `LimitReader` and then assigns
  `r.Body = io.NopCloser(bytes.NewBuffer(buf))`, so the verified bytes are exactly the ingested
  bytes. No truncation asymmetry.

The Elastic program is **saturated**, not unworkable: fleet-server `t_bf6dc7eb` and apm-server
`t_d43f16c6` closed at zero, `elastic/connectors` carries the DLS fail-open finding through review
as `t_3f7ec558` (do not re-card `e2965155`), and `elastic/elasticsearch` is a read-only trace
source. A fifth Elastic repo chosen on a hunch is speculation by construction — pick a seam first,
card second.

## phabricator and basecamp google_sign_in are closed (2026-11-30T12)

Phabricator pays cash after all (L1/L31, $300-$3,000) — its shortlist `not-paying` row is defective —
but all three "genuinely unread" surfaces are now read at pin `f2a7db1b`: image proxy per-hop fetch
validation, Diffusion git-HTTP policy-filtered repository query with argv-only subprocess, and file
bytes gated by a per-file secret key by design. basecamp `google_sign_in` v1.3.1 is closed on policy
L36/L29 plus a measured refutation of its redirect seam. Details and `file:line` in
`tick-2026-11-30T12-phabricator-and-basecamp-closed.md`.

## The gate pair is unsatisfiable across the whole shortlist

Every program that pays well on a live surface requires an account with a `@wearehackerone.com`
alias (snapchat 21-24, hubspot 2, affirm 64-79, deriv 21/41, goldmansachs 30), and every program
with an account-free path has no payable surface except elastic (source-only, saturated). A null
tick with that sentence in `handoff.reason` is a measurement, not a failure to try; say so, and
name the two fixes (readable grant module + a program specifically pre-authorized for
unauthenticated testing of a named host).
