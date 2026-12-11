# One program = one live surface per grant window (xiaomi 2026-11-26), and the host-level prose screen

## The grant binds to the FIRST card's origins, and later cards do not refresh it

Measured on the xiaomi lane, three cards in one run:

| card | origins handed over | outcome |
|---|---|---|
| `t_60017cf8` | 7 Important-business hosts (`account.xiaomi.com`, `jr.mi.com`, `mi.com`, `xiaomiyoupin.com`, `mipay.com`, `miui.com`, `miwifi.com`) | 41 GETs, **zero refusals**, zero findings |
| `t_a451f2c1` | 4 General-business hosts (`miliao.com`, `duokan.com`, `c.mi.com`, `game.mi.com`) | **GATE: DENIED** — 11 GETs, all `403 destination not in scope`, 0 origin-visible bytes |

The installed `/workspace/researcher-scope.json` for the *second* case dir still enumerated the seven
Important hosts (mtime 81 s before the first send, `allow_active_testing: true`, `grant_expires_at`
06:20:56Z) and none of the four General hosts. The control `https://hackerone.com/xiaomi?format=json`
returned 200/27,543 B in the same socket and minute, so egress worked and only those four were refused.

**Consequence for scouting:** re-carding a program with a *different* origin set cannot open it. A
program lives exactly one live surface per grant window. Before re-selecting a program, read the
previous card's comment: if it is `GATE: DENIED` with `destination not in scope`, the next tick must
switch programs (or wait for `grant_expires_at` / a host-side re-issue), not re-card. This is the
sanctioned escape from "continuation takes priority": the leads are unreachable by construction, and
the prior scout pre-committed to switching rather than carding a fourth time.

## Host-level prose screen (the axis the cash screens never applied)

Recipe, ~3 min, all on the directory host:

1. Fetch `https://hackerone.com/<handle>?format=json` for every `eligible[]` handle (153 of them, 0
   failures at 0.85 s spacing into `policies/`).
2. Extract bare domains with `(?<![A-Za-z0-9@._/-])((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24})(?![A-Za-z0-9._/-])`
   and subtract a noise set (hackerone.com, github.com, vendor/docs hosts, `*.png|js|css`). A
   `https://`-only regex is not enough — bare-domain scope lists are common.
3. Flag four predicates: account creation, live-test ban, safe-harbour/authorization, payment
   disclaimer. **A program with no safe-harbour sentence cannot be granted active testing at all** —
   that alone kills otherwise excellent entries (att: `Bounty: $100 per confirmed vulnerable instance.`,
   10,554 resolved, 12 named hosts, and *zero* matches for safe/legal/law enforcement/authorized conduct).

127 of the 153 policies name at least one exact host; **74 name none**, which is the largest single
kill group: a policy with no prose host cannot be turned into `in_scope_assets` at all, however rich
its structured scope is (unreadable anonymously).

## Kill quotes worth not re-deriving

- **yoti** (rank 12, $1,000, 118 resolved): `Developer Documentation Site: Testing on [DEVELOPERS.YOTI.COM](https://developers.yoti.com) is strictly prohibited`; `www.yoti.com is currently out of scope as it is a marketing website`; the remaining campaign needs a Gmail login.
- **hubspot** (rank 6): every path starts at a trial portal with a `@WEAREHACKERONE.COM` address.
- **exodus** (rank 55, **stated** $100–$100,000, 123 resolved): its three reachable hosts each carry a
  known-findings row covering the unauthenticated class (`| `fiat.a.exodus.io` | Unauthenticated HMAC
  signing oracle on `/api/v1/sign` ... |`), and line 5 says `DO NOT test Exodus Exchange and XOSWAP
  features, endpoints and hosts`. Stated cash, but the GET-only surface is pre-excluded.
- **bumble** (rank 66): no authorization sentence anywhere → ungrantable.
- **greenhouse** (rank 61): `We do not provide test accounts.`
- **pingidentity** (rank 35): self-service registration via the Account Creation journey + `@wearehackerone.com`.

## deribit: the envelope that survived (card `t_50e340e9`)

Policy 5,515 chars, sha256 `e62ead07943a5d5c9db1032d4e1a639b5ef12240ea2958e9110b7ee33418cd0b`,
56 resolved, usd, no bounty table (`max_payout: 0` = amounts unstated; shortlist confidence `mentioned`).

- Line 1 is the whole authorization: `**ATTENTION : ALL TESTS SHOULD BE PERFORMED ON OUR TEST
  ENVIRONMENT : TEST.DERIBIT.COM**`, reinforced by `Testing is only allowed on our test environment.`
- `www.deribit.com` is named **only to forbid it** (`will make you ineligible for bounty and disallowed
  from further hunting`). `*.deribit.com` appears solely in the outdated-component waiting table — not
  an authorization.
- Safe harbour present verbatim; no account needed for the public REST/JSON-RPC surface; program's own
  repos are out of scope (`Deribit open source projects`), so there is no source lane.
- Exclusions that pre-kill the obvious report: `Banner grabbing or low sensitive information disclosure`,
  `Missing security header`, `No rate limiting or too lax`, `Any report generated by automatic tool
  without a POC`, `Wordpress CORS policy, xmlrpc, user enumeration, dos`.

Hop-by-hop: H1 authz boundary on `/api/v2/private/*` with a nonexistent-method negative control; H2
parameter/scope confusion on public methods (stack traces alone are excluded); H3 a **production**
credential in a testnet build artifact (the policy pays for production keys and excludes test-only
ones); H4 method enumeration only if chained to something that acts.
