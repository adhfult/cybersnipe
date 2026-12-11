# Live-lane selection notes: deribit, chainlink, 8x8 (measured 2026-11-18T14)

SKILL.md is at its 100,000-char cap and rejects patches; this file carries the newest
selection findings. Read it before re-screening ranks 30–96.

## deribit is the survivor after 8x8 — one designated origin, no header, no account

`hackerone.com/deribit` (rank 96 on 2026-11-18T14, 49 resolved, usd, no agreement/clearance gates,
5,515-char policy, sha256 `e62ead07…`). Its first two lines are the whole envelope:

- `ATTENTION : ALL TESTS SHOULD BE PERFORMED ON OUR TEST ENVIRONMENT : TEST.DERIBIT.COM`
- `Testing directly on www.deribit.com will make you ineligible for bounty and disallowed from further hunting.`
- `Testing is only allowed on our test environment.`

So the only cardable origin is `https://test.deribit.com`; `www.` and `*.deribit.com` (named
separately in its CVE-timing table) are excluded on the face. No mandatory header (`X-H1` 0 hits),
no alias rule (`wearehackerone` 0 hits), no account for the public test site. Cash is award language
only — `Multiple vulnerabilities caused by one underlying issue will be awarded one bounty.` — with
**zero** `$`/`USD` hits, so never state an amount. `Deribit open source projects` is out of scope →
no source pin, every fix packet is a model of the transcript.

**Quote trap:** this policy's safe-harbour sentence reads `…considered authorized conduct and we will
not initiate legal action against you.` **without a comma** before `and`. The comma-carrying variant is
pankki/kiwicom text and is not a substring of these bytes.

Carded `t_a0577cba` on `dir:/var/lib/hermes/bounty-workspace/cases/research-deribit-20261118T14`.

## chainlink's Feeds UI source pointer is dead — do not card it for live either

The Scope section names `## Feeds UI: feeds.chain.link (github.com/smartcontractkit/chainlink/feeds)`, but
the directory does not exist: `contents/feeds?ref=v2.73.0` → 404, `?ref=v2.20.0` → 404,
`repos/smartcontractkit/feeds` → 404, code-search `"feeds.chain.link"` in the repo → `total_count: 0`.
The other named assets are dead too: `ropsten/rinkeby/kovan.chain.link` are retired testnets, and the
testnet node origins live only in `docs.chain.link`, unreadable from either lane. Net: a live surface
with **no patchable source** — record it as a workability limit (not a policy skip) when passing rank 30.

## 8x8's real blocker is the header, not the missing Java

The Jitsi section is the richest live surface in the shortlist (`meet.jit.si` is an accepted PoC
environment, `github.com/jitsi` source, 1,353 resolved) and it previously lost on "no Java/docker to host
Jitsi". The decisive screen is L207–L210: *"8x8 requests you to include your HackerOne username value to
each and every HTTP request … `X-HackerOne: [H1 username]`"*. With no H1 handle available, running the
traffic is not "consistent with this policy" (Gold Standard Safe Harbour, L213) and inventing a handle is
fabrication — same class as fanduel/ripio. Exclude on the header, say so with the quote.

## A continuation block recycles leads a scout already settled

The 2026-11-18T14 block carried deriv H1–H4 with empty headings and `BLOCKED (capability)`. They were the
four hypotheses of blocked card `t_63a0d5ad`, already refuted at pin `79303dc` by the previous scout tick
(comment 232 on that card). Recognition: `kanban_show` the last scout task, read its run metadata, then
`kanban_show` the named research card — a `blocked (capability)` card whose leads the scout already traced
to refutation is settled, and the task body's own clause authorises selecting fresh.
