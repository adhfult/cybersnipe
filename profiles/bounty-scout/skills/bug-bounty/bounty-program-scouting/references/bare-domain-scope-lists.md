# Bare-domain scope lists: the host screen that hides workable programs

Measured 2026-11-25T19Z (case scout-2026-11-25T19, selected `hyatt`).

## The bug in the usual screen

Every sweep screen so far counted `https?://host` tokens in the policy prose. A policy that writes its scope as a
bullet list of **bare domains** therefore scores `hosts=0` and gets classified "scope-table-only" — i.e. skipped.
hyatt is the proof: its `## Hyatt Hotels In Scope Assets` section is 17 lines of `* assets.hyatt.com.`, and the
https-only regex reported **0** hosts for it on three separate ticks, which is why the skip list recorded "names no
host in prose at all". The structured-scope page is unreadable anonymously, so a scout that trusts the https-only
count has no other way to discover those assets. Same false-negative class already known for `pornbox`.

**Rule: run both counts.** `https://` tokens catch prose links; a bare-domain regex inside scope-ish *sections*
catches bullet lists. On the 2026-11-25 shortlist the bare-domain pass found `hyatt` = 50 tokens, `amazonvrp` = 34,
`ring` = 10, `8x8-bounty` = 8, `airbnb` = 6 — host lists that the https-only count either missed or undercounted.

Working regex (drop the trailing `(STOP|$)` guard carefully — a TLD allowlist is what keeps `foo.bar/baz` and
sentence-ending words out):

```
DOM = re.compile(r'(?<![\w/@.])((?:[a-z0-9][a-z0-9-]*\.)+'
                 r'(?:com|ai|io|so|co|net|org|dev|app|sh|do|global|bank|travel|money|exchange)(?![\w-]))')
```

Scope-section filter: keep only lines under a heading matching `scope|asset|domain|test environment|target`, then
take bullet lines (`*`/`-`/`|`). A host named in an *out-of-scope* bullet must be discarded — check the nearest
preceding heading for `out of scope` before accepting the token.

## The second trap the same section exposed

**"Create test accounts" is not always a bounty-eligibility gate.** Two shapes look identical to a
`test account` regex and are legally different:

| shape | example | consequence |
|---|---|---|
| eligibility rule | whatnot L42 *"To be eligible for a bounty, you must create your account using your HackerOne email alias."* | no account ⇒ no bounty: autonomous pipeline cannot use the program at all |
| naming rule | hyatt L56 *"Create World of Hyatt test accounts to these specifications:"* | only governs accounts you choose to create; unauthenticated testing of listed assets is still authorized |

Read which section the sentence sits in — `## Testing Requirements` / `### Test Accounts` is a naming rule;
`## Bounty Eligibility` / `## Program Rules` with an eligibility clause is a gate. hyatt also *provides* three
target accounts (L71–L77); using them would be account use this pipeline cannot perform, so those classes are
PARKED, not tested.

## hyatt's carded shape (2026-11-25)

`open`, 776 resolved, 746 researchers, usd, no agreement/clearance, `last_policy_change_at=2026-11-17`,
12,471-byte policy sha256 `e43593e2…`. Cash L5/L15 (no dollar figures — never quote an amount). Safe harbour L239.
Automation L45 (100 req/min) — the owner grant's 0.2 req/s binds first. 17 granted origins; IP ranges
(`140.95.0.0/16`, `213.139.133.32/28`) and the 34 `## ALG In Scope Assets` third-party travel brands are recorded
and NOT tested (ambiguous authorisation). Card `t_45895a3d`, case `research-hyatt`.

## 2026-11-30T17: `greenhouse` is the same false-negative, but fails the authorization leg

`greenhouse` carries `has_live_surface: false` in the shortlist for exactly this reason: **zero** `https://`
product URLs in 7,551 chars. Its scope line is `* Domains eligible for reward: app.greenhouse.io,
api.greenhouse.io, boards.greenhouse.io, greenhouse.io, onboarding.greenhouse.io` — a bare-domain bullet list, and
`boards.greenhouse.io` is public and needs no login (`We do not provide test accounts.`). It still does not
qualify: the only testing-permission sentence is a prohibition (`If you're using your company's Greenhouse
account, testing is **not permitted** without prior written authorization from Greenhouse.`), there is no
safe-harbour clause, and a reward-eligibility list is not an authorization sentence. Skipped on ambiguity —
do not re-discover it. Full 16-row disposition: `references/tick-2026-11-30T17-undisposed-16-and-greenhouse.md`.
