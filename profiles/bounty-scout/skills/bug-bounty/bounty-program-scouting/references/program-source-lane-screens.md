# Program source-lane screens (checked 2026-12-05)

Screening facts for the source-only fallback, learned by reading policy JSON from
`https://hackerone.com/<handle>?format=json`. Re-verify before reusing; policies change.

| handle | source row | verdict |
|---|---|---|
| enjin | enjin/indexer | **unusable**: "We will not accept any reports revolving around code analysis, issues (including vulnerabilities) with running the indexer locally" — requires demonstration on production |
| databricks | getredash/redash, mlflow/mlflow | **unusable**: policy routes both to the upstream projects' own security pages |
| crypto | crypto-com/h1-policy-guidelines | **unusable**: the repo is the policy document, not application code |
| toolsforhumanity | worldcoin/treasure-map | **weak**: "Unconfirmed reports ... or AI-assisted reports generated from reading our public source code, without a working proof of concept reproducible against the running production instance" are ineligible |
| fetlife | fetlife/android, fetlife/ios | **unusable**: both listed under Out of Scope |
| plaid | pattern, plaid-openapi, plaid-postman | **weak**: "Any domain/property of Plaid not listed in the Scope, including data repos such as GitHub ... may be accepted at Plaid's discretion but is not guaranteed" |
| basecamp | basecamp/trix | **spent**: trix v2.1.19 href/loadHTML seam FALSIFIED (t_c01d01b4); api/bc3-api are not apps |
| 8x8-bounty | jitsi/* | **viable**: "Source Code: https://github.com/jitsi" in Product Assets, and PoC may be on "▶︎ A self-hosted Jitsi deployment". No published amount table (max_payout 0). |
| vercel | nitrojs/nitro, next.js, ... | **viable**: "Open source — Tier 1", local reproduction required, live testing forbidden |

## Reading the shortlist

`eligible` is ranked by `max_payout`; ranks with `max_payout: 0` are unstated, not unpaid.
`source_payability` `not-named` is only usable when a policy sentence names the repo; check the
sentence, not the flag (8x8 is `not-named` yet names `Source Code: https://github.com/jitsi`).

## Live lane

`has_grant` is unrunnable in the scout sandbox (no `scripts/` dir, no `/var` mount) and the
operator retires cards that target live hosts at creation — park the top live program
(`selected: null`, reason "no active-testing grant") instead of burning the selection.
