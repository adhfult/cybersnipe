# Eligible-program source lanes: closed register (as of 2026-11-28)

Re-check only if a policy is refreshed or the shortlist gains a source row. Every quote below was asserted as an exact substring of the `policy` field from `https://hackerone.com/<handle>?format=json` on 2026-11-28. All handles were `offers_bounties: true`, `submission_state: open` when checked, so the closure is policy-held, not flag-held.

| handle | source repo(s) | closed by |
|---|---|---|
| toolsforhumanity | worldcoin/* | "Vulnerabilities reported in open-source repositories owned by TFH or Worldcoin Foundation that are based solely on source code review without a working proof of concept or video demonstrating the issue is reproducible against the running production instance." Also excludes "AI-assisted reports generated from reading our public source code, without a working proof of concept reproducible against the running production instance." |
| enjin | enjin/indexer | "We will not accept any reports revolving around code analysis, issues (including vulnerabilities) with running the indexer locally or general bug reports (no security impact) of the application as the source code is provided out of behavioural transparency." |
| fetlife | fetlife/android, fetlife/ios | both listed under **Out of Scope**: "* Android Application (https://github.com/fetlife/android)" |
| databricks | mlflow/mlflow, getredash/redash | "Redash is an open source project owned by the community." + MLFlow line redirecting to the project security pages |
| plaid | plaid/plaid-openapi, plaid/plaid-postman, plaid/pattern | "Any domain/property of Plaid not listed in the Scope, including data repos such as GitHub, PasteBin, etc. may be accepted at Plaid's discretion but is not guaranteed." Those repos are also "Getting Setup" docs, not an asset row; the program needs a Dashboard account + sandbox. |
| doppler | bugsnag/bugsnag-js | only repo is an upstream dependency; dependency issues sit in its out-of-scope list |
| 8x8-bounty (Jitsi) | jitsi/* | not policy-closed: quotable ("Open source repositories that support [Jitsi]") but the lane was settled negative on card t_2a0046a4 — `81cc5227`'s moderator gate has one call site behind `occupant.role ~= 'moderator'` and ships bypass tests. Do not re-card. |
| crypto / phabricator / ruby | policy repo / none / none | screen already marks them not-paying or the only repo is the policy text itself |

## Live-surface lanes and their prose

- **deriv** is the only eligible program whose policy prose names exact testable hosts: "- https://app.deriv.com", "- https://smarttrader.deriv.com", "- https://ct.deriv.com/  trading app by ctrader", plus `cashier.deriv.com`, `oauth.deriv.com`, `api.deriv.com`. It also mandates a per-request header ("include a unique HTTP header to each and every testing request. Please use format \"X-HackerOne-Research: [H1 username]\"") and `@wearehackerone.com` signup. First card to fire once a grant exists.
- **superhuman** names only wildcards ("`*.superhuman.com`", "`*.grammarly.com`", "`*.coda.io`") and requires a test account on Google/Outlook workspaces.
- **snapchat, portswigger, hubspot, goldmansachs** keep the asset list in the JS scope table; prose gives no exact origin. portswigger's only prose constraint is "Non-whitelisted subdomains of portswigger.net are **strictly out of scope**. Do not test these." — the whitelist is exactly what the sandbox cannot read.

Rule that follows: when the scope table is unreadable, a live card cannot be justified from prose alone unless the policy spells out the host (deriv does, the rest do not). Do not instantiate a wildcard into an origin.
