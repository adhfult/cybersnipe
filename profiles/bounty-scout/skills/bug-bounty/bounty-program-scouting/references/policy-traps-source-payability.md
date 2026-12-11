# Policy traps that defeat the shortlist's `source_payability: covered`

`source_payability` is a host heuristic over structured scopes (does a scope URL match
`github.com/<org>`). It does not read the sentence that decides whether a code-only report pays.
Check the policy text before building a source case; the exact traps seen on 2026-12-02:

| Program | Shortlist said | Policy actually says | Consequence |
|---|---|---|---|
| basecamp | has_source, repos basecamp/fizzy | "**Note**: Fizzy is not eligible for bounties as it's a free app." and "vulnerabilities in our open-source projects that don't translate into a vulnerability in our paid in-scope apps won't be eligible for a bounty." | Fizzy source is not a cash path. No live translation target = no bounty. |
| enjin | has_source, jitsi-style repo | "We will not accept any reports revolving around code analysis, issues (including vulnerabilities) with running the indexer locally ... as the source code is provided out of behavioural transparency." | Source-only reports are refused by policy. |
| plaid | source_payability covered via plaid/plaid-link-ios | "# Program Scope Any domain/property of Plaid not listed in the Scope, including data repos such as GitHub, PasteBin, etc." | GitHub is out of scope despite the `covered` flag. |
| toolsforhumanity | source_payability covered via worldcoin/treasure-map | Out-of-scope list includes "AI-assisted reports generated from reading our public source code, without a working proof of concept reproducible against the running production instance"; body calls them "the most common false positive we receive". | Source-only lane is dead for an offline pipeline; needs a live production PoC. |
| vercel | source_payability covered, 16 repos | OSS assets: "Use standard development environments ... Reproduce locally." and "**Do not** run proof-of-concept testing or active exploitation against live Vercel services..." | The one program where source-only is policy-sanctioned (and live contact is forbidden). |
| 8x8 / jitsi | source_payability not-named | "Source Code: https://github.com/jitsi"; "Code-only vulnerabilities without proof of exploitation in production environments will typically be assessed at a lower severity level". Archived/experimental repos are out of scope; `jitsi-meet` is in scope. | Source-only is priced, not rejected. Card must supply bytes: the researcher sandbox cannot fetch. |

## Rule

A `covered` flag is a scoping hint, not a payment decision. Quote the sentence that either prices a
code-only report or excludes it; if the policy excludes code analysis, GitHub, or the free app, the
source row cannot pay and selecting it just burns the tick.
