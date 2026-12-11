# Program policy traps (verbatim, re-verified 2026-12-04)

Read the policy text, not the shortlist row. Each line below killed a program the structured screen called eligible.

## Enjin (`enjin`)
- "We will not accept any reports revolving around code analysis, issues (including vulnerabilities) with running the indexer locally or general bug reports (no security impact) of the application as the source code is provided out of behavioural transparency."
- "Downloading / saving copies of our source code, confidential files or database contents" is listed under **Prohibition**.
- Consequence: `source_payability=not-named` understates it; the source lane is banned and even cloning is a policy violation. Skip.

## Plaid (`plaid`)
- "Any domain/property of Plaid not listed in the Scope, including data repos such as GitHub, PasteBin, etc. may be accepted at Plaid's discretion but is not guaranteed."
- Testing needs a Dashboard account + sandbox account ("Once your Dashboard account is setup..."). Not autonomous.

## Databricks (`databricks`)
- MLFlow and Redash rows are redirects to upstream policies: "Please report issues with Databricks Managed MLFlow to this program and issues with open source MLFlow via their [security page]"; "Redash is an open source project owned by the community." No Databricks-owned source row.

## Basecamp (`basecamp`)
- "**Note**: Fizzy is not eligible for bounties as it's a free app." sits directly above the Fizzy scope entry. Any Fizzy-only lead is USD 0.

## Tools For Humanity (`toolsforhumanity`)
- Testing of "any TFH or Worldcoin Foundation domains and subdomains pointing to services hosted by third-parties" is barred; source-review-only findings are not payable there.

## 8x8 / Jitsi (`8x8-bounty`)
- Source is genuinely in scope: "* Source Code: https://github.com/jitsi", org-wide, with ~30 named repo exclusions (jitsi-meet and jitsi-meet-electron are **not** excluded).
- But: "Code-only vulnerabilities without proof of exploitation in production environments will typically be assessed at a lower severity level" and a PoC is required on meet.jit.si / 8x8.vc / self-hosted. A desktop-app-only finding has no clean home in that list — say so when carding.
- The policy text carries **no reward table**; cash rests on resolved_report_count (1373) and the host screen. State that weakness rather than implying a stated maximum.

## Rule of thumb
A `source_payability=covered|not-named` row is only a hint. Before carding, grep the policy for: `github`, `source`, `code analysis`, `downloading`, `proof of exploitation`, and the note directly beside the scope entry. Two of the four source-capable programs screened this tick were unpayable for exactly that reason.
