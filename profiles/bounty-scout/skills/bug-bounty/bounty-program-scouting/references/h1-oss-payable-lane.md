# The H1 open-source lane (what actually pays without live testing)

When live is closed (no grant runnable, operator retired unauthenticated live cards), the only
sanctioned lane is source review. Almost every program bars it. Screen on the POLICY TEXT, not the
shortlist's `source_payability` field, because the field only says a source row exists.

## Verbatim bars found by reading policies (2026-12)

- enjin: "We will not accept any reports revolving around code analysis" — dead for source.
- toolsforhumanity: source-review-only reports "without a working proof of concept ... reproducible
  against the running production instance" are not eligible.
- basecamp: "In general, vulnerabilities in our open-source projects that don't translate into a
  vulnerability in our paid in-scope apps won't be eligible for a bounty"; and Fizzy carries
  "**Note**: Fizzy is not eligible for bounties as it's a free app." — conditional, needs live proof.
- databricks: names mlflow/redash only to redirect reports upstream.
- plaid: repos "may be accepted at Plaid's discretion but is not guaranteed".

## The one shape that works: OSS findings that ARE the artifact

vercel (rank ~148 in the 2026-12-05 shortlist, handle `vercel`):
- "| **Open source — Tier 1** |" lists next.js, nuxt, svelte, nitro, turborepo, ai, cli, workflow,
  flags (+ Tier 2 for sveltekit, vercel/*, vercel-labs/*); bands are "Highest OSS rate" /
  "Lower OSS rate".
- "A vulnerability in framework or library code that would affect any operator running it anywhere is
  an **open source** finding" — no live impact needed.
- "Reproduce locally. **Do not** run proof-of-concept testing or active exploitation against live
  Vercel services ..." — the program itself forbids the lane we cannot run.
- "Every report must include a working proof-of-concept that demonstrates the complete exploit chain"
  and "For open source findings, a GitHub permalink to the affected file and line" — so a card must
  aim at a locally runnable PoC, not a code-reading claim.

## Practical notes

- H1 scope tables are NOT readable: `/policy_scopes?type=team` returns a ~1.8 KB JS shell;
  `/scopes.json` returns 401. Programs whose scope lives only in the Scope tab (snapchat, basecamp)
  cannot yield a quotable exact origin — do not invent one.
- nitro ships SECURITY.md routing to huntr/email while Vercel lists it as Tier 1: record the channel
  ambiguity, keep the card on the H1 program, never submit.
- In the scout sandbox registry.npmjs.org is REFUSED while raw.githubusercontent.com serves files at a
  tag — so pin the tag and verify `package.json` "version" there before writing the card.
- Search route-rule/redirect/proxy code for the comments naming prior GHSAs: a maintained security
  boundary with published advisories is the best source seam (adjacent-variant hypotheses), and the
  pin explains which classes were already fixed.
