# Screening a shortlist entry for a lane the pipeline can actually run

The shortlist's `has_live_surface` / `max_payout` / `source_repos` fields do not tell you whether the
policy lets you produce a payable finding. Read the policy text and apply these four gates, in order.

## 1. Does the policy require a production demonstration?

A source-only PoC cannot pay if the policy demands production impact. Quoted examples:

- Enjin: "We are willing to accept reports about the Enjin Indexer ... on basis that you are able to
  demonstrate an exploitable, reproducible, vulnerability that impacts one or more of our production
  environments" -> source-only lane closed; do not card it.
- 8x8 accepts a self-hosted deployment as one of three valid demonstration environments -> source-only
  (with a self-hosted harness) is payable.
- Vercel goes further and *requires* local reproduction for open-source findings while forbidding contact
  with its own services ("Reproduce locally. **Do not** run proof-of-concept testing or active
  exploitation against live Vercel services..."). That is the ideal program for this pipeline: the only
  lane available to us is the policy-sanctioned one, so the missing live grant costs nothing.

## 2. Does the policy require a header or account we cannot supply?

Look for `X-H1-Username`, `[username]@wearehackerone.com` aliases and "use accounts you own". These are a
hard stop for the live lane (no HackerOne identity, no account creation). Enjin L55 and 8x8 L211 both do
this; Vercel needs the alias only for platform (not open-source) testing.

## 3. Are the named repos actually in scope for THIS program?

- Databricks names mlflow/mlflow and getredash/redash, then redirects both to those projects' upstream
  security programs -> the repos are not payable here.
- Crypto.com's only named repo is `crypto-com/h1-policy-guidelines` (policy text, not product code).
- Tools for Humanity's is `worldcoin/treasure-map` (a scope guide).
A repo name in `source_repos` is not proof of an in-scope code lane; read the sentence around it.

## 4. Is the payout a stated number or a band?

Vercel quotes "Highest OSS rate" / "Lower OSS rate" per asset class and keeps the dollar table in a policy
attachment the fetched text does not render. Quote the band verbatim and say the figure is not inline --
never invent a maximum. Corroborate with `resolved_report_count` on an open, `offers_bounties=true` program.

## Before seeding hypotheses: check the code for recent security work

If the paths you were about to target carry GHSA ids in their comments, that surface was just hardened; a
further bypass there is an "insufficient fix" report, which most programs exclude unless it reaches RCE.
Search GitHub issues for the exact mechanism (`/search/issues?q=repo:<o>/<r>+<term>`) before writing the
card: `escapeKey` on nitrojs/nitro returns #1874/#3459, i.e. known-and-documented, which saves a whole
research cycle. Do this at scout time, not researcher time.
