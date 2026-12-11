# When every live surface is parked: the `has_source` slice of `eligible`

Use when the grant gate makes every live-surface program un-cardable and the continuation is settled.
The shortlist's `eligible` array has 14 entries with `has_source: true`. Their verdicts, measured 2026-11-21T19
by reading each candidate's policy text — re-verify, do not trust this table forever:

| handle | max payout | verdict |
|---|---|---|
| enjin | $1,500 stated | **refuses source-only work**: "We will not accept any reports revolving around code analysis, issues (including vulnerabilities) with running the indexer locally …" plus a production-impact requirement and a mandatory `X-H1-Username` header |
| plaid | $15,000 stated | **scope ambiguity**: "Any domain/property of Plaid not listed in the Scope, including data repos such as GitHub … may be accepted at Plaid's discretion but is not guaranteed" — the repos are exactly what a source card would use |
| fetlife | $6,000 stated | apps are named in scope, but Android/iOS source with no mobile toolchain in the research sandbox = no deterministic PoC and no fix-test |
| doppler | $500 stated | the only repo named is a third-party SDK (`bugsnag/bugsnag-js`), not the program's code |
| phabricator | $300–$3,000 stated | **the one source-only fit**: policy scopes the source itself and forbids vendor-host testing |
| databricks, crypto, toolsforhumanity, chainlink, 8x8-bounty, vercel, ruby, wordpress | 0 / "mentioned" | no stated cash maximum, or 0 resolved reports → fail the cash screen |

## Phabricator is the cleanest source-only card, and why

Policy sentences (fetch `https://hackerone.com/phabricator?format=json`, read `policy`):

* cash: "If you can find a security vulnerability in the project, we'll reward you with cold, hard cash."
  and "Bounty Range: ~$300 - $3,000, based on severity."
* scope: "Vulnerabilities in Phabricator and Arcanist are in scope."
* the sentence that makes it source-only rather than live: "IMPORTANT: DO NOT TEST `secure.phabricator.com`.
  Do not test an install of Phabricator that you do not own." — followed by "Instead, install a local copy of
  Phabricator." which authorizes a local harness.
* reporting: the policy demands the word "mongoose" in any report (non-compliance = Not Applicable). Record it
  in the ledger; never submit.

Because the policy prohibits contacting any install the researcher does not own, `in_scope_assets` must be
omitted and `active_testing_evidence` is null: there is nothing live to authorize, so no grant is needed and the
missing grant checker does not gate the card.

## Tagless repos: pin a SHA, and say why

`phacility/phabricator` and `phacility/arcanist` both return `[]` from `api.github.com/repos/<owner>/<repo>/tags`.
Resolve the tip with `api.github.com/repos/<owner>/<repo>/commits?per_page=1` and record the full SHA plus the
committer date; put the reason ("repo is tagless") in `source_ref_note` so a reader does not mistake the SHA for
an invented version. Both repos answer 200 on `raw.githubusercontent.com/<owner>/<repo>/<sha>/<path>`, which is
the cheapest way to confirm a pin before writing the card.

## Lead shape that survives a 90-minute run

Do not hand the researcher "audit this code". Hand 2–3 sinks with `file:line` at the pinned SHA **and a kill
criterion that costs minutes**. Example from the Arcanist card: the Subversion branch of `arc patch`
(`ArcanistPatchWorkflow.php:476-640`) feeds diff-supplied paths into `mkdir`/`ln -sf`/`touch`, and the helper one
would expect to stop it — `ArcanistRepositoryAPI::getPath()` at `src/repository/api/ArcanistRepositoryAPI.php:105-112`
— only concatenates (`$this->path . DIRECTORY_SEPARATOR . ltrim($to_file, DIRECTORY_SEPARATOR)`), with no `..`
or realpath check. The git route (`git apply`) and hg route (`hg import`) confine paths themselves, so the kill
criterion is "does a synthetic diff drive `createParentDirectoryOf()` with a traversing path".
