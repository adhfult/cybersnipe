# The shortlist's source payability flag disagrees with the policy text, both ways

The host shortlist carries `source_payability` (`covered` / `supply-only` / `not-named` /
`unverified`) and `app_logic_source_eligible`. Treat `covered` as a *hint that a source row was
matched*, never as proof that a source-only finding pays. The policy's excluded-findings list
often disqualifies exactly that class.

Observed failure modes, all with real policy sentences:

- **`covered` but source-review-only findings are excluded.** A program names a GitHub org in its
  structured scope, so the screen says `covered`, while the policy refuses reports "based solely on
  source code review without a working proof of concept ... reproducible against the running
  production instance". A source card there cannot pay: local reproduction is the very thing the
  policy refuses. Always grep the policy for `source code`, `source review`, `without a working
  proof`, `AI-assisted`.
- **`not-named` but plainly in scope.** The structured scope names only URL/wildcard rows while the
  policy has an "Open source" section naming first-party projects ("Other first-party open-source
  projects under the <org> on GitHub", "Used by the <App> SaaS app"). That IS cardable: quote the
  policy sentence in `handoff.json` reason and in the card body, and state the translation caveat
  ("vulnerabilities ... that don't translate into a vulnerability in our paid in-scope apps won't be
  eligible") as an unproven leg rather than asserting adoption.
- **`covered` but the named repos are redirected upstream.** Policy text like "Redash ... refer to
  their security policy" or "report open source MLFlow via their security page" means the repo is
  out of scope, not in.

## What to check before carding a source case

1. Does the policy forbid a local-only PoC, or require impact on a production instance? If yes, the
   source lane is closed for that program no matter what the flag says.
2. Is there a *fetchable* artifact? The researcher sandbox has its own egress; on the basecamp case
   `registry.npmjs.org` answered 200 while `github.com` / `raw.githubusercontent.com` answered 403.
   A Ruby/Rails app published only on GitHub or Docker is therefore unreachable, while an npm
   package (even one whose repo the scout can read) is workable. Pin a released tag/version and pass
   the artifact path, not the repo URL.
3. Does the repo publish `dist/` only? Then the bundle is the artifact to test, and file:line
   citations should be the dist bundle's, not `src/`.
