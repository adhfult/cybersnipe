# Egress reality that decides program selection (measured 2026-11-19)

Selection must be driven by what the *researcher* sandbox can reach, not by what the scout can read.
Two measurements from run 1180 (card t_f2625e44) and the 18:00Z tick:

1. **Target origins are refused, not probed.** Every request to an in-scope target origin
   (`https://app.basecamp.com/`, `https://launchpad.37signals.com/`) returned `HTTP 403`, 61 B,
   body `denied by scope proxy: active HTTP testing is not authorized`, while `hackerone.com` and
   `registry.npmjs.org` answered 200 in the same 90 s window. Treat "live-only program" as a
   guaranteed zero until a run shows an origin answering: the researcher cannot arm testing itself
   (only `state/active-testing/AUTHORIZATION.json` can), and re-stamping `scope.json` is forbidden.
2. **GitHub is refused for the researcher; npm is not.** `github.com`, `api.github.com`,
   `raw.githubusercontent.com`, `codeload.github.com` all returned the same 403 in run 1180, while
   `registry.npmjs.org` served a 1.2 MB tarball plus 28 dependency packages. The scout sandbox is the
   opposite (directory hosts + GitHub only, no npm), so a pin can be *resolved* by the scout and still
   be unreadable by the researcher.

## Consequence for selection

A lane that can survive both walls has: (a) a policy that *authorises local reproduction* rather than
live contact, and (b) source distributed as a real package on `registry.npmjs.org`, so the researcher
can install the exact published artifact and drive it locally. Check (b) by looking for a `package.json`
`name`/`version` at the pinned tag and by proving the version is published.

Vercel is the clean example (`vercel`, id 59176): policy says reproduce open-source findings locally and
forbids touching Vercel hosts, and `next`, `nuxt`, `svelte`, `swr`, `ai` etc. are all npm packages.
Programs whose source lives only on GitHub (Go/Rust monorepos) are effectively source-blind for the
researcher even when the policy names them, so they lose to an npm-distributed alternative of similar rank.

## Do not over-claim

Record the wall as *relied on*, not re-measured: the scout egress allowlist cannot reach target origins,
so a scout-stage probe would only prove the scout's own allowlist. Cite the run that measured it.
