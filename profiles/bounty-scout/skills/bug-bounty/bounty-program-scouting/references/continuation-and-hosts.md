# Reading a truncated task body, and finding exact hosts

## The CONTINUATION block can be unreadable

The board readback layer truncates long task bodies ([truncated by omh]), and a CONTINUATION
block is appended at the very end — exactly the part that gets cut. Do not guess and do not
block on it. Resolve by inspection instead:

1. `kanban_show` the most recent scout task from the "Recent work by @bounty-scout" list; its
   `runs[0].metadata` names the research card ids it created and its `artifacts`.
2. `kanban_show` that research card. If it is `done` and its summary says its hypotheses were
   settled (confirmed, refuted, or "not testable by construction"), there are no unsettled leads
   and a fresh selection is correct under either reading of the body.
3. Only if the card is unrun or reports open leads should you re-select that same program.
4. Record the wall in `handoff.json.capability_walls` and in the summary: "CONTINUATION block
   unreadable (readback truncation); handled by inspecting the latest research card".

## Highest-yield screen: a prose scope section naming exact subdomains

Structured scope is unreadable anonymously: `/<handle>/policy_scopes?format=json` returns 406 with
a 0-byte body and `/<handle>/scopes?format=json` returns 401 "You need to sign in or sign up".
So per-asset authorization quotes can only come from policy prose. Look for a section like
`###In Scope Application Domains` that lists bare hostnames (`api.example.com/*`, `oauth.example.com/*`).
That is a set of exact non-wildcard origins with a quotable authorization — the strongest signal
available at scout stage, and the thing wildcard-scope programs (`*.reddit.com`) cannot provide.

Other traps seen on this board:

- Amazon-family programs write the `/*` path wildcard on an exact hostname: `api.ring.com/*` means
  origin `https://api.ring.com`, path `/`. Not a hostname wildcard.
- A scope entry written as `http://host` (Ring's `prd-ring-web-us.prd.rings.solutions`) cannot be
  used by an https-only pipeline. Omit the asset and say why; never upgrade the scheme.
- "Automated scanning" lines are not uniform. Read who is speaking: Ring allows it at ≤5 req/s with
  a required `User-Agent: RingResearcher_<h1username>`; bybit and matomo forbid it; snapchat/anker
  discourage it; Wells Fargo allows 500 req/s. A regex flag on the word "automated" mis-sorts all four.
- A dedicated test subdomain (`pentesting.<host>`) is not automatically usable: HYPR pairs it with
  "Test only against tenants you own or that have been assigned to you" plus a credential-request
  form. Record the ambiguity and skip rather than testing an unassigned tenant.
