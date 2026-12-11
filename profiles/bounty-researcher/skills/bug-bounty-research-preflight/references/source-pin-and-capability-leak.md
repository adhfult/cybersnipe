# When the card's byte source is missing, and when a capability leak is the finding

## The card's attachment may be absent — refetch at the pin, do not inherit quotes

A card can say "the source bundle is shipped, do not spend the run on egress" while
`kanban_attachments` returns `0 of 0` and the parent's handoff records that its own
`kanban_attach` was refused (attachments are scoped to the calling worker's task). Check the
attachment list *and* `lead_settlement.md` before planning around them.

If they are missing, the cheapest honest recovery is to fetch the same files at the pinned
commit, not to retype the card's quotes. One probe of the source host decides it; a stale
`researcher-scope.json` is not a refusal (probe once). Then prove identity instead of
asserting it: `sha256sum` the fetched bytes against any older copies of the same file already
in the case dir. Measured: 10 of 12 files at a new tag were byte-identical to copies from two
versions earlier, and the one that differed differed only in an unrelated metrics refactor —
that single comparison is what licenses reusing the earlier analysis, and it is also what
stops you from *claiming* you verified at the pin when you verified at the old one.

## A scope proxy can be repo-scoped, not host-scoped

Same host, same minute: `raw.githubusercontent.com/<program-org>/<repo>/...` → 200, and
`raw.githubusercontent.com/<dependency-org>/<dep>/...` → 403 `active HTTP testing is not
authorized`. So "raw.githubusercontent.com is open" is an incomplete statement. Consequence:
you may not be able to read a dependency's source to settle a semantic question (e.g. what a
framework's catch-all route parameter includes). Handle it by making the result independent of
the unknown: test *both* candidate values in the reproduction and report that the conclusion
holds either way, rather than asserting undocumented behaviour from memory.

## "Bearer capability" bugs: enumerate every serialiser, gate each one

When an unauthenticated endpoint accepts a secret-looking identifier, the finding is almost
always the *leak*, not the endpoint. Work it as a table of every surface that can serialise the
capability, with its auth middleware and its role gate:

| surface | middleware | role gate | emits capability? |
|---|---|---|---|
| GraphQL `Query.x` + field resolver | session presence only | **none** until patched | yes |
| REST presenter | session/token | none | **no — field omitted in the struct** |
| unauth group (/health, /discovery, /sessions) | none | n/a | no |

The REST omission is the discriminating fact: if one serialiser deliberately omits the
identifier and another returns it, the exposure is an inconsistency in that codebase, not a
design choice — and it tells you exactly which file to patch. Verify omissions as *negative
assertions* (`json:"id"` must NOT appear in the presenter struct) so the claim is measured.

Also read the audit-event name. An event called `UnauthedRunResumed` proves the vendor knows
and intends the route to be unauthenticated; reporting "this route has no auth" is then
reporting the design, and the report has to be about who can obtain the capability.

## Prove a source-level gate without a build

When the module's dependencies are not in the offline module cache (gin, graphql, postgres),
you cannot compile the patched package — say so and use `go/ast` instead: parse the pinned file,
locate the resolver method or the route registrations, and evaluate the resulting access rule.
Keep the gate non-vacuous: assert both that the low role loses access **and** that the intended
role keeps it, plus that a public scrape path was not accidentally gated. Exit 1 before the
patch and 0 after, and keep the transcript as the evidence file.
