# Surface absent vs sink exercised vs harness absent

Read this before writing a verdict. SKILL.md is at its size limit, so this rule lives here.

## The three evidence classes

| class | what you hold | what you may claim |
|---|---|---|
| **Sink exercised** | input reached the vulnerable component | a finding, or a closed negative for that class |
| **Surface absent** | the authorized origin serves nothing — e.g. a catch-all `301` + `Content-Length: 0` redirector answering every path *and* query, no `Content-Type`, empty-body digest `e3b0c442…` | only *"no discoverable <surface> at <origin>"*; the hypothesis stays `UNTESTED` |
| **Harness absent** | proxy refused the host, sandbox failed to build, no egress | `UNTESTED` too, but name the wall and say whether it still stands |

## Why the middle row is not a closed negative

Acceptance for a validator bug (SSRF, traversal, injection) requires the validator to have seen input.
"No SSRF" is a claim about how a server treats input; if the server never received any, writing it is an
invented negative that poisons every downstream review and every duplicate screen. The honest sentence is
about *availability of the surface*, and it must be labelled as such wherever it is quoted.

## Do not satisfy a "closed negative" clause with a guessed route

Against a catch-all redirector the guessed cell, the bogus-path control and a real path return
byte-identical responses — the exact trap the skill's negative-control rule (§4) exists to catch. A 301
that also swallows impossible paths and query strings is a redirector, not validator evidence. Locate
parameter shapes only from bytes the origin actually served; if nothing is served, there is nothing to
parameterise and acceptance clause (b) is **unsatisfiable**, not satisfied.

## Inherited verdicts

A wall that later clears converts "untested for harness reasons" into a fact about the target. Re-derive
the verdict from the bytes on disk (own parser, no network) and say explicitly which earlier wall is gone —
otherwise the next reader cannot tell whether the negative is about the target or about your harness.

## Re-dispatch after `do_not_dispatch`

When a reviewer sets `do_not_dispatch` and the dispatcher claims the card again anyway, honour the reviewer:
complete with **zero requests** plus a fresh local re-verification, instead of re-running the matrix for
another identical round. Record the governance fact (who said stop, when, and how long before the claim) in
both the comment and the completion metadata, so the loop is visible on the board and not just in a log.
