# Policy exclusion traps that kill an otherwise-good lead

Read the program's *out of scope* list **before** writing a hypothesis, and paste the killing bullet into
the card. A lead that violates a bullet is dead on arrival no matter how well it is proven — the
researcher will still spend the hour on it unless you say so up front.

The four that recur across HackerOne programs:

| Trap | Typical policy wording | What it actually forbids |
|---|---|---|
| Reflection ≠ XSS | "Content spoofing and text injection issues without showing an attack vector/without being able to modify HTML/CSS" (sorare L33) | A parameter echoed into a search/404/error page as **text**. Only an executable sink — attribute breakout, script context, rendered DOM/CSS modification — is in scope. |
| Error-page leads | "Descriptive error messages or headers (e.g. stack traces, application or server errors)" (sorare L36) | A 500/stack trace/disclosure is not a finding, and an error page reflecting a path is not XSS. |
| Open redirect | "Open redirect - unless an additional security impact can be demonstrated" (sorare L52) | The redirect alone is out; you need chained impact, which a short run rarely proves. |
| Introspection-style “intended” reads | "Any issues related to GraphQL Introspection as the api.X.com/graphql is meant to be publicly discoverable" (sorare L54) | Also note it **names a host without granting it** — mentioned-to-exclude is not scope. |

Universal ones: missing security headers / CSP / cookie flags, banner + version disclosure, self-XSS,
CSRF or clickjacking "on pages with no sensitive actions", and CSV injection without a demonstrated
vulnerability. These are cheap to test and worthless to report; do not spend a card on them.

## A trap that disqualifies the whole program, not just a lead: AI-agent bans

Some policies forbid autonomous agents outright, which makes every lead dead before selection.
Grep every candidate policy for `AI agent`, `automated agent`, `LLM` **before** ranking it.

Instance: walt_io (2026-11-19) — "We prohibit any AI agents from searching for vulnerabilities as
part of the Bug Bounty program." A $100,000 program that no agent in this pipeline may touch. A
human researcher would have taken it; the scout must record the quote and skip.

Related, weaker: identification requirements. whatnot asks unauthenticated requests to carry
`X-HackerOne-Research: [your H1 username]`. We have no H1 username and never impersonate one — send a
truthful descriptive value and record in the card that the policy's exact form could not be supplied.
Do not let an identification courtesy silently block a valid lane, and do not fabricate a username.

## Continuation blocks that are bare HTTP recon, not hypotheses

A second flavour of dead continuation: every lead's "traced so far" is a URL and the "why it is still
open" is a measured response (size, sha256[:16], headers). No `If <input> reaches <sink>` anywhere.
That is fingerprinting, replayed as leads. Settle each line against the policy before carrying it:

- Missing `CSP` / `X-Frame-Options` / cookie flags and clickjacking-on-a-non-sensitive-page sit on the
  *Common Low-Impact Issues* bullet that nearly every program carries (8x8: "Missing security headers
  (HSTS, CSP, SPF, DMARC, X-Frame-Options, etc.)"). Settled as excluded, not open.
- A **restrictive** header also settles the lead in the other direction: `8x8.vc` returned
  `content-security-policy: frame-ancestors https://8x8.vc`, which is the fix, not a defect.
- Byte-identical bodies for `?q=1#config.x` falsify *server-side reflection* only. Do not let the
  researcher read it as "config overrides are safe": Jitsi applies `config.*` in the browser
  (`react/features/base/config/functions.any.ts`), so the live question is the client whitelist, not
  the response body. Write that discriminator into the settlement or the next run re-tests the wrong lane.
- A proxy refusal on an encoded path (`%2e%2e` → `invalid destination`) is a capability limit. It
  proves nothing about the target in either direction; say so instead of recording a negative result.

Replacement direction that actually holds: when the settled leads were all recon on a live origin,
card the same program against the *client-side* handling of the same input, pinned to a source ref.

## The grant may be the PoC-requirements sentence, not a scope sentence

8x8 (`8x8-bounty`, id 49732) authorizes live contact through its PoC requirements, not its scope
table: "Vulnerability submissions must include practical exploitation demonstrations on one of the
following environments ▶︎ The public Jitsi Meet instance (meet.jit.si) ▶︎ 8x8 Video Meetings platform
(8x8.vc)". The scope table only says `Infrastructure: *.jit.si` (a wildcard, so it cannot be pinned as
an origin). Quote the PoC-requirements sentence and pin the two concrete hosts it names — do not
invent subdomains from the wildcard.

`https://hackerone.com/8x8-bounty/safe_harbor` returns a JavaScript shell ("It looks like your
JavaScript is disabled"), so the Gold Standard Safe Harbor prose is unreadable at scout stage. Record the
policy's own line ("The [Gold Standard Safe Harbor](.../safe_harbor) applies.") as the reference and do
not transcribe the standard text from memory — an unread quote is a fabricated quote.

## Verify quotes as strings, not as memory

`handoff.json` quotes are claims that the researcher will build on. Assert each one is a verbatim
substring of the program JSON's `policy` before writing the file (a ~20-line script: load handoff,
load `policy`, `quote in policy` for every quote and evidence string). A hand-copied sentence that has
drifted by one word is a fabricated quote, and the pipeline cannot tell the difference.

## Cash evidence when `resolved_report_count` is absent

A missing `resolved_report_count` is not a rejection and not a licence to assume the program pays.
The strongest available evidence is then the policy's own commitment: the dollar table and the
sentence that bounties have been granted (whatnot: rows `| $10,000 | $5,000 | $1,000 | $300 |` and
"Examples of past vulnerabilities with granted bounty in each category"). Quote both, and record the
absence of disclosed history as a **limitation** in the handoff rather than smoothing it over.

## Triage a continuation block before obeying it

A continuation block can arrive already dead. Tell-tale: the leads have no hypothesis title and
their "why it is still open" text is a verdict ("No sink of any kind exists", "Dead by
construction"). That is a completed analysis, replayed as an open lead.

Confirm with `kanban_show(<parent research card>)` — the run's `metadata` will name what was measured
(status, content-length, sha, timestamps). If the lane is dead by construction on the only
authorized origin, the task rule permits a new selection ("only when ... the leads are settled"), so
settle them in `lead_settlement.md` with the parent card's measured evidence and pick fresh. Do not
re-run a closed lane to look busy, and do not silently drop the continuation: the settlement file is
the record that the leads were honoured.

## The rule

1. Grep the policy body for the words `out of scope`, `not eligible`, `will be closed`, `by design`.
2. Copy the bullet that touches your lead into the card verbatim, plus one sentence saying what the
   PoC must show to clear it.
3. If clearing the bullet needs impact you cannot demonstrate inside the budget (a sensitive action
   behind a reflected page, a chained redirect), downgrade the lead now instead of letting it run.

Instance: sorare, card `t_11d4913d` — the inherited H2 ("reflected XSS in a search/error route") sat
squarely on L33 and had to be restated as "reach an HTML sink without output encoding", with the
explicit instruction that a text-only reflection is a **negative** result, not a candidate.

## Second lesson from the same card: payout evidence can be a moving target

`resolved_report_count` moves between runs (sorare 91 on 2026-11-18 → 93 on 2026-11-19). Re-read it at
selection time and record the number with its timestamp rather than trusting the shortlist's snapshot —
an increasing count is also the cheapest positive evidence that a program still pays when the policy
states no amounts (`max_payout: 0`).
