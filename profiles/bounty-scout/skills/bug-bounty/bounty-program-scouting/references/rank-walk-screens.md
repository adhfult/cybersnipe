# Rank-walk screens: from "eligible" to "actually workable"

The shortlist's `eligible` array is ranked by cash evidence only. Taking it in order is correct, but
most top entries are unworkable, and "I picked the top one and stayed source-only" is the failure
mode that produces falsified hypotheses. Walk the array and apply three gates to each entry, in
this order, before creating a card.

## Gate 1 — a bare origin is named in policy prose

An origin can only be reported if the prose names the host literally. Wildcards do not count:
`*.grammarly.com`, `*.coda.io`, `*.superhuman.com` cannot be turned into `https://grammarly.com`
without inventing scope. If the prose names `https://app.basecamp.com` or `oauth.deriv.com` as a
list item, that is a quotable asset — copy the list item into `quote`.

Check: `?format=json` policy field, then list every `https://host` in it. The structured scope
table is not available: `/<handle>/policy_scopes?type=team` returns a ~1.8 KB
browser-not-supported HTML shell, and `?format=json` carries `scope: null`. Do not spend two
attempts on it; record "shell" and move on.

## Gate 2 — a verbatim authorization-to-test sentence exists

Paying cash is not authorization to touch the asset. Programs without a safe-harbour/CFAA sentence
cannot be granted live testing at all, which silently downgrades them to source-only runs. Search
the policy for `authoris`, `authoriz`, `CFAA`, `safe harbour`, `safe harbor`, `legal action`.

- Deriv has: "Any activities conducted in a manner consistent with this policy will be considered
  authorised conduct, and we will not initiate legal action against you."
- Basecamp (exact hosts, $100-$10,000, 633 resolved) has none — grepping the whole policy for
  `authoriz|CFAA|legal|consent|safe|permission` yields only an unrelated "authorizing an app"
  exclusion. Skip it for live work despite the better rank.

## Gate 3 — the reachable surface is not account-gated

If every named surface needs a login we cannot create, the run is source-only. Detect it from the
policy's own words: "Create your own test accounts", trial-portal signup links, or
`@wearehackerone.com` alias instructions. Anonymous GET-reachable surfaces to look for instead:
OAuth authorize endpoints (`oauth.*`), sign-in/session pages, static assets, API landing hosts.

## Consequences worth writing into the card

- Programs that ask for an identifying header ("X-HackerOne-Research: [H1 username]") cannot be
  satisfied exactly when no H1 handle exists. Send a self-describing value
  (`bounty-scout-offline`), state the substitution in the ledger, and never invent an H1 username.
- Programs that gate source findings behind a live PoC ("we'll need a live PoC on an in-scope
  asset") are only worth pinning when Gate 2 and 3 both pass — otherwise the repo read cannot
  produce an eligible report.
- Archived repos still make valid pins (exact tag + commit + `archived=true` noted), but say so in
  `source_ref_note` instead of implying the code is current.
- Record the skip reason for every higher-ranked entry in `handoff.json` (`skipped_ranked`) and in
  `lead_settlement.md`, with the quote that decided it. That audit trail is what proves the walk
  was a screen, not a re-ranking.
- A continuation block whose leads each carry their own refutation ("why it is still open: ... the
  joining party is never granted") is already settled; close it with a mapping and select a fresh
  program on the "leads settled" ground, not on "program closed".
