# Breaking the continuation loop, and how origins actually get provisioned

Two failure modes cost this pipeline ~5 consecutive hourly runs on one program (superhuman).
Both are scout-side and both are avoidable.

## 1. Verify a continuation block against the researcher's ledgers BEFORE creating the card

A `CONTINUATION` block is a snapshot written by the previous tick. It can be stale the moment it
is written, because the research card it came from may have already settled those leads.

Read the child cards' comment threads, not just their summaries. The researcher posts its full
`ledger_*.md` as a card comment, and that comment is where the verdicts live
(`NOT_EXPOSED`, `NOT_SERVED`, `NOT_REFLECTED`, `BLOCKED-BY-PROXY`, `dead measurement`).

Discovery path with no extra tooling:

- `kanban_show()` on your own task: the `Recent work by @bounty-researcher` list names the prior
  research card ids and one-line summaries.
- `kanban_show(task_id=...)` on each of those ids: the comment thread carries the full ledger.

The hour this was learned: the continuation block said H1/H2 were "traced but not settled", while
the researcher's own ledger on the immediately preceding card had already settled H2 negative with a
published/never-existed control triple and had shown H1's target route 404s on every grantable host.
Re-issuing them produced identical byte-for-byte refusals four runs in a row.

**Rule: a lead is settled when a ledger says so, regardless of what the card body claims.** If it is
settled, say so in `lead_settlement.md` and pivot to a *materially different* surface in the same
program (continuation still takes priority) — do not re-issue the dead lead and do not silently
switch programs.

## 2. Only the apex/www host of a wildcard policy domain gets provisioned

A policy that states scope purely as wildcards (`*.grammarly.com`, `*.coda.io`, `*.superhuman.com`)
produces a researcher ACL of exactly:

    www.grammarly.com, coda.io, superhuman.com

Naming a *subdomain* in `in_scope_assets` — `app.grammarly.com`, `docs.superhuman.com` — does not get
it provisioned. The request is refused before a byte is sent, with
`denied by scope proxy: destination not in scope: <host>`, and the refusal is byte-identical on every
later run. Rationalising that as "the ACL must be empty" is wrong and sends the next three runs down
the same path.

**How to learn the real provisioned set without guessing:** the researcher's ledger records it under
`gate.eligible_http_assets` (with `verified_at` and `allow_active_testing`). Read that from a prior
card comment and copy those exact origins into your `in_scope_assets`.

**How to tell a provisioning wall from a target answer:** a granted host answering `200` in the same
window, while the named host is refused, proves the ACL is populated and the host is simply absent.
A refusal that is byte-identical to the *previous* run's refusal and to a never-existed-path refusal
is a pre-origin property and says nothing about the target.

Record withheld origins in the handoff (`origins_deliberately_withheld`) rather than dropping them
silently: the next scout needs to know they were considered and why they are absent.

## 3. Give every card a terminus condition

A card that can only ever return "needs more investigation" re-enters the continuation list forever.
Put an explicit exit in the body: if the named surfaces are absent, the researcher must report the
program as exhausted, listing *why* it is exhausted (no source repo, prize host unprovisionable, all
residual leads needing a login). That sentence is a real deliverable — it lets the owner retire the
program instead of buying a sixth identical hour.

## 4. You cannot retract a card you already created

`kanban_block` is refused for any task other than your own (`worker is scoped to task <your-id>`).
There is no cancel/archive verb in the `kanban_*` toolset. So the only retraction available is a
`kanban_comment` on the offending card.

Consequences: verify first, create second. If you must supersede, (a) comment the supersession and the
replacement card id on the stale card, (b) make the stale card's first step a cheap self-terminating
probe so the worst case is one wasted request, and (c) say in your completion summary that the stale
card should be archived.
