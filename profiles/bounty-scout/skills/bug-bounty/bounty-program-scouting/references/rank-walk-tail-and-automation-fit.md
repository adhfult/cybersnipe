# The eligible array's tail is where the workable programs live

Rank order is by resolved-report count, so every high-volume program sits at the top and every one of them has already
been burned through by earlier ticks. On 2026-11-21T14 the whole of ranks 0-46 failed on their own policy text (scope in
the structured tab, 0 authorization sentences, accounts, a per-researcher header whose value the pipeline does not have).
The first workable program was at **index 124**. Do not stop the walk at rank ~50 because the top of the list looks
prestigious: screening 30-50 policies costs ~2 minutes and the tail frequently holds `has_live_surface: true` with a
*stated* payout table (whatnot $10k, walt_io $100k, blend-labs $7.5k, superhuman $100k, airtable $10k, whatnot $10k).

Ranks rotate every tick (gocardless_bbp was 27, then 149, then 150). Handles are the only stable key.

## The screen misses bare hostnames — grep for them explicitly

`programs/*.json` policies name some assets as URLs (`https://host`) and others as bare hostnames inside a parenthetical.
whatnot's scope sentence reads "… available at https://www.whatnot.com and through our official mobile applications
(this includes APIs used: (api.whatnot.com, live-service.whatnot.com, auction-service.whatnot.com))" — an
`https://([A-Za-z0-9._-]+)` extractor returns **1** host and the mechanical screen reports `hosts=2`, hiding the three
API origins that are the actual interesting surface.

Rule: after the URL-token pass, also scan for `\b([a-z0-9-]+(?:\.[a-z0-9-]+)+\.[a-z]{2,})\b` and keep tokens whose
registrable domain matches the program's own domain (or a domain the policy already mentions). Report the scheme
normalization in the handoff (`in_scope_note`) rather than silently adding `https://` — it is honest, and the researcher
needs to know which hosts were named as URLs and which as bare tokens.

## Automation-fit is a separate gate from scope: read what the policy says about tooling

Two adjacent programs, both with a real safe harbor, an exact origin and a stated payout, differ only in this line — and
it decides the whole tick:

- blend-labs: "Scanning is not permitted since the Blend platform is hosted behind an AWS ELB (AWS policy)." A scripted
  20-40 request run cannot be distinguished from scanning under that sentence, so the card would be an instruction to
  violate policy. **Skip.**
- whatnot: "Please rate-limit any automated tooling to a maximum of 100 requests per second, per unique endpoint. Limit
  of 10,000 total requests per day." Automation is explicitly contemplated and bounded; the owner envelope (0.2 req/s) is
  500× stricter and binds. **Select.**

Also treat these as hard skips even when everything else is clean: a mandatory per-researcher request header whose value
this pipeline does not hold (`X-Bug-Bounty: HackerOne-<username>`, `X-HackerOne: [H1 username]` appended to User-Agent)
and "test only with accounts you own" where the only interesting surface is behind that account. Prefer programs that
name an unauthenticated surface in prose — whatnot's "In cases such as unauthenticated requests … please include the
header: X-HackerOne-Research: [your H1 username]" is the explicit form; tell the researcher to use its real username if
one is available and never to invent one.

## Cheap honesty checks worth running before the handoff

- Policy sentence counting: `grep -c -i 'harbou\?r' programs/<h>.json` → 0 means *no* harbor text in the body; shopify is
  a 200k-max program with zero, so "it is famous for a safe harbor" is not evidence.
- Cash disclaimers hide in prose: ruby's policy says "we do not offer monetary payouts for vulnerability discoveries"
  while remaining in the eligible array. Read the reward section, not the flag.
- When `resolved_report_count` is null (whatnot, automattic, razorpay), say so in the handoff and quote the payout table
  instead of implying a resolved-report history.
