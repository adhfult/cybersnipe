# Continuation attribution, and the one-pass array sweep

Two cheap procedures that turn a null tick into evidence instead of a repeat.

**When both procedures still return zero, do fresh discovery rather than a fifteenth re-screen: see
`references/fresh-sitemap-lastmod-sweep.md` for the `lastmod` procedure, its measured funnel (514 handles → 0),
and the floqast near-miss (a prose host inside a *prohibition* sentence is not an asset declaration).**

## "Granted origins" is the token that identifies a capability continuation

A continuation block with empty program headings usually keeps one distinctive noun phrase from the
card it came from. Treat **"granted origins"** as decisive: a *grant* is a host-side artifact a card
either has or does not, so "all four granted origins were refused pre-egress" can only be a card that
had a minted grant (whatnot `t_f3a38d18`: `www`/`api`/`live-service`/`auction-service`.whatnot.com).
A program whose policy merely *names* test hosts — hypr-corp's four `pentesting*`/`hypr*` tenants —
never had anything granted, so its hosts can be neither granted nor refused pre-egress. Naming it on
a "four hosts" count is a false match.

Matching procedure that worked: read the `Recent work by @bounty-researcher` list that rides in every
scout `kanban_show` — each entry is a card summary, and the summary often quotes the block's phrase
verbatim ("all four granted origins (...) refused pre-egress by the scope proxy, 403/124 B"). Match the
phrase and the count *and* the secondary clue (H2's "No www route" needs a card whose four origins
include `www.<host>`). Then say plainly in `lead_settlement.md` that the inference supersedes whatever
the previous tick guessed; a wrong attribution that is never corrected gets inherited.

Also check the program's autonomy wall before anything else: whatnot was carded four times and also
requires an `@wearehackerone.com` account, so no grant could ever have made the lane workable. A
capability wall plus an autonomy wall means the block is closed for good — say "reopen requires both",
not "may flip next tick".

## Sweep the whole `eligible` array in one pass before writing a null

Fetching `https://hackerone.com/<handle>?format=json` for all 153 eligible entries takes ~2 minutes
through `scope_client.get` and returns 200 for every one. Cache to `policies/<handle>.json`, then
screen mechanically: prose `https?://` hosts (minus a noise list), autonomy regex, a researcher-header
regex (`X-H1|X-HackerOne|h1\.<|HackerOne_Username|researcher.?header|X-Bug-Bounty`), and the policy's
own payout sentence.

The filter that isolates the real work is **hosts > 0 AND no header gate AND <=1 autonomy line**. On
the 2026-11-21T16 rotation that left 7 rows out of 153, and each died on its own text in one sentence:
torproject puts the hosts it names out of scope, phabricator forbids testing its only host, ruby pays
nothing, moneybird names only regulator pages, wisdomtree/coinmate/chia_network name no host at all.
That is a *measured* exhaustion claim (0 survivors), which is worth far more than a stitched rank walk.

Screen defect to report every time it appears: **`ruby` sits in `eligible` with `offers_bounties: true`
and 79 resolved, and its policy says "Please note that this is a vulnerability disclosure program
without monetary rewards (bounties)."** Quote it in `handoff.reason`; the shortlist's cash screen is
not authoritative.

## A file:line-less software program is not a source fallback

torproject is the shape to recognise: zero autonomy lines, real cash (IBB-funded, 88 resolved), a
proper safe-harbour sentence — and **no in-scope web origin** (its own policy puts the website and bug
tracker out of scope) and **no repository named** (release pointers are trac wiki pages). Filling
`source_repository`/`source_ref` there means inventing a pin the policy does not name, so the honest
outcome is: not selected, with the two quotes that prove it. A program is only a source candidate when
the policy names the source.
