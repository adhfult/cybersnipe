# Shortlist saturation at 2026-11-26T04, and the one narrow reading that survives

## The 153-entry shortlist is exhausted — sweep it in one script, then stop looking for a rank

`program_shortlist.json`'s `eligible` array held **153** entries this tick. All 153 were re-fetched
live (`GET https://hackerone.com/<handle>?format=json`, 153/153 HTTP 200) and scored on four legs in
`all_screen.json`: **A** cash per policy text, **B** a named non-wildcard origin in prose, **C** an
autonomous path (no login/account creation), **D** a verbatim authorization sentence.

Result: **zero entries pass all four.** The stated-payout block (ranks 1-16) is account-walled or has
no agent-parsable origin; the mid ranks die on D (crypto, scopely, matomo, trendyol, pingidentity) or
on C (smtp2go, wealthsimple, gocardless, grindr, bybit); `clear` (39) was carded and tested
(`t_8597b3bb`), `gitlab` (44) carded (`t_854ae650`), `wordpress` (133) carded (`t_2ee910a9`),
`automattic` (131) carded (`t_b9ed120e`), `sorare` (93) carded (`t_414da896`).

**Consequence for a future tick:** do not walk ranks 1-40 for the tenth time. Run the sweep, read
`all_screen.json`, and if nothing passes, the honest output is a null handoff plus the audit.

### Trendyol is an authorization-gap program even though it has a `# Safe Harbor` heading

Its section reads *"we can only consider your activities to be lawful if they are proportionate and
the purpose of your actions is consistent with the purpose of this Policy"* — a hedge, not a grant.
A heading is not a sentence; grep for `considered authorized` / `will not initiate legal action`.

## The notion narrow reading (the one entry the account screen over-rejects)

`notion` is recorded as one line ("L26 self-sign-up") and that is right for the **application**. It is
too broad for two hosts the policy itself names as assets:

> Javascript execution on [file.notion.so](http://file.notion.so) and [notion-static.com](http://notion-static.com) is expected. To be considered in scope, you will need to demonstrate how it harms users on in-scope assets.

Neither host needs an account, and the policy's only account sentence is a **recommendation** (*"We
strongly recommend using your HackerOne username and email as the account you're testing with."*).
The binding rules are *"Only interact with accounts you own"* (satisfied by using none) and *"Accounts
should be created specifically for the purpose of the engagement"* (none created). So a card confined
to `file.notion.so` + `notion-static.com` + the bare `notion.so` apex is legitimate; the app,
`*.notion.site`, the API and the editors are not. Carded `t_ab82de16` (case `research-notion`).

Traps: every `www.notion.so` occurrence is a `/help` documentation link (the same trap as
`codex.`/`make.wordpress.org` on wordpress) — declare the apex, not `www`; 404s and error pages are
explicitly out of scope, so a UUID dictionary wastes the run; and JS execution on the two asset hosts
is *expected*, so XSS there is not a finding without demonstrated harm.

## Off-shortlist probing: the sitemap is 304k handles and the yield is near zero

The 26 letter pages parsed to **304,412** unique handles this tick (the older "6,272-handle control"
note is stale — the sitemap now mixes user profiles with program pages). Program density is ~2% of a
random sample; a program-shaped affix filter (`bbp|vdp|bounty|security|pentest`) yields ~12% but is
mostly **VDPs and disabled programs**.

Measured: **335** off-shortlist handles probed → 39 program records → 14 open+cash+resolved →
**0** passing all four legs. The named-brand list is worth more per probe than affix sampling: uber
(2,698 resolved) and robinhood/visa pass A-D but need 3-7 account lines; paypal, slack, roblox,
cloudflare, yelp and HackerOne's own `security` handle have **no authorization sentence at all**;
playstation has the sentence but names no origin.

**Each `?format=json` fetch costs ~4.7 s from the scout sandbox**, so budget probes accordingly
(335 took ~26 min). Background probing is not usable here: a `background=true` probe exited `-1`
after 144 s with no output and no records written — run probes in the foreground with a bounded
budget and flush each row to a JSONL file so a timeout keeps the work.
