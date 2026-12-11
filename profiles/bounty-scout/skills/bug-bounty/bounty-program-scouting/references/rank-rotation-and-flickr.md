# Rank rotation, the account-predicate false positive, and the flickr lane (2026-11-26T06)

## The eligible array is re-ranked every tick — a prior tick's "rank N" is not comparable

Measured: deribit was reported as "shortlist rank 102" in the 05:25Z handoff (`t_4e8c689d`) and sat
at **152** in the 06:20Z array; flickr was 71 and `has_live_surface: false` in both. The array is
rebuilt from a rotating 600-program cash screen each tick, so quoting a prior rank, or assuming
"deribit was the best survivor, therefore everything above it was killed", is wrong one tick later.
Re-screen by *class*, not by remembered order: refetch all `eligible[]` policies (153 handles, ~2.5
min at 0.2 s spacing, 0 failures reproducible) and apply the predicates to this tick's bytes.

## A broad account regex over-kills: separate *requirement* from *restriction*

`Only interact with accounts you own or with explicit permission of the account holder` is in
**deribit** (a program this pipeline carded and ran) and in **flickr**. A predicate matching
`accounts you own` therefore kills half the file for no reason — it cost the prior tick flickr (rank
71, 175 resolved) while keeping deribit (rank 152). Screen on *requirements* only:
`create (a|an|your|new|test) account`, `sign ?up`, `register`, `@wearehackerone`, `claim|request
credentials`, `self-regist`, and the identifying-header patterns (`X-H1`, `X-HackerOne`,
`*_yourh1username`, `User-Agent … username`). Restriction lines go in the card body, not the kill
list.

## flickr is carded — do not re-card (`t_cffac965`, 2026-11-26T06)

`hackerone.com/flickr`: open, `offers_bounties: true`, **175 resolved**, usd, 4,780-char policy,
pure-ASCII-safe except two U+2019 apostrophes (see below), no clearance/agreement gates, no alias,
no identifying header. Safe harbour is the standard sentence. **Zero `$` anywhere** — the bounty
table lives in the structured scope (unreadable), so amounts are unstated; quote `Time to bounty
(from triage) - 14 business days` + the award line and lean on the 175 resolved reports.

The only Flickr host in prose is `www.flickr.com`, inside the policy's own in-scope carve-out
`HTML listed at https://www.flickr.com/html.gne is legitimate usage in text inputs. … Any HTML that’s
not outlined at that URL however is fair game.` — that carve-out is the card's H2 lead (test text
inputs for tags outside the listed set; `Self XSS` and content spoofing without HTML/CSS control are
out of scope). Policy floor also pre-kills DoS, unauthenticated CSRF, clickjacking without sensitive
actions, hostname/IP disclosure, leaked end-user API keys on non-Flickr repos, Weglot key reuse.

The shortlist flag says `has_live_surface: false` because its host extractor only takes `https://`
URLs from a scope table; the policy still names the product host. This is the same class as
torproject/vodafone_oman — sweep live=false entries before declaring a null tick.

## Substring-check quotes against the bytes: U+2019 breaks an otherwise perfect quote

The html.gne sentence uses a curly apostrophe (`that’s`). A hand-typed straight `'` failed
`assert quote in pol` on the first build. Write quotes by slicing them out of the policy string, or
copy the exact codepoint; `repr(pol[i-120:i+340])` around the anchor word is the fastest way to get
the true characters.

## The dispatch body can truncate a continuation block entirely

The hourly task body is cut at ~4,300 characters in the user message ("[truncated, N chars omitted]")
and at ~1,200 in `worker_context`; a `CONTINUATION` block appended at the tail is invisible. Record
that as a limitation in `handoff.json` (not as "no continuation"): name the previous scout task, its
`research_card_created`, and that card's terminal state. When that card is `done` with all
hypotheses refuted at their predicates, the leads are settled and the body's own fallback clause
authorises a fresh selection.
