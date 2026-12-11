# Fallback program screening (source-only lanes)

Two mistakes cost real ticks. Both are avoidable in one read each.

## 1. The shortlist's `has_source` / `source_repos` does NOT mean "source-only reports are bounty-eligible"

Read the policy for explicit source-analysis exclusions *before* carding a source-only fallback.
Measured examples (2026-11-22, both from the same shortlist that lists the repos as in-scope):

- **enjin** lists `enjin/indexer` and does accept indexer reports, but only with production impact:
  "We are willing to accept reports about the Enjin Indexer ... However, that is on basis that you are
  able to demonstrate an exploitable, reproducible, vulnerability that impacts one or more of our
  production environments." plus "We will not accept any reports revolving around code analysis,
  issues (including vulnerabilities) with running the indexer locally ... as the source code is
  provided out of behavioural transparency." → a locally-reproduced source finding is disqualified;
  every valid path needs live testing, hence a grant.
- **plaid** lists `plaid/pattern` and `plaid/plaid-openapi`, but its scope section says "Any
  domain/property of Plaid not listed in the Scope, including data repos such as GitHub, PasteBin,
  etc. may be accepted at Plaid's discretion but is not guaranteed." → discretionary, not eligible.

Rule: a source-only card is defensible only when the policy (a) names the repository, (b) makes an
SDK/library finding bounty-eligible without demanding production impact, and (c) does not exclude
"code analysis". Quote all three sentences in the handoff before carding.

## 2. A continuation block whose "why it is still open" text is a rejection rationale is settled

Stripe's block (O1–O5) read like open leads but each entry's *why it is still open* line was the
rejection reason ("Deliberate, documented diagnostic", "no state change, no bypass", "fails closed",
"the attacker cannot choose t"). Two ticks spent a card on it before that was noticed.

Before carding a continuation: open the prior research card (`kanban_show <id>`), read its ledger
section that lists the hypotheses, and compare. If the block's leads match that list, they are
closed — say so in the handoff (`continuation.status = settled_no_open_lead`) and do not re-run them.

## 3. Falsify by reading before paying for a card

Four SDK signature-verification implementations were falsified this tick at ~10 minutes each by
reading, which is cheaper than a 45–90 minute researcher card. The pattern that decides it is always
the same: is the attacker-controlled token inside the MAC, and is the parse/compare length-safe and
total? If yes for both, the seam is dead — record the anchors and move on.
