# Workable-program screens (applied in rank order, stop at the first pass)

Rank 0 of the shortlist is not the first *workable* program. Walk the eligible array in order and
apply these screens to the policy text itself. Each screen is grounded in a verbatim sentence; a
program that fails any one of them cannot host a research card the pipeline can finish.

## 1. Cash screen (the shortlist already did this, re-check only on doubt)
`offers_bounties` lies. Examples seen live: ruby (no monetary rewards at all), nextcloud (suspended).
Grep the policy for "without monetary rewards", "do not offer monetary payouts", "temporarily
suspended", "swag" and confirm a currency figure exists.

## 2. Exact-origin screen
Structured scope (`/scopes`, `policy_scopes`) is a JS shell; the in-scope hosts must come from policy
prose. Wildcard-only scope (`*.grammarly.com`, `*.coda.io`) fails: the handoff schema needs a bare
`https://host`, and promoting a wildcard to a guessed host is inventing an origin. A policy that
defers scope to the "Scope" tab (snapchat) also fails - the tab is unreadable, so no verbatim quote
exists.

## 3. Authorization screen
A payout table is NOT testing authorization. Require an explicit sentence, e.g. Enjin's "activities
conducted consistent with this policy to constitute 'authorized' conduct under the CFAA" or Deriv's
"Any activities conducted in a manner consistent with this policy will be considered authorised
conduct". PortSwigger pays well but has none, so `active_testing_evidence` cannot be filled.

## 4. Autonomous-path screen
Reject anything whose policy requires creating an account, a trial portal, or an @wearehackerone
identity before the interesting surface opens (superhuman, hubspot, databricks, affirm-style signup
flows when the finding class needs a session). Our authorization is GET/HEAD read-only, so an
account-gated app is unreachable even if the account is free.

## 5. Research-model screen
Reject programs that refuse code analysis outright (enjin: "We will not accept any reports revolving
around code analysis") and programs that forbid the live leg for the OSS they publish (vercel: "Do not
run proof-of-concept testing or active exploitation against live Vercel services"). The card contract
needs both a file:line trace and, per most policies, a live PoC.

## 5b. Freshness screen
Before selecting, check the board's recent scout handoffs for the same handle (and for `research-<handle>`
cards). Phabricator, 8x8, priceline, udemy, basecamp were all already consumed.

# Verbatim-quote hygiene
Store quotes by slicing the fetched policy text, never by retyping them. Two traps:
- Curly apostrophes: "we’ll need a live PoC" != "we'll need a live PoC". A retyped quote silently
  fails verification.
- Multi-line scope blocks: a quote that skips a line is not a substring. Slice one contiguous block,
  or a single named line ("- Websocket API on deriv.com (see api.deriv.com)").

Always finish with a check that every quote in handoff.json is a substring of the stored policy:

```python
pol = json.load(open('deriv.json'))['policy'].replace('\r','')
print(all(a['quote'] in pol for a in handoff['selected']['in_scope_assets']))
```

# Grant check when the module is missing
`python3 -c "...has_grant..."` is blocked by single-query mode, and `scripts/` is often absent, so the
prescribed check raises ModuleNotFoundError. That is an *unrunnable leg*, not a denial: record it in
`selected.grant_check` as `unrunnable` with the error, still declare `in_scope_assets`, and still
create the card. Prefer a program that is BOTH live and source-pinned - then the source leg finishes
even if the live leg is walled.

# Live-leg header requirements
Some policies demand an identifying header per request (deriv: `X-HackerOne-Research: <H1 username>`,
enjin: `X-H1-Username`). The scope client's `get(url, headers=...)` can send it; with no HackerOne
account, send a truthful pipeline identifier and record the deviation in ledger.md instead of
inventing a username.
