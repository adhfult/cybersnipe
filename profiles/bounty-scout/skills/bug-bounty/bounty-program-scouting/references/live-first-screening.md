# Screening screen that actually works (live-first runs)

The shortlist's `eligible` array is ranked, but most top entries are unworkable for an
autonomous, unauthenticated, GET/HEAD-only run. Apply these three filters in rank order
and stop at the first entry that passes all three:

1. **Exact host in policy prose.** The policy text itself must name a bare `https://host`
   (no wildcard). Programs whose scope lives only in the HackerOne Scope tab are unworkable:
   the structured-scope endpoints return a JS shell unauthenticated, so you cannot quote the
   asset that authorizes contact.
2. **Explicit authorisation sentence.** Grep the policy for `authoris|authoriz|safe harbour|safe harbor`.
   A payout table is not authorisation. Typical accepted sentence: "All activities conducted in a
   manner consistent with this policy will be considered authorised conduct...". Programs that
   only describe *forbidden* activities (e.g. PortSwigger) fail this screen.
3. **Autonomous path.** At least one named host must be reachable without signup, login or
   email verification: public docs, an open banking/consent endpoint, a public `/register` or
   `/schema`, a marketing/login entry point. "Self-sign-up through X" + "create an account for
   the engagement" means the interesting surface needs a mailbox you do not have — skip.

## Recurring failure modes seen at the top of the list
- `offers_bounties=true`, 500+ resolved, huge max payout, but scope is in the Scope tab only
  (snapchat, bykea, enjin, eternal, anker, hypr-corp without credentials).
- Wildcard-only scope (`*.reddit.com`, `*.gs.com`, `*.wealthsimple.com`): host provisioning
  covers only apex/www of each wildcard domain, so name the apex you intend to test and say so.
- Sandbox/test-env programs (affirm, gocardless sandbox, notion) where the sandbox needs a
  signup you cannot complete; prefer the production hosts the policy explicitly whitelists for
  manual testing over the sandbox you cannot enter.
- "Manual testing only" clauses: a 0.2 req/s scripted probe is still scripted. Keep it to a
  handful of hypothesis-driven requests, no enumeration loops, and say so in the card body.

## Evidence to put in `selected`
Rank, policy sha256, `last_policy_change_at`, resolved count, researcher count, and one verbatim
quote per origin. If `has_grant()` is unrunnable (scout sandbox has no `scripts/` mount), record
"UNRUNNABLE — ModuleNotFoundError, not False" in the handoff and in the completion metadata rather
than parking the program: the host provisions the researcher's grant from `in_scope_assets`.
