# Screening shortlist rows before spending a tick

## 1. A "covered" source row is not yet a workable row

`source_payability: covered` only says the structured scopes name *a* source
row. Check three things before treating it as workable:

- **Is the repo the program's own code?** Real examples: doppler's record lists
  `bugsnag/bugsnag-js` (a third-party repo referenced from an exclusion note),
  wordpress' record lists `codex.wordpress.org` docs sites as its covered basis,
  databricks lists `mlflow/mlflow` and `getredash/redash` (upstream projects whose
  findings route to those projects' own programs).
- **Does the policy pay for logic in *that* repo?** Read the source sentence, not
  the flag. enjin refuses code analysis outright; Tools For Humanity refuses
  anything "based solely on source code review without a working proof of concept
  … against the running production instance"; plaid's unlisted repos are "at
  Plaid's discretion but is not guaranteed".
- **Can the researcher build it?** The image ships python, node, go and ruby
  only. An iOS/Objective-C/Swift, Java/Kotlin, Rust or C target cannot be built or
  proven, so a finding there cannot be delivered however good it is.

## 2. Never infer a property's absence from one file

Absence of a string in a barrel file proves nothing. `world-vercel`'s
`createWorld()` in `src/index.ts` shows no `queueAuthMode`, but the queue object
comes in via `...createQueue(config)` and `src/queue.ts` sets
`queueAuthMode: 'skip'` with a written justification. Read the file that
*constructs and spreads* the object before writing a claim about its shape — a
card built on the barrel alone would have been wrong.

## 3. Read the authorization gate, not the subsystem

When the question is "is this reachable without auth", find the single function
that decides it (`authorizeQueueDelivery`, `ensure_*`, `before_action :…`) and
read that plus its caller. Reading 20 files of a large framework to look for bugs
is how the 25-falsified-hypotheses history happened; the gate is one function and
the answer is usually written in it, including when the answer is "deliberately
skipped, with the two compensating layers named".

## 4. Park live-only rows instead of carding them

If `scripts/active_testing_grant.py` is not mounted (no `scripts/`, no `state/`,
no `AUTHORIZATION.json` on the image), `has_grant()` cannot return True. Live-only
rows cannot be carded at all. Write `handoff.json` with `selected: null` and the
reason `no active-testing grant`, name the top-ranked program in a `parked` key,
and put the exact import error in the handoff — a card without the grant is
blocked at dispatch and burns the hour.
