# Card bodies that survive dispatch

Measured 2026-12-03 on Doppler: a source-only card (`t_9b001daf`) whose body said
"SOURCE-ONLY. Do NOT contact api.doppler.com, dashboard.doppler.com, doppler.com" was blocked twic
by the researcher's own dispatch gate with
`retired lane: unauthenticated live-surface probing with no active-testing grant` — before the
researcher read the body, and with no scope.json of its own yet. The body was source-only; the
vendor hostnames it *mentioned in order to forbid* were enough.

Rule: a source-only card body must contain **zero target-host strings**, even inside a prohibition.

- Say "make no network request to any <product> endpoint", never the hostnames.
- Keep the program's HackerOne URL — it identifies the program and is not a target.
- Express code locations as `org/repo` slugs and repo-relative paths. Put byte URLs
  (`raw.githubusercontent.com/org/repo/<ref>/<path>`) in comments, not in a pseudo-"do not" clause.
- If a card is blocked pre-execution, do not read it as a verdict on the leads: nothing was tested.
  Create a replacement card with a fresh case dir (`research-<prog>-v2`) so stale files from the
  blocked case cannot be mistaken for work, and leave a one-line comment on the old card naming the
  successor.

A pre-execution block still costs a selection, so the cheapest fix is writing the body clean the
first time. Gate behaviour is inferred from two observations, not from source: re-measure if a
clean body is blocked anyway, and record the exact block text in the handoff.
