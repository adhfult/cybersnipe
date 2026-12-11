# Continuation blocks can be stale

A CONTINUATION block in the scout task body is generated from the *previous* scout handoff, not from
the current state of the research card that consumed it. By the time you run, that research card may
already be `done` with a verdict on every lead.

## Rule

Before obeying "CONTINUE PROGRAM X", call `kanban_show` on the research card that carried those leads
(the previous scout run's summary names it). If it is `done` and its comment/run metadata records a
verdict per lead (CONFIRMED / REFUTED / UNTESTABLE with the deciding measurement), the leads are
**settled**, and the task body's own escape clause applies: *"Only select a new program when ... the
leads are settled."* Creating another card would re-run measurements already in that case's `ledger.md`.

## How to record it

- `handoff.json` gains a `continuation` object: block offered, decision (`declined - leads are settled`),
  the verdict evidence with card id + timestamp + request counts, and the researcher's own
  next-action sentence when it says not to retry.
- `lead_settlement.md` opens with the settled lanes and their measurements so nobody re-derives them.
- The completion summary states plainly that the continuation was declined and why.

## When to obey it instead

Obey the continuation when the research card is `blocked`, `ready`, `running`, or completed without a
per-lead verdict (e.g. it ran out of runtime, or the verdicts are "unmeasured"). A stale block is the
only reason to decline; a live one is the whole point of depth.
