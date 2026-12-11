# Harness hygiene for bounty probes

Lessons from live unauthenticated-GET runs where the harness, not the target, produced the
scariest numbers.

## Timestamps
Record `sent_at` immediately before `sendall`, alongside the call-time `ts`. A call-time stamp
taken before the rate-limit sleep makes a correctly spaced run (≥5 s) look like a 0.2 s-spaced
violation in your own compliance audit. If you only notice afterwards, re-instrument and run a
short measured window (4–6 requests) rather than claiming a rate you cannot evidence.

### Sleep to `floor + margin`, not to `floor`
Writing the lock timestamp at the **planned** instant while the audit measures the gap at the
**actual** `sendall` leaves a few milliseconds of skew, so an exact 5.000 s floor produces
sub-floor rows (measured: 4.993 s and 4.997 s, 7 ms and 3 ms short). Those are indistinguishable
from a real rate breach in the audit and force a disclosure nobody needs. Sleep to `floor + 0.25`
instead: the post-fix population then reads 5.247 s. Keep the two populations **separate** in the
verifier — print pre-fix breaches as `RECORDED DEFECT` and fail the check only on post-fix rows —
so the defect stays visible without either hiding it or blocking an otherwise clean run.

## One send-lock, or the spacing silently breaks
Batch runners that fan out beat the rate limit even when every single call looks compliant.
Serialize every send through one `flock` file plus a `.last.send` stamp written **after** the
request completes; then a batch and a one-off script cannot overlap.

## Modelling a captured handler
- Echo the **raw** query substring, not the decoded value. If the vendor passes `utm_source`
  through percent-encoded (`zq%22break%22zq`), decoding it in the fixture manufactures an
  injection that the real handler does not have.
- Copy field names, status codes, error bodies and `Vary` lists verbatim from the capture, and
  put the source body's sha256 in the harness README so the model is auditable.
- Store only synthetic record values. A model that embeds captured vendor data turns a harmless
  fixture into a data-handling problem.

## Cache-key confusion: the two-sided test
For one URL, both halves must hold before you claim anything:

1. A header **absent** from `Vary` must leave the body byte-identical (otherwise it is an unkeyed
   input that actually varies content → candidate).
2. A header that **does** change the body must appear in `Vary`, and the two requests must map to
   distinct keys under the response's own `Vary` list (the correctly-keyed control).

`Cache-Control: max-age=…` is not evidence of storage. `X-Cache: MISS` on every capture, or a
`Set-Cookie` on the response, means nothing is held in the shared cache and no poisoning is
demonstrable — say so instead of implying a stored body.

## Exit codes that mean something
A verifier that only checks "request returned 200" proves nothing. Assert on data content (a
field that must not be public, a marker string that must be absent, a JSON value that must parse
and equal its input), and ship a `--mutate` mode that flips the model into the predicted flaw. If
`--mutate` still passes, the checks are vacuous.
