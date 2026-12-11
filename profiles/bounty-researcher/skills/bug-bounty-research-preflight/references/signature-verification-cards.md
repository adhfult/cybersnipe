# Cards whose claim is "signature verification can be bypassed"

Applies to HMAC/token-verification SDK cards (Stripe, webhook receivers, JWT libs). The claim almost
always dies, so the deliverable is a *falsification with a sensitive harness*, not a narrative.

## Read the parser and the digest domain as one unit

Four questions, each answerable at file:line:

1. Is the timestamp (or any header field) inside the MAC input? Interpolate check: `"%d.%s" % (ts, payload)`
   before `hmac.new`, not after.
2. Are the signature candidates compared against a digest recomputed from the *same* parsed values?
   A parser that returns `(t, sigs)` and a verifier that recomputes over `t` cannot be given a second
   `t` by the header — that is the whole "multiple `v1=` + attacker `t`" hypothesis, and it is false.
3. Is the payload decode→encode round-trip identity? For strict UTF-8 it is (measured 1060/1060);
   for `bytes.decode('utf-8')` + `.encode('utf-8')` no normalisation is applied. If the code calls
   `json.dumps`/`.strip()`/`unicodedata.normalize` between verify and parse, that is the bug.
4. Is the comparison constant-time with a length short-circuit that still returns False?

## Harness shape that a reviewer will believe

- Import the **shipped bytes**: copy the module into a package dir, stub only non-security imports,
  and print every real file's sha256 in the build step.
- Freeze the clock by replacing the module's `time` attribute with an object whose `time()` returns a
  constant (`W.time = FakeTime`). A test seam, not an edit — the shipped file stays byte-identical.
- One row per shape: positive control, wrong secret, tampered body, multi-candidate rollover,
  `v1` before `t`, duplicate `t`, whitespace, empty candidate, non-int `t`, non-ASCII body,
  `bytes`/`bytearray`, BOM, invalid UTF-8, and **end-to-end forged event through `construct_event`**.
- Instrument instead of re-implementing: wrap `module.hmac.new` to record the exact `msg` and
  `module.json.loads` to record the exact parse argument, then assert
  `msg == b"<ts>." + raw_body` and `parse_arg is raw_body`. That is the "digest covers what is
  consumed" proof, and it also surfaces benign value collisions (BOM, trailing whitespace, duplicate
  keys, `\u` escapes) with distinct digests — state that the direction is safe: a signature pins one
  byte string, hence one value.
- Mutation table, one span per mutant, each asserting at least one flipped row: remove the compare,
  remove the tolerance, take the last `t` instead of the first, drop the timestamp from the MAC. A
  mutant that flips nothing means the harness is blind, not that the code is safe.

## Diagnostics that look like findings and are not

- Error strings that echo attacker header metadata *and* configured-secret facts (length, last four).
  Grade it twice: (a) search the CHANGELOG for the feature — `Improve webhook signature verification
  error messages` marks it deliberate; (b) grep the shipped tests for an attacker-model assertion
  (`An attacker-selected mask must not expose more than the last four characters`). 16 bits of a
  128-bit secret with no transmission channel is not an invariant break.
- Non-ASCII in the signature header making `hmac.compare_digest` raise `TypeError`, or invalid UTF-8
  raising `UnicodeDecodeError` before verification: unauthenticated 500, fails closed. Record as a
  robustness observation, never as a candidate.
- Future timestamps accepted because tolerance is past-only: `t` is inside the MAC, so the attacker
  cannot choose it.

## Reachability first for "credential handling" cards

`Authorization: Bearer <options.api_key>` fed from developer config has no attacker input path; say so
at the trace step instead of building a redirect harness. If you still measure redirects, expect
`requests` (2.32.x) to strip `Authorization` on host *and* port change while non-credential headers
survive — the surviving header is your "second leg really happened" control.
