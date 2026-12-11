# Getting an external model to review an autonomous system

When the owner asks for a second opinion on a large system ("have <strong model> review the
whole tool"), the value is in the critique's *specific claims*, not its prose. This is how to run
that review so it produces actionable defects rather than a summary you already knew.

## Brief it like a code reviewer, not a stakeholder

A vague brief gets a vague answer. The brief must contain:

- **What the system is supposed to be**, in one paragraph, including the terminal artifact.
- **The hard constraints it may not suggest violating** (authorization boundaries, no
  credential use, human approval gates). Without this the review recommends exactly the
  shortcuts you have already ruled out, and you spend the session re-litigating them.
- **The honest current state**, including the embarrassing parts — "zero findings across a dozen
  runs", "two stages have never executed". A review told the system works will critique the
  plumbing; a review told it does not will critique the design.
- **The file map** with one line per file, so it reads the load-bearing code first.
- **Explicit questions**, numbered. "Why does this keep producing zero findings?" beats "what do
  you think?".
- **Permission to say something is unworkable.** Otherwise you get hedged advice.

## Run it detached and read the artifact, not the console

A full-codebase review is minutes-to-hours of model time. Launch it writing to a file and poll
the file, rather than blocking a tool call on it. Check the invocation with a trivial prompt
first: a flag the CLI does not accept (an unknown toolset name, a wrong reasoning-effort value)
fails with a terse `invalid_params` that tells you nothing about which flag was wrong — bisect by
adding flags one at a time.

## Verify the claims before acting

A strong reviewer is usually right about *defects* and often overstates the *severity* of things
you reported to it. Both directions need checking:

- **Reproduce each defect claim yourself.** A review that says "the proxy forwards unchecked
  bytes after the first request" is a concrete claim you can test in a few lines. Confirm it
  before rewriting anything, and say which claims you confirmed.
- **Re-check its correction of your own findings.** If it says your "confirmed SSRF" was a mocked
  harness, look at the harness. In this session that correction was right: the script replaced
  `fetch` and rewrote the hostname, so it proved an interpretation, not the implementation. Accept
  the correction and restate the finding at its true strength.
- **Ignore advice that violates the constraints** you supplied, even if it is technically sound.
  A review that recommends bypassing an anti-bot layer has stopped being useful at that point.

## What a good review actually surfaces

Recurring shapes worth expecting, because they are easy to miss from inside:

- **A veto in the instructions that the gate does not share** — the role is told a fix is
  required, the submission gate accepts no fix, so real findings get discarded.
- **A capability gap masquerading as a null result** — no runtime for the target language, so
  every PoC is a reimplementation and every negative result is unproven.
- **Selection failures counted as research failures** — candidates that could never have paid
  were researched anyway.
- **A continuation/feedback loop that destroys distinctions** — treating "confirmed", "real",
  "unreproducible" and "not payable" as one settled state loses the difference between a
  candidate awaiting review and genuinely rejected work.
- **Enforcement that authorizes once and then relays** — see `egress-proxy.md`.

## Report it to the owner as a plan, not a book report

Give the verdict in one sentence, then the defects you confirmed and fixed, then the prioritized
list with what each item buys. Do not reproduce the review's prose. When the review's bottom line
is "no redesign guarantees a payout", say that plainly — the owner asked for an honest opinion and
softening it wastes the exercise.

Save the full text under the project (`reviews/`) so later sessions can re-read the reasoning
without re-running the model.
