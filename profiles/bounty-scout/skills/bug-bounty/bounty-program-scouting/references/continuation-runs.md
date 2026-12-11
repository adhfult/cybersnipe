# Continuing a program across runs

A CONTINUATION block is the only case where the shortlist ranking does not decide the run. These
rules keep the second and third continuation from producing the same nothing as the first.

## Read the leads for their settlement status, not their topic

Each carried lead is already labelled by the researcher as one of: refuted, traced, UNTESTABLE,
UNMEASURED. Split them before writing the card:

- **refuted / traced** — settled. Put them in a "settled, do not re-open" section with the
  file:line evidence. Re-listing them as open work is what makes a third run repeat a second run.
- **UNMEASURED** — open. Convert each one into the *single cheapest discriminating request* and
  name that request in the card. "The allowlist lives outside the repo" is not a task; "one
  anonymous GET with a synthetic id, read status + Location" is.
- **UNTESTABLE (0 bytes, no request reached an origin)** — the prior run measured nothing. Treat
  it as open but demand a status line this time: a lane may be parked as UNTESTABLE only with the
  exact status/behaviour that walled it.

State in the card that a further "unmeasured" outcome is not acceptable. It is a fair, explicit
budget rule and it converts a vague lead into a decision either way.

## Check the payability gate before repeating a source-only lane

Read the policy's source-code section for a live-PoC requirement before re-issuing any
source-reading hypothesis. Verbatim example (deriv): "For findings based on source code in our
GitHub repositories, we'll need a live PoC on an in-scope asset." Where that clause exists, an
offline refutation can never become a payable finding, so a continuation that only re-reads
dist bundles is mechanically incapable of producing anything. Say that in the card.

## Re-check the pin; a changed repo posture is a new lead

Fetch the org/repo state again rather than reusing the old pin. Two cheap GitHub calls added real
testability to a stalled "stale build divergence" lead: the repo was **archived** (so the pin is a
frozen baseline) and `releases/latest` gave a real `tag_name` (`production_V20260722_0`,
published 2026-07-23) to diff the live bundle against. Record the pin as an addition, and say
explicitly that the case's existing offline artifacts remain primary for carried file:line
traces — re-pinning to a different ref silently breaks every line number in the leads.

## Widen the asset list from the policy itself

Carried leads typically cover one or two hosts. The policy's own business/asset list usually
names more. In deriv's case the leads had touched `oauth.deriv.com` and `app.deriv.com` only,
while the policy also named `api.deriv.com`, `cashier.deriv.com`, `smarttrader.deriv.com` and
`app.deriv.com/bot`. Name the unmeasured ones in the settlement notes, with the reason they are
worth a request (public API docs hosts are the most likely unauthenticated 200 in a program whose
app is login-gated). Never invent a concrete host for a wildcard entry such as `*.deriv.cloud`.

## Same case dir, always

Re-use `dir:/var/lib/hermes/bounty-workspace/cases/research-<program>`. The leads' file:line
traces, the offline artifacts and `poc/` only resolve if the new card binds the directory the
previous card wrote to.
