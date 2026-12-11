# Probe-harness pitfalls (learned on live-surface cards)

One rule per lesson. Each cost a real send or a real evidence artifact.

## Never put a send loop at module scope in a helper you might import

A gate script with `PROBES = [...]` and a `for` loop at module level fires every probe on
`import` from any other script, not just when run directly. On a card that says "exactly three
requests", importing the module to reuse its `reserve_slot()` sent a fourth, duplicate GET and
overwrote the first capture. Always wrap the loop in `def main()` and guard with
`if __name__ == "__main__":`. Reuse only pure functions (`parse`, `one`, `reserve_slot`) by
import — never a module whose body has side effects.

## Name captures per send, not per URL

`captures/<slug>.raw` where slug derives from the URL means a retry or duplicate silently
overwrites the earlier bytes. Include a monotonic send index or the send timestamp in the slug
(`g3-p0-3-manage-again`), and keep the per-send journal (`index.jsonl`) as the journal of record:
write `body_sha256` + a `body_preview` into it for every send, so classification never depends on
a .raw file that might have been clobbered.

## Classify a stale-gate refusal from the journal, not the raw file, and compute the timestamp in code

Parse the printed age out of each row's `body_preview`, then
`verified_at = request_ts - age` with `datetime`/`timedelta`. Hand arithmetic across a
`1 day, 5:55:43.596044` string is where errors enter the ledger, and a ledger with a wrong derived
timestamp is worse than no timestamp. To claim "byte-identical apart from the age", redact only the
age (`re.sub` on the `age ... >` span) and hash the remainder — that is the checkable version of
the claim.

## When the gate is closed and the derived `verified_at` has not moved, stop sending

Four sends in ninety seconds prove the class. A frozen `verified_at` is arithmetic the target
cannot influence, so extra GETs buy nothing and spend the card's attempt ceiling. Write the ledger,
state the exact unblock condition (which field must change and to what), and finish.

## The printed age's fraction is already microseconds — do not scale it

A refusal reads `age 2 days, 13:09:51.962384`. `962384` is 962,384 microseconds, not a
millisecond count. Passing it as `microseconds=frac * 1000` shifts every derived `verified_at`
by ~16 minutes, and because each send prints a different fraction the six derived values spread
over ~733 s instead of collapsing to one instant — which reads as "the gate clock is moving"
when it is not. Parse with `int(frac.ljust(6, "0")[:6])` and assert the span across sends is
milliseconds. A 2 ms span is the proof that `verified_at` is one frozen instant.

## Audit cookie compliance against the request builder, not the response headers

A log that records *response* headers will contain `set-cookie` from hosts that set one on any
visit (HackerOne does). Failing a "no cookies" invariant on that key flags a compliant run as
non-compliant. Assert instead that the request template contains no `Cookie:` line and that the
client has no jar; a received `Set-Cookie` that is never stored or replayed is not a sent cookie.

## A fresh scope-record mtime with a frozen `verified_at` is the escalation evidence

If `researcher-scope.json`'s mtime is seconds before your first send but `verified_at` is days
old, the host *did* renew the record for this tick — it bumped `notes`, `grant_expires_at` and
the mtime, and left the only field the freshness gate reads untouched. That split is stronger
than any number of repeat probes: it proves `grant_expires_at` renewal is insufficient and names
the exact field to move. Put the delta (`mtime -> first send`, e.g. 58.3 s) in the ledger and the
completion metadata, and do not re-probe to "confirm" it.

## Assert every figure in the ledger against the artifact before closing

Transcribing timestamps and gaps into a table from a truncated tool output produced four wrong
gaps in one ledger. Write a claims script that recomputes each quoted number from the journal
and exits non-zero on mismatch, run it as the last action, and report the check count
(`72/72`) so a reviewer knows the prose is machine-tied to the evidence.

## Cross-origin postMessage/opener harnesses (measured on the Jitsi iframe-API card)

- **Do not drive a hostile sender through the target's own transport library.** `postis` buffers every send
  until its `__ready__` handshake is answered by its configured target. When the app window is top-level its
  target is `window.opener || window.parent` = **itself**, so an attacker iframe never gets a reply, its buffer
  never flushes, and under `--virtual-time-budget` the 50 ms retry loop spins forever until the tool times out
  (measured twice). A real attacker writes the wire envelope by hand —
  `{postis:true, scope, method:'message', params:{type:'event', data:{name,data}}}` — which needs no handshake.
  Keep the library for the *target* side only.
- **Replies prove a read-back limit worth stating.** `postis.send` always posts to `opener||parent`, so a sender
  that is neither receives **no** response: a `capture-largevideo-screenshot` request executes and the data URL
  goes to the meeting window itself. Score the attacker's `responses==0` explicitly — "the command ran" and
  "the attacker read the result" are different findings.
- **Use real-time runs (`Popen` + sleep + terminate), not `--dump-dom --virtual-time-budget`, whenever popups are
  involved.** Popups are not scheduled reliably under virtual time and never emit their beacon. Have every window
  `fetch('http://127.0.0.1:<collector>/c?role=…&data=…', {mode:'no-cors'})`; the collector's rows observe *both*
  the top-level and the framed/opened page from one browser run, which `--dump-dom` cannot do.
- **Pass `--no-proxy-server` and strip `http_proxy`/`ALL_PROXY` from the child env**, or Chromium sends the
  loopback beacons through the `unix:` scope-proxy socket and they vanish silently.
- **`/usr/bin/chromium` may be a wrapper that dies on a missing `/etc/chromium.d`** (`.: cannot open
  /etc/chromium.d/*`). Use `/usr/lib/chromium/chromium` and check `--version` before blaming the harness.

## Importing a shared helper is not a reason to keep the loop reachable

Corollary of the first rule: if a second script needs the sender, split `send.py` into a library
module (`no side effects`) and thin CLIs. Verify with
`python3 -c`-free means — read the module and confirm every top-level statement is a
`def`/`import`/constant.
