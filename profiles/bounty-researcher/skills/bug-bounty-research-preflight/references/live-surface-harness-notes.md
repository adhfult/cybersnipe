# Live-surface harness notes (scope-proxy sandbox, no source)

Learned on Hyatt `t_8c0caab8`; applies to every "no source, live surface" card in this pipeline.

## 1. Pin the *decoded entity body*, never the raw socket capture

A raw capture keeps `Transfer-Encoding: chunked` framing, so `sha256(raw)` != `sha256(body)` and byte
offset N in the capture does not address byte N of the document. Capture both, and derive offsets from
the decoded body:

- `probe.py`-style send → dechunk in the parser → write `<tag>.body` (exact entity body).
- Record in `.json`: status, `len(body)`, `sha256(body)`, header order, capture ts.
- Re-verify at the end with a script that recomputes sha over every `.body` and asserts equality with
  the `.json`. Report `N/N match` in the ledger; a mismatch means the pin is wrong, not the site.
- Cite offsets as `@1234 \`exact substring\`` and verify them with a needle script that does
  `body.find(needle)` and prints the offset, not by eyeballing a `grep` hit.

## 2. Blanket-filter `403` vs per-record check — the control that separates them

A zero-byte `403` on an identifier route proves nothing about per-record authorization. Always send
the **nonexistent-path control** in the same run (e.g. `/App/no-such-route-xyz`):

- identical status, headers and body sha ⇒ a path-scope auth filter sits in front of routing; the
  identifier never reaches the fetcher. Class = **WALL (fails closed)**, not CONFIRMED and not REFUTED.
- a *different* status/body for the real route than for the nonexistent one ⇒ the request reached the
  real handler; only then does an identifier-vs-control divergence mean anything.

Also confirm the filter is not an outage by hitting one whitelisted non-record endpoint (`/isLogin`,
`/messageBundle`, a static asset) and getting a non-403.

## 3. The scope proxy refuses path-confusion shapes — by design

`/run/scope-proxy/proxy.sock` rejects, before egress:

- `denied by scope proxy: invalid destination: destination path must not contain dot segments`
- `… must not contain backslashes, percent-escapes, semicolon parameters or empty segments`

So auth-filter-bypass via `..`, `..;`, `%2f`, `//` is **unmeasurable in this harness**, not refuted.
Record it as a capability limitation in the ledger instead of concluding anything about the filter's
robustness. These refusals are `text/plain`, no origin `Server`, `elapsed_s` ≈ 0 — do not count them as
target requests; state "N addressed, M egressed".

## 4. Distinguish a live grant from a stale proxy before concluding a wall

- `403 destination not in scope: <host>` with `text/plain` and no origin headers = proxy refusal, no
  egress. Not an observation about the target.
- A branded HTML `403` with origin headers (`Cipher`, `Source-Country`, `Set-Cookie`) = the *origin's*
  own refusal (bot management / WAF). That is a real observation and is class WALL.
- Compare socket mtime to `researcher-scope.json` `verified_at`: socket newer than grant ⇒ freshly
  re-provisioned, expect it to work. Socket older ⇒ proxy predates the grant.

## 5. Bot-management denial (Akamai et al.) is a wall, not a cookie problem

Same-size multi-language "your browser did something unexpected" page on `/`, `/robots.txt` **and**
`HEAD` ⇒ datacenter-IP / client-fingerprint denial for the whole host. Do not rotate UA, headers, TLS
or IP to get around it: defeating a security control is out of scope and is not "authorized conduct".
Record the host as WALL, and the hypotheses that depended on it as UNMEASURED (never "clean").

## 6. Derive routes only from served bytes, then state the derivation

Order that worked: `robots.txt` → root redirect (`Location`) → the app shell → first-party bundle.
From the bundle, extract with offsets: the API base constant, every `$http.get(...)` (GET is in-grant;
`$http.post(...)` is not — say so and do not test it as intended behaviour), client routes carrying
identifiers (`/detail/:num/:nbk/:prop`), and the "otherwise('/login')" default that shows the app
expects a session.

## 7. Report inventory honestly

Give: total sends, methods, how many addressed vs egressed, status histogram, first/last send ts, and
the send-start spacing rule. Completion timestamps can compress a gap when one response was slow —
prove spacing with `start = ts - elapsed`, don't claim it from the timestamp deltas alone.
