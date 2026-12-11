# Live unauthenticated runs: grant liveness, out-of-scope redirects, mandated research headers

Measured on a deriv (HackerOne) card, 2026-12-04, four granted origins, GET only, 0.2 req/s.

## Confirm a live grant without sending a byte to the target

`CONNECT host:443` to `/run/scope-proxy/proxy.sock` returns `200 Connection Established` for each
granted origin when active testing is on, and `403 active HTTP testing is not authorized` when it is
not. Close the socket **before** the TLS handshake and the target never sees a request — the CONNECT
is a proxy handshake, not target traffic.

Measured: all four origins returned 200 on CONNECT; the first real `GET https://oauth.deriv.com/`
then answered `302 Location: https://deriv.com/`. Use this as the liveness check when the card's
STEP 0 is itself a target request: it separates "grant absent" from "target closed" before you spend
the first counted request.

## Never follow a target redirect to a host outside the grant

Measured on the same card:

| request | status | Location | consequence |
|---|---|---|---|
| `GET https://app.deriv.com/*` (incl. policy-named `/bot`) | 302 | `https://deriv.com/` | apex is unlisted → do not follow |
| `GET https://smarttrader.deriv.com/` | 301 | `https://dsmarttrader.deriv.com/` | unlisted host → do not follow |
| `GET https://oauth.deriv.com/<any path>?<query>` | 302 | `https://deriv.com/?<query>` | path dropped, query re-attached to a fixed host |

Record status, exact `Location`, and that the granted asset served zero application bytes. That is a
result ("no unauthenticated surface from this egress"), not a failed run — and it is different from
"asset absent": the grant was live and the host answered.

The oauth shape is worth naming: when the path is discarded and only the raw query is re-attached to
a **fixed** host, no `redirect_uri`/`state`/`app_id` logic is running on that host. A mutation matrix
would only exercise the edge redirect rule, so mark the binding hypotheses FALSIFIED-as-unreachable
rather than burning 40 requests. Probe it cheaply: real-looking `app_id`, nonexistent `app_id`, and no
`app_id` must be indistinguishable if the host is a pure redirector.

## Policy-mandated research header with no H1 handle in the sandbox

Policies commonly require `X-HackerOne-Research: [H1 username]` on every request. Sandboxes often
hold no H1 account, token or profile (check env, `$HOME`, `/sandbox/home`, `/etc` first). Then:

- send the worker's profile handle on **every** request — unlabelled traffic looks like a real user,
  which is exactly what the header exists to separate out;
- do **not** invent an H1 username;
- state the substitution in the first section of the deliverable, with the reason, so a reviewer can
  re-run with the correct value.

## Two harness details that corrupt evidence

- A per-process request counter restarts at 1 in every script, so evidence files get duplicated
  numeric prefixes across steps. Derive the number from the JSONL line count at import.
- Some proxies rewrite `Set-Cookie` values to `***` in responses. Cookie **flags** (`Secure`,
  `HttpOnly`, `SameSite`) survive and are reportable; name/value/entropy are not — say so instead of
  guessing.
