# Building the egress proxy that enforces a scope

`authorize()` decides whether a destination is allowed; it cannot stop a socket.
This is the chokepoint that makes the decision binding, and the traps that make
a proxy look like it works while silently not working.

## Architecture that works without CAP_NET_ADMIN

Do not assume a veth pair or slirp/pasta is available. Verify first
(`ip link add ... type veth` fails with "Operation not permitted" for an
unprivileged user). What does work:

- The sandbox keeps an **empty network namespace** (`--unshare-all`, no
  `--share-net`): only `lo`, no route, no DNS config.
- The proxy listens on a **unix socket**; the sandbox reaches it through a bind
  mount. Bind the socket's **directory** (a socket file is not portably
  bindable) and require that directory to hold nothing else.
- Loopback TCP **does** work inside the namespace, which is what a browser
  needs — see the browser section below.

Verify the bypass is impossible, not just that the guard returns False:
`connect_ex(('1.1.1.1', 443))` must return non-zero (no route) from inside.

## Correctness traps (each one produced a plausible-looking wrong result)

- **Plaintext to port 443.** An absolute-URI `https://` request arrives as
  plaintext at the proxy; forwarding those bytes to port 443 makes the origin
  answer `400 The plain HTTP request was sent to HTTPS port`. Wrap the upstream
  socket in TLS for absolute-URI https requests. The client side may stay
  plaintext because it is a loopback/unix hop inside the sandbox.
- **Absolute-URI request line sent to the origin.** A proxy request line is
  `GET https://host/path HTTP/1.1`; an origin server expects `GET /path
  HTTP/1.1`. Rewrite to origin-form (preserving the query string) before
  sending, or every request 400s.
- **Redirects change the host.** A host commonly 302s to its `www.` form. The
  proxy must not follow redirects (the client does, and each hop
  re-authorizes), so the redirect target must be in the allowlist or the second
  request is refused. Add both names deliberately.
- **A tunnel hides the path.** Never authorize `CONNECT` in a path-restricted
  mode: the tunnel would reach any path on that host. Directory/read-only modes
  must require plain absolute-URI requests where the path is visible.
- **Authorizing the first request is not authorizing the connection.** After
  `authorize_request` succeeds, forwarding raw bytes both ways (`_relay`) lets
  the client send a second, unparsed request on the same keep-alive connection
  — an allowed `GET` followed by `POST /submit` yields one pacing call and one
  `allow` line for two forwarded requests. Forward only the declared body
  (`Content-Length`) of the single authorized request, then close; a further
  request must open a new connection and be authorized again. Test with two
  requests on one socket and assert the second never reaches the upstream.
- **Host-level allowlisting is not repo-level pinning.** Allowlisting
  `raw.githubusercontent.com` lets a task read ANY repository on it, not just
  the ones its scope pinned — a run pinned to one project fetched another's
  source because the host matched. When a scope names source assets, derive
  path prefixes from them (`/<owner>/<repo>/` for raw, `/repos/<owner>/<repo>`
  for the API) and require the path to start with one. Include a boundary
  character (trailing `/`) or a sibling repo sharing a name prefix passes.
  Leave the restriction off when the scope pins no assets, so a directory-only
  role keeps its plain host allowlist.

## Authorization order

Check the real scope first; only if it refuses, consult the narrow allowlist.
That ordering means a read-only mode can never widen target access, and the
audit log shows both layers per request:

```
deny   https://www.example.com/: active HTTP testing is not authorized   <- target scope
allow  https://www.example.com/                                          <- read-only allowlist
```

Keep the allowlist GET-only, exact-host, path-prefix bound, and reject query
strings, fragments, credentials, and non-443/80 ports.

## Browser traffic

Chromium's `--proxy-server` takes `host:port`, not a unix path. Run a loopback
TCP relay **inside** the sandbox namespace that forwards to the proxy socket.
The sandbox still has no external interface, so the relay remains the only way
out and every request through it is authorized. Verify from inside the sandbox
that an allowed host tunnels, a denied host and a non-443 port are refused, and
a direct external connect fails.

## Run it as a service, not a background process

An ad-hoc background process dies (for example when the supervisor restarts)
and leaves a **stale socket file**; every sandbox connection then fails with
`ECONNREFUSED` while the file still looks present. Install a systemd user unit
with `Restart=always`, `enable --now` it, and delete the stale socket before the
first start (the proxy should also refuse to replace a non-socket).

```
[Service]
ExecStart=/path/to/run.sh
Restart=always
RestartSec=3
```

## Audit the coverage, not just the guard

A proxy can be perfectly correct and still cover only part of the egress. Shell
traffic inside the sandbox goes through it; a worker's **tool-native** web access
(a gateway-side fetch/search/browser tool) may run outside the sandbox entirely
and never touch the socket. Nothing is misconfigured — the two paths simply do
not meet.

How to detect it: count audit lines before and after a run you know fetched
pages. A log that does not grow means the traffic went another way. Do this
before claiming scope is enforced.

How to report it: name the enforced transport and the uncovered one separately.
"Scope is enforced" is false when only shell traffic is covered; the true
statement is "enforced for sandboxed shell traffic; tool-native web access
bypasses it."

How to weigh it: the gap is harmless only while the role reaches nothing but
public, non-target pages. It becomes material when (a) the role is pointed at a
target asset, (b) the audit log is relied on as evidence — a log with holes
looks complete and is worse than none, or (c) rate limits matter, since the
bypassing path carries none and that is what gets an account banned.

Structural fix: remove the bypassing toolset from the role so the proxy is the
only way out. A prompt telling the worker to use the proxy is detection; a
missing tool is enforcement.

### Closing the bypass without removing capability

Removing the toolset is only safe if the role can still reach the network. Do it
in this order and verify both halves:

1. **Ask the role what it can use**, rather than assuming the toolset name maps
   to one tool: "list every tool you have that can fetch a URL, or say NONE".
   The answer usually names more than you expected.
2. **Classify each remaining path**, don't just delete the obvious one:
   - a browser tool that cannot start in the sandbox is already closed — remove
     it anyway so it does not become a bypass if the backend changes;
   - a server-side fetch that requires a task id and writes a visible artifact
     cannot fetch *quietly* — a real but visible leak, note it;
   - a generic deferred-tool dispatcher is only a bypass if the deferred set
     contains a fetcher — enumerate it before dismissing it.
3. **Prove the capability survived.** Re-run the same in-sandbox request through
   the proxy and assert a real `200` — a role that can no longer fetch anything
   is not a fixed bypass, it is a broken role.

Back up the profile config before editing it, and change the toolset list by
removing the exact line inside the `platform_toolsets` block only (a naive
substring replace can hit a `known_builtin_toolsets` entry and leave the tool
enabled). Read the list back afterwards.

Apply the same removal to other roles only when they start doing network work;
narrowing profiles nobody asked about is scope creep.

## Ship a working client into the sandbox

A worker with no egress will try to hand-roll the protocol and get it wrong: plaintext
`http://` on an allowlisted host, `CONNECT` tunnels in a path-restricted mode, missing `Host`
headers. Each attempt is correctly refused, the audit log fills with denials, and the worker
reports "the proxy denies everything" — which is true and useless.

Give it an interface instead of a description:

- a tiny `fetch.py` (`python3 fetch.py <url> [--save file]`) that speaks absolute-URI GET to
the socket and prints `STATUS` then the body, with distinct exit codes for refused (2) and
proxy-unreachable (3);
- the client module it imports, copied beside it;
- both installed into the **case directory** by the same tick that creates the directory, so
they are present before the card is created;
- the task body reduced to the two literal command lines.

Keep the installer tolerant: a missing source file must not stop the card being created.
Test that the files land in the case directory, and that the client refuses a non-`https` URL
and a query string locally rather than sending them.

Note that `execute_code` runs in a per-call temp dir, not the workspace, so "run fetch.py" in
an ad-hoc session proves nothing about the worker's environment — verify through a real card.

## A 200 is not a listing

Before blaming the worker for zero findings, fetch the source yourself and assert the body
contains the records it is supposed to enumerate. Many listings are client-side shells: a
`200` of a few KB with no handles and no embedded JSON, with the real data behind
`POST /graphql` or a `?page=N` query. A GET-only, query-free, no-CONNECT mode cannot reach
that, by design.

When that is the blocker, say so as a design constraint and offer the ladder: allow query
strings on directory GETs (cheapest, keeps GET-only and host-allowlisted), then a strict
body-allowlisted read query, then an operator-maintained seed list of handles. Verify the
worker's diagnosis by replaying its exact probes before choosing.

### Running the ladder: what each rung actually buys

Test the rungs against the real site before changing config, and test them in parallel —
the cheap rung often wins and the expensive one is often unavailable.

**Rung 1 (allow query strings on read-only GETs) usually works, and the win is a sitemap.**
A JS-shell listing is often still enumerated by its sitemap, which is server-rendered and
needs no login: fetch `/sitemap.xml` and expect an index of `?first=a` .. `?first=z`, each
returning thousands of record URLs. Confirm the body actually contains URLs before believing
it. Allow the query string but keep it **inert**: refuse one containing `://`, `//`, `\`,
`../`, `..%2f`, `%2e%2e`, or NUL, since the host and path were already checked and the query
must not become a second way to name a destination. Test the smuggle variants, not just the
happy path.

**Rung 2 (a body-allowlisted read query) is frequently blocked by an anti-bot layer, and that
is a stop, not a puzzle.** A `POST` to the site's data endpoint can return `403` with a bot-
protection header, intermittently — one request succeeds, every retry after it fails, and a
cooldown does not clear it. Do not build around it: getting past would need a real browser
session with cookies and a CSRF token, which is circumventing an anti-bot control. Report the
rung as unavailable on principle as well as on feasibility, and move to rung 3.

**Rung 3 (operator-maintained seed list) is the honest fallback** when enumeration works but
verification does not.

Separate the two capabilities the role needs, because a rung can deliver one without the
other: *enumerating* records (a sitemap gives this) is not *verifying their attributes* (cash
eligibility, payout amounts), which may live only behind the blocked endpoint. If the
contract requires an attribute that the reachable surface does not expose, say so plainly —
the role can name candidates but cannot certify them, and the contract has to change or the
operator has to confirm. Do not quietly relax a `cash_paying: true` requirement to make a run
succeed; that is weakening a gate to make the pipeline look healthy.

### Before concluding an attribute is unreachable, hunt for a format-suffix route

A record page that renders as a JS shell in HTML often serves the same record as JSON when a
format suffix is appended — `/<handle>?format=json`, `/<handle>.json`, `?output=json`. This is
a plain GET on the already-allowlisted host, so it needs no new rung, no POST, and no bypass.
It is the single highest-value probe when a detail page looks empty:

- Fetch the detail page and assert the attribute is absent from the HTML (a shell).
- Then try the suffix variants and assert the JSON parses and contains the attribute key.
- Prefer this over widening to a write method. In practice the JSON route supplied the
  eligibility flag the contract needed while the dollar *totals* stayed behind the blocked
  endpoint — a partial but sufficient answer, and the honest thing to report as partial.

A negative answer here is what justifies rung 3; do not reach for a seed list before trying it.

### When the attribute really is not public, prove it exhaustively, then hand back a choice

A single missing field is not evidence of a boundary. Sweep the plausible public surface before
you say "unreachable", and record each probe with its status so the negative result is
auditable rather than an assertion. The sweep that settles it, roughly in order of yield:

- Walk the full JSON record you already have and list every key matching `bount|amount|paid|`
  `reward|currency|offer`. If the totals are absent from a 20KB record, they are not in that
  payload — no amount of re-requesting will add them.
- Re-request with an include/expand parameter (`?format=json&include=...`). Compare byte length
  to the plain request: an identical length means the parameter was ignored, not honoured.
- Try sibling sub-resources off the detail page (`/stats`, `/reports`, `/bounties`, `/offers`,
  `/summary`, `/policy_scopes`) with and without the format suffix.
- Try feed variants (`.rss`, `.atom`, `/hacktivity`) — they are server-rendered when the page
  is not.
- Follow any `301` you hit. A redirect to `/x/overview` is a real page worth one more fetch,
  and its own `?format=json` variant is worth one more after that.
- Try an id-based route using the numeric id from the record, not just the handle.

Then separate the two outcomes explicitly, because they need different remedies:

- **Eligibility reachable, amounts not.** The contract can be satisfied if it asks "does this
  pay?" (`offers_bounties: true`); it cannot rank by value. Report this as partial and say
  which field carries the honest signal.
- **Neither reachable.** The contract cannot be met from public data at all.

Close by naming the owner's actual levers rather than a single recommendation, because this is
policy, not engineering:

1. accept the boolean eligibility signal (zero work, no ranking);
2. an operator-maintained amounts file the role reads and ranks by (accurate, no scraping, no
   credentials, judgement stays with the owner);
3. the site's documented API — if it answers `401` with a `WWW-Authenticate` realm rather than
   a bot-protection `403`, it is a real API asking for a token, i.e. credentials, which needs an
   explicit contract change and is the owner's call, not yours;
4. defeating the anti-bot layer — state that it is possible and that you will not build it.

Distinguishing (3) from (4) matters and is easy to get wrong: `401` + `WWW-Authenticate` is an
authorization boundary you must not cross without permission; `403` + a protection header is a
bot boundary you must not cross at all. Say which one you hit.

### Chunked responses must be de-framed in the client

A `?format=json` route commonly answers `Transfer-Encoding: chunked`. A hand-rolled client
that returns the raw body hands the caller `1f4\r\n{...}\r\n0\r\n\r\n` and every JSON parse
fails — which looks like a proxy or scope problem and is neither. De-frame in the client when
the header says chunked, and handle the not-actually-chunked case by returning the body
unchanged rather than returning empty: a naive implementation parses `{` as a hex length and
silently yields `b''`. Test both directions (framed round-trip, and unframed passthrough) —
the passthrough test is what catches the empty-body bug.

## A client that cannot dial the socket needs a loopback relay, not a wider allowlist

Some clients dial TCP and honour an `http://host:port` proxy setting but cannot use a unix
socket at all — Chromium (`--proxy-server`), and language package managers (`GOPROXY`,
`PIP_INDEX_URL`, `npm config set proxy`). The instinct is to widen the allowlist; the correct
move is a **loopback TCP relay inside the sandbox** that forwards to the proxy socket. The
sandbox still has no external interface, so the relay is a hop, not a hole, and every request
through it is still authorized.

Build it from the same client module the rest of the sandbox uses, and get these four things
right — each produced a working-looking relay that denied everything:

- **Use the plain-request path, not a tunnel.** A path-restricted mode refuses `CONNECT` by
design (a tunnel hides the path), so a relay that tunnels is denied on every request. Call the
absolute-URI GET helper and rebuild a minimal response (`status`, `Content-Length`,
`Content-Type`, body) for the client.
- **Never let the relay resolve to itself.** A client that sends `Host: 127.0.0.1:<relayport>`
  (curl does; Go sends the real upstream) makes the relay tunnel to its own listener, and the
  proxy correctly denies a CONNECT to a non-443 port. Take a `--upstream` default, and rewrite
  any Host that names the relay's own address to it.
- **The allowlist must already contain the upstream.** Adding the host to the scope file is not
  enough — a long-running proxy holds the scope it started with, so restart the unit before
  re-probing. The tell is a denial naming a host you can see in the scope file.
- **Set the tool's proxy variable to the relay's printed address**, and print it as JSON
  (`{"<var>": "http://127.0.0.1:<port>"}`) so a caller can parse it rather than scrape prose.

Verify with a real end-to-end fetch through the tool, not a `curl` of the relay: for Go that
means `go get <module>@<version>` succeeding and then `go build` + run of a program importing
it. A `curl` that returns the version list proves the relay; only a build proves the toolchain,
CA roots, and cache paths are all right too.

Note that a package manager still needs CA roots bound (`/etc/ssl/certs`) and a writable cache
(`GOCACHE` under `$HOME`), and a sum-database lookup will fail unless the sum host is
allowlisted or the check is disabled — say which you did rather than leaving a build that
fails on verification.

### `git clone` needs one POST, and it is a read

A path-restricted mode that allows only `GET` also blocks `git clone`, which leaves the worker
reading source through blob HTML — no pinned checkout, so no reproducible build, PoC, or patch
against an exact commit. Git's smart-HTTP **fetch** is `POST <repo>/git-upload-pack`; that is a
read, and allowing exactly it is a narrow, defensible widening:

- allow `POST` only when the path ends `/git-upload-pack`; `git-receive-pack` (push) and every
  other POST stay refused, and test all three cases;
- forward the request **body** as well as the head — a proxy that sends headers only makes the
  fetch fail in a way that looks like a network fault;
- the origin-form rewrite must preserve everything after the request line (headers *and* body),
  which it does if it only rewrites the first line.

A duplicate-search API host is the other common omission: a read-only JSON API on a different
subdomain is a separate allowlist entry, and adding it alongside a pinned source asset host is
what makes the contract's "record real duplicate searches" step possible at all.

## Pacing: honour the published limit, and know which bound you are on

Two independent mistakes make a rate limit look like it is being ignored.

**The clamp.** Computing the interval as `max([DEFAULT] + [1/rps for each limit])` clamps every
limit to the default, so `requests_per_second: 5` silently means 1. A published limit is a
ceiling to honour exactly, including when it is faster than the conservative default; only an
ABSENT limit falls back to the default. Keep a separate hard floor (`MIN_INTERVAL`) so a typo
like `requests_per_second: 100000` cannot become a flood, and combine multiple limits
slowest-wins so publishing both a rate and a minimum interval can only tighten pacing.

**The silent fallback.** The `except` that keeps the daemon alive on a stale scope also resets
pacing to the default, so after raising a limit the measured throughput is unchanged and the
setting looks inert. Log a `config` line naming the interval and the reason, and check for it
before debugging anything else. Refresh the scope's timestamp as part of any rate experiment —
a stale scope makes the whole experiment a no-op.

**Then measure which bound you are actually on.** A sweep is bounded by the slower of the
enforced interval and the per-request round trip. Time one request and one small batch first:
if each request already costs ~0.5s of network time, an interval of 0.2s buys nothing and the
sweep is latency-bound. The fix there is **concurrency** — a small thread pool over the batch —
because the limiter is shared and per-host, so parallel callers cannot exceed the published
rate; they only stop the sweep idling between requests. A sequential sweep at 0.5 records/s
became ~4 records/s with a four-worker pool and no change to the limit. Report the measured
before/after rate, not the setting you changed.

## Testing

- Denials must never dial: assert the recorded connect list is empty.
- Pace per host with one shared limiter so two clients cannot double the rate;
  a denied request must not consume a slot.
- A stale scope must not stop the proxy starting — fall back to the strictest
  interval and deny per request, so the operator gets a 403 and an audit line.
  Log a `config` line when the fallback fires, or a raised limit looks ignored.
- A published limit is honoured in both directions: assert that a limit FASTER than
  the default actually speeds pacing up, and that an absurd one is still floored.
  A suite that only tests the slow direction passes with the clamp bug in place.
- Measure the achievable rate before blaming the limiter: time one request. If the
  round trip dominates the interval, the sweep is latency-bound and the fix is
  concurrency, not a higher limit.
- Mutation-check the three load-bearing branches: skipping `authorize`, allowing
  any port, and removing pacing each must fail the suite.
