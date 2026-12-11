# Live-surface measurement pitfalls

Lessons from CMS/bank origins where the only deliverable is a request/response pair.

## Reachability

- **A deny also answers `CONNECT`.** On a denied destination the proxy replies to
  `CONNECT host:443` with its own `403` and the *identical* 66-byte deny body before any
  tunnel exists, so the denial is at connection authorization, not request-line inspection.
  Consequence: no browser-shaped or tunnel-shaped workaround exists — don't spend a run
  hunting for one. (A TLS handshake sent straight over the socket instead gets no HTTP
  response at all: the proxy only speaks after a request line.)
- **`in_scope: []` + `allow_active_testing: false` in the case scope file means the run was
  armed for the policy page only**, and the live origin's deny is the expected result rather
  than an anomaly. Prove the grant's shape with a same-minute control on the host it *does*
  carry, then report the capability wall and stop — re-stamping the file changes a local JSON
  document, not the proxy's allowlist.
- **The allowlist is per-run, not per-case.** A host that returned `200` in a previous run
  through the same case directory (recorded in its `ledger.md`) can be denied in the next
  one. Cite the prior artifact for the contrast and label it as prior-run evidence; it is the
  strongest available proof that egress is healthy and the destination is the variable.
- **Log the deny latency.** A local deny answers in ~1.5 ms with no `Date`/`Server`/`cf-ray`
  and a constant body length; an origin round-trip is hundreds of ms with those headers. That
  single column is what separates "the target refused me" from "the harness refused me".

- **A scope-proxy 403 is not evidence the origin is unreachable.** The deny is a scope decision made
  locally (1–3 ms, no `Date`/`Server`, body `denied by scope proxy: destination not in scope: <host>`).
  Prove liveness by sending a request to a known-allowed control host through the *same* socket in the
  same minute, then state that the deny is about the destination, not egress/DNS/TLS.
- **Don't convert a deny into "the origin geo-blocks us".** Check whether the run was armed at all
  before writing any hypothesis about the target. On the same case, one run got 65-byte denies on
  five attempts and a later run with a fresh tick got a 200 on the first packet — same socket, same
  directory. Record the contrast; it is more useful than either result alone.
- Never re-stamp a scope file's grant to get past a deny. That is fabricating authorization.
- **A benign `./` refused by the proxy is the cheapest proof that a path-shape refusal is blanket,
  not a target response.** Measured: `/content/../robots.txt` and `/content/./images/logos/favicon.ico`
  both returned the byte-identical 91-byte `destination path must not contain dot segments`. No origin
  rejects a harmless single dot segment, so one extra request upgrades "maybe the target blocks
  traversal" into a clean `BLOCKED (capability)`. Do the same for the mixed rule: one backslash path
  and one semicolon path returning the identical 147-byte body prove a single rule set covering dot
  segments, backslashes, percent-escapes, semicolons and empty segments together — after which no
  encoding of `../` can be delivered and **no body that could have contained a file was ever
  produced**, which is the sentence to write instead of "the target rejects traversal".
- **Separate the path axis from the query axis before declaring traversal untestable.** On the same
  proxy, percent-escapes and dot segments in the *path* were refused, while `?type=../../robots.txt`
  and `?type=%2e%2e%2f…` reached the app normally. So the file handler was still testable through the
  query — and there the allowlist held (`302 /burp` for literal, single- and double-encoded values,
  a real file for the valid one). Reporting only the blocked path axis would have skipped the one
  result that actually refuted the hypothesis.

## Comparing responses (the false-positive trap)

- **Raw byte counts on a chunked response are not content.** Two back-to-back requests to one URL
  differ by tens of bytes purely from chunk framing, and fresh-vs-cached responses differ by the
  framing too. De-chunk first, then compare; a "11-byte delta" is usually padding, not per-visitor state.
- Cacheability needs two questions answered separately: (a) does the body vary per visitor, (b) is it
  stored and replayed. A headless client with no cookie jar mints a new session every request, so
  differing `Set-Cookie` values prove re-issue, not leak.
- **`Age` on a 404 with no `Set-Cookie` and no `request-context` is positive evidence a shared cache
  exists and serves a sanitized object.** That is the strongest available refutation when the rendered
  200 carries no `Cache-Control`/`ETag`/`Last-Modified` at all: no explicit freshness, no validator,
  nothing to key a heuristic lifetime on.

- **A catch-all 302 that appends the request path to a fixed host is not an open redirect; close it in three requests.**
  Measured on a Next.js marketing site (claude.com): extensionless unknown paths (`/zz-probe-page?marker=x`) 302 to
  `https://claude.ai/<same path+query>`, while paths containing a dot (`/@evil.example/x`, `/pricing/zz.css`) return the
  app's 404 — two redirect rules, both with a literal scheme+host, and the value lands after a `/`, so `//host` or
  `\host` is the only way to move the target and those shapes are proxy-refused (BLOCKED, not refuted). `%0d%0a`
  inside the forwarded query stayed percent-encoded in `Location` in both cases, so no response splitting. Say
  "fixed-host path echo, host not controllable by any deliverable input" rather than "open redirect refuted".

## Redirect handlers

- Separate the path from the query. Most CMS link handlers map the path server-side to a content
  asset and append the raw query: the destination host is then unreachable by input, even though the
  parameter *is* forwarded. Say that in those words instead of "no redirect found".
- Send a foreign value (`//example.invalid/`, RFC 2606 — never a live host) and a `%0d%0a` payload in
  the forwarded parameter. Percent-encoding in the emitted `Location` means no header injection;
  a value promoted to the front of the `Location` means open redirect. Those two outcomes are the
  whole test.
- **An echoed parameter is not an open redirect until you check whether the ORIGIN AND PATH are
  string literals.** Measured on a download handler: `?type=<anything>` came back verbatim inside
  `https://portswigger.net/burp/releases/download?product=…&type=<value>`, while a bad `product` or
  `version` redirected to a fixed `/burp`. Because scheme, host and path are hard-coded and the value
  lands URL-encoded as a *query value*, neither origin nor path is controllable — report it as an
  observation with no impact, not a candidate. Confirm the encoding with `type=//example.invalid`
  (came back `%2F%2F…`) and `type=x%0d%0aX-Injected:1` (`%0d%0a` stayed encoded; parse the raw
  response and assert no `x-injected` header). Neutralised-by-encoding versus rejected-by-validation
  is a distinction the ledger must state, because the two imply different fix ownership.
- **A per-parameter allowlist can live one hop away from where you first see the parameter.** The
  start handler echoed `type` unvalidated into `Location`; the *target* of that redirect validated it
  and dropped every deviation to a fixed page. Test both hops before concluding either is missing a
  check — the first hop's permissiveness alone proves nothing.
- **A first-party SSO redirector is falsified in two requests: send the parameter, then the same path without it.** Measured on a corporate portal: `GET /hyatt-azure-sso/?url=<external>` and `GET /hyatt-azure-sso/` both returned `302` with a **byte-identical** `Location` (`…/saml/discovery?entityID=…&returnIDParam=idp`), and the injected host never appeared — the parameter is not read at that layer, so the redirect hypothesis dies at the entry rather than being "untested". Check the sibling leg too: `redirect?r=` answering `200` with the SPA shell and no `Location` is a client-side route, not a server redirector. Use an RFC 2606 `.invalid` value so nothing real is ever named, and read the policy's exclusion list first — "Phishing or spear phishing attacks" and "Limited content reflection" routinely make open redirect unpayoutable even when it lands.

## Identifiers on a public CMS

- Episerver/Optimizely fingerprints: `EPiStateMarker` cookie, `/globalassets/`, `/contentassets/`,
  `/link/{guid}.aspx`, `/{lang}/api/{buttons,dialogs,search/suggest}`, `globalSettings` inline JSON
  carrying `UserGuid` (empty for anonymous = no subject to bind).
- Identifiers on such a site address *content*, not people. Pair every real id with a well-formed
  nonexistent one: `404 {"statusCode":404,"message":"Content Not Found"}` for the JSON APIs and a
  full 404 render for the handler closes the lane cleanly. An endpoint that answers 200 to an
  impossible id is INCONCLUSIVE, not a finding.
- Account-bearing links usually point at other hosts (`online.`, `pankkitunnukset.`, `lainat.`).
  Those are outside a single-origin envelope: refute S1 for the CMS and say so, do not imply the bank.

## Things that look like findings and are not

- Vendor cross-domain bridge pages (`cross-domain-bridge.html` from consent managers) with an
  `onmessage` handler that skips the origin check: no per-person data, impact unproven. Record as an
  observation with the reason, never as a candidate.
- CSP `unsafe-inline`/`unsafe-eval`, missing headers, version banners: same class, reject on sight.

## Ledger verification

- **Write a `factcheck.py` that asserts every numeric claim IN THE LEDGER against a persisted byte
  source, and run it before handoff — it catches your own guesses, which are the numbers most likely
  to be wrong.** Measured: two figures written from working memory (a JSON top-level key count and a
  sitemap family count) were wrong in the first draft; the script failed on exactly those two while 26
  measured values passed. Anchor each assertion to the artifact (`len(body(name))`, `len(json_obj)`),
  never to a number copied from prose, and paste the measured value back into the ledger rather than
  relaxing the assertion.
- **Canonicalise every per-render value before claiming byte identity, and make the normaliser assert
  its own coverage.** A CSP nonce appears as an attribute, as a JS string literal, and in an
  HTML-entity form (`nonce="1&#x2B;I9…"`); blanking only the first two left a stable 4–5-byte delta on
  every page that reads exactly like a reflection. Extract the nonce from the response instead of
  regexing a shape, replace all forms, then require exact equality so a genuine reflection cannot hide
  behind "normalisation".
- **Keep one positive control per parameter family you call inert.** `?orderkey=4&ordermode=2` re-sorted
  704,114 bytes of a 980 KB table and `?y=2025` grew a page from 21,638 to 45,491 bytes — proving the
  parameters are server-processed even though the marker never appeared. Without those, "the body is
  identical" is indistinguishable from a harness that cannot see change.

## Next.js / RSC bootstrap payloads

- **Decode the flight stream before any key census, or a 0-count is vacuous.** In an App Router page
  every payload quote is escaped inside `self.__next_f.push([1,"…"])` string literals, so a raw regex
  reports 0 hits for keys that are plainly there. Measured: raw scan `googleMapKey: 0`, decoded stream
  `googleMapKey: 1`. `json.loads` each captured string literal (one unescape level — exactly what the
  browser does), concatenate, and run the census on that. Governs every claim of the form "the
  bootstrap carries no `<sensitive field>`".
- **The page will state its own auth contract; quote it instead of arguing.** Look for `initialUser`,
  `initialExpiresAt`, `initialShouldRefreshSession`, `initialSession` in the flight stream: `null` +
  `false` is the app asserting the visitor is anonymous, which refutes "the bootstrap leaks a session"
  in one line. Distinguish the *caller's own* enrichment (`"locale":{"city":…,"postalCode":…,
  "orgName":"T-Mobile USA"}` = geo-IP of the requesting IP, also present on the public root page) from
  another customer's data — the first is not a leak, and it is present on every page.
- **`Vary: rsc` is not a cache-poisoning finding until the origin actually varies on the header — prove it non-destructively.**
  Measured on claude.com: a cached HTML URL with `RSC: 1` returned `Content-Type: text/html` (the origin needs the
  `?_rsc=` query param, not the header), and every query-bearing URL came back with no `CF-Cache-Status` while queryless
  siblings were `HIT` — so the navigation form can never share a cache key with the HTML. Two requests refute the lane
  without writing a poisoned entry into the live cache; poisoning the cache to prove poisoning is traffic degradation.
- **The RSC component response can be a routing stub, not a data blob.** `RSC: 1` +
  `Next-Router-Prefetch: 1` returned 168 B: a route tree, a build id and `"S":false` — no data. Print
  it in full; "the flight axis is empty" is then an observation rather than an absence you never saw.
- **A browser API key is a named exclusion, not a candidate.** `AIza…` is Google's *public* key prefix
  with no secret half; many programs list "Google Maps API Key Leakage" explicitly (priceline's does,
  at a byte offset you can cite). Same for an OAuth **public** `clientId`: the browser must know it.
  Classify both before probing, in writing, so the result cannot be re-classified after the bytes land.

## Route absence vs method refusal

- **Ask the server for the method by sending the method you have, and compare length against a
  never-existed path.** When a bundle names an endpoint your envelope cannot call with its real
  verb, one `GET` answers it: `404` with a body **byte-length identical** to the invented-path control
  (differences confined to a random per-render token) means the route is **absent on this host**, which
  is a stronger verdict than "POST-only, out of envelope" (which would have been `405`). State which
  one you observed; cite any prior-round bundle reading as prior art, not as your measurement.
- **Compare `405` and `404` before writing "method-closed".** `405` = route exists, verb wrong (your
  envelope's fault). `404` = no route (the target's). They imply different owners for the fix and
  different follow-up cards.

- **A uniform `403` across an auth-gated context is a BLANKET rule, not per-endpoint authorization — and an invented path proves it in one request.** Measured on an AngularJS planner app: `events/getEvents/<id>`, `request/getRequestById/<id>` and `bookingReport/bookingList` all answered `403`, `Content-Length: 0`, identical body sha; so did `/MeetingPlanner/hx-nonexistent-9f3a2b`, which never existed. The defensible verdict is "an anonymous client is refused everything under this context except an allowlist" (here `isLogin`, `loginByUserName`, `mpr/index.html`, `mpr/app.js` answered `200` from the same origin), and the 403 says **nothing** about whether the record endpoints check ownership. Controls: a permitted path on the same host (200 + JSON + the same security-header fingerprint, which also rules out an edge WAF) and the invented path (the discriminator). Write "anonymous access refused wholesale; per-record authz untested (needs a session)" — never "authorization is enforced per record". The same shape applies to `401`.

## Cheapest IDOR refutation

- **Before probing for an IDOR, check whether the served bytes publish a same-origin URL that takes an
  opaque identifier at all.** Grep every capture for UUID / 24–40-hex path segments and for
  `?<name>Id=`, then resolve each to its host. Measured on priceline: every opaque-identifier URL
  pointed off-origin (`/prequal/<uuid>?referrerid=…` → a Barclaycard co-brand host, `/ed33…/<uuid>` →
  an OneTrust privacy portal) and `referrerid` was an attribution tag, not a record key — so the input
  the hypothesis needed did not exist inside the grant. That is a complete refutation for ~zero
  That is a complete refutation for ~zero requests, and it is stronger than a synthetic-id probe, which only shows the id is ignored.

  ## Telling an edge block from an application answer

  - **Classify a 4xx by its HEADER SET, then prove transience with one byte-identical retry.** Measured
    on a Rails API: the `406`s carried **no `server:`** header, **no app build header**
    (`x-app-version`), a short `Vary` (`Accept-Encoding, Origin`) and `cache-control: private, no-store`,
    while real application answers carried all three app headers and a long `Vary`. Two requests settle
    it: the same URL that 406'd answered `200` / 39,235 B on an immediate byte-identical retry, and a
    path that cannot exist (which 406'd first) answered the app's own `404` / 34 B. Signal Sciences'
    default block status is **406**, so on a sigsci-fronted origin a 406 is never a target verdict —
    scoring it as one manufactures a false "the API rejects X". Encode the discriminator as an assertion
    (`no 406 row carries an app build header`) and publish "5/5 edge-blocked requests answered on one
    retry" rather than a negative. Distinguish this from the q"/no-route-learnable" wall: there, *every*
    request on that host fails forever; here the block is per-request and a retry gets through.
  - **A redeploy invalidates the prior run's route inventory — check the build header first.** An app
    build id in a response header (`X-App-Version: 3c50d00-next` → `747d4b4-next` between two runs)
    tells you the bytes are a different artifact, so re-observe the routes you rely on instead of
    inheriting the prior ledger's table. Cheap tell: the same route answering a *different body sha*
    with an *identical key set* means content changed, not serialization.
  - **When you quote a "0 hits" term scan, quote the exact list — a broader scan usually finds hits.**
    A 20-term commercial scan (`supplier|inventory|margin|commission|…`) returned 0 over a 39 KB JSON
    body, but the 28-term version of the same idea found 34: `phone` ×30 and `room` ×2, all of which
    were public hotel phone numbers and the English word "rooms" in a marketing line. Report both
    numbers with their literals and explain each hit; a single "0 occurrences" sentence would have been
    false.
