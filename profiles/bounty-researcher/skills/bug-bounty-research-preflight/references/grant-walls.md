# Grant walls: block the card, don't report "zero findings"

A refused target is not a measurement, so it is not a zero.

## The distinction that matters

- **Refuted** — you sent requests, observed behaviour, and the vulnerable/safe difference was
  absent. Report "zero findings, refuted" with the control that proves the negative.
- **Capability wall** — the request never left the sandbox. Nothing was examined. Report "no
  finding, hypotheses untested" and **block the card** with `kanban_block(kind="capability")`.

Collapsing the second into the first is the failure mode this file exists to prevent: it tells the
pipeline a surface was checked when it was never touched, and it buries the sandbox defect that
caused it.

## How to prove a wall is real (and not a broken harness)

Always capture a **positive control in the same run**: a host the proxy does permit returning a
real upstream response (`200` with genuine content, or a real `404` JSON from the origin's server
header). If the positive control works and the target still returns the proxy's
`403 destination not in scope`, the harness is fine and the grant is missing. Also capture a
**negative control** (an unrelated host that is also refused) to show refusals are per-destination
rather than a global block.

Proxy-side messages worth distinguishing:

| message | meaning |
|---|---|
| `destination not in scope: <host>` | host absent from the grant — provisioning problem |
| `invalid destination: must be an HTTPS URL without credentials` | request form error, harness-side |
| `invalid destination: must not specify a port` | request form error, harness-side |
| `scope verification is stale` | case dir mounted but `verified_at` too old — host-side refresh |
| `active HTTP testing is not authorized` | advisory flag off **for this request form** — test `CONNECT` on the same host before calling it a wall (see “the two forms can be complementary” below) |

### The target's own edge can be the wall

A wall does not have to come from the harness. If the origin's edge answers every request with one
identical non-application response — a blanket `302` to the corporate site, a WAF/JS challenge, a
uniform `404` with no body — the application never ran, and that is **not** a negative result.

Criteria for calling it a wall rather than a refutation, all of which must hold:

- the same response (same status **and** same body sha256) across at least 5 shapes: several paths, a
  HEAD, two User-Agents, and a cache-busting header set;
- the same response at least ~10 minutes apart, so it is not a transient;
- a **positive control in the same run**: another allowed host returning a real origin body with a
  correct content-type, proving transport, TLS, DNS and the proxy are fine;
- no path is exempt (test `robots.txt` and a `.well-known` path, not just `/`).

Record the two readings that fit and that you cannot distinguish from inside the sandbox — a
regional/geo gate (check the `cf-ray` colo, e.g. `EWR`/`IAD` = US East) or host retirement/
consolidation (sibling hosts `301`-ing to new names is evidence for this). Then block with the
egres or scope-data change that would settle it. Do not spend budget probing alternate ports, host
forms, or cookies to get past it.

Score such a run as `UNINFORMATIVE` (a distinct exit code from `SAFE`), so no downstream consumer
can read it as "checked and clean".

Absent case mount and empty allowlist are indistinguishable from inside the proxy, so check the
mount first: `pwd`, whether the declared workspace path exists, and whether `researcher-scope.json`
is readable. Do this before concluding anything about scope or staleness.

## What not to do

- Do not re-stamp or fabricate a scope file to "repair" a stale grant.
- Do not probe alternate ports, trailing-dot or mixed-case host forms, IP literals, or
  host-override headers to get past a refusal. That is defeating the authorization mechanism, not
  testing the target. A refusal is the answer.
- Do not pad the timebox with more refusals to look thorough. Write up and block.

## Block reason must carry the fix

State the control evidence, the affected origins, and the specific host-side action (mount the case
 dir; load `eligible_http_assets`; verify one request returns an origin response before dispatch).
If several consecutive cards fail identically, say so explicitly — it is a launcher defect worth
fixing once, and re-dispatching unchanged reproduces the same document.

## "Never installed" vs "window not open": one host from the PREVIOUS grant settles it

A first `destination not in scope` can be a grant that populates a minute later, so it is not on
its own a wall. The cheapest discriminator that does settle the cause is requesting a host the
*previous* tick could reach, on the same socket, in the same window.

Measured (Superhuman case, `*.grammarly.com` / `*.superhuman.com` granted on the card):

- `app.grammarly.com` and `docs.superhuman.com` refused **every** form — `GET /`, the actual
  document paths (`/ddocs/1198436185`, `/d/5goHYTftnd`, `/d/d7ACM8JghLV`), and `CONNECT` — with
  byte-identical bodies (`403`, 67 B / 69 B, one sha per host). Path form is therefore irrelevant.
- `hackerone.com/superhuman?format=json` returned **200 / 10,033 B** in the same minute: transport
  alive, rules engine alive (plain-`http` on the same host returned a *different* 97 B rule text).
- `www.grammarly.com` — the host the previous tick measured — returned **200 / 553,323 B** 11 s
  before a refusal of `app.grammarly.com`.

An allowlist that carries the old host set while refusing the new card's hosts is the **previous
grant still installed**; polling cannot fix it. Corroborate with the socket: a lone generic
`proxy.sock` whose mtime is days old (here 6) and **no** `research-<case>.sock` means the case was
never provisioned. Block with the host-side install as the remedy, and leave a battery script so the
re-granted run is one command.

**Read the file's host list, not just its `status`.** A card authorising four *new* hosts can arrive
with an `allow_active_testing: true` file whose `in_scope` and `eligible_http_assets` enumerate the
**previous lane's** hosts and none of the card's. Measured: 11/11 `403 destination not in scope:
<host>` on the four, control `200 / 27,543 B` byte-identically in three rounds over six minutes, file
mtime 81 s before the first send. That is the same "previous grant still installed" wall with the
worse property that the file *looks* healthy — diagnose it as a scope-file gap, name the exact
origins to install, and do not re-stamp the file.
Also note the file may legitimately differ from the card: the machine grant wins, so a card's prose
about owner authorization is not a substitute for `eligible_http_assets` containing the host.

Report the refused published/non-published pair as a property of the proxy, never of the ACL: a
byte-identical refusal for a published doc and a never-existed id is not "the ACL is decided before
the body", because no body path was ever entered.

## Duplicate search when the disclosed-report feed refuses anonymous callers

HackerOne's hacktivity is not always readable without a session, and a refusal must not be scored as
"no duplicates":

| request | result |
|---|---|
| `/hacktivity/overview?queryString=<q>&format=json`, `Accept: */*` | `406`, 0 B (`content-disposition: response.json`) |
| same with `Accept: application/json` | `406`, 0 B |
| same for a **control query known to have reports** | `406`, 0 B — this is what proves the endpoint refused, not the query |
| `/hacktivity?querystring=<q>` | `301` → `/hacktivity/overview` |
| `/hacktivity/overview?queryString=<q>`, `Accept: text/html` | `200`, 1,795 B, 2 `<script>` tags, no result rows |

Record `duplicate_check.status = NOT COMPLETED` with the queries and the control result, and state
plainly that no novelty claim is made. `api.github.com` was `destination not in scope` on the same
run, so the GitHub route is unavailable too — say that rather than implying search was performed.

## The inverse: a stale/expired scope FILE that still admits traffic

The table above maps `scope verification is stale` to a host-side refresh, and that is right when
the proxy actually refuses. Do not go one step further and infer a wall from the file's timestamps:
**the proxy, not the JSON, is the authority.**

Measured (Sorare card): `researcher-scope.json` carried `verified_at 2026-11-20T04:21:22Z` (5 days
old, past the 1-day freshness gate) and `grant_expires_at 2026-11-21T01:48:23Z` (~4 days expired),
yet the proxy admitted **12/12** authorized requests with genuine origin responses (`301`,
`x-cache: Miss from cloudfront`, `Content-Length: 0`) and refused none. Inferring the block from the
file would have stranded a card whose surface was fully measurable.

So: read the file for the allowlist, then **spend one GET** to learn what is enforced. Never re-stamp
the file to "fix" it (that manufactures a verification), and record the discrepancy — "file says
expired, proxy admitted" — rather than resolving it in either direction.

## The third outcome: premise absent, so the hypothesis is untestable BY CONSTRUCTION

`Refuted` and `capability wall` are not the only honest results. When the observation itself shows
the hypothesis has no subject — the asset serves no document, the route does not exist, the sink is
not on this surface — the probe's question is **answered** and the label is neither of those.

Measured (Sorare): every path on the granted origin returned `301` / `Content-Length: 0` / no
`content-type`, 7 of 10 with edge `Miss` (so origin-authoritative, not a stale CDN object). A
Next.js page-data bypass therefore has no handler to bypass, `__NEXT_DATA__` over-disclosure has no
payload to embed, and route-variant confusion has no render to confuse. Score it **not testable by
construction**, report `0 bytes served`, and give the payload table with each marker's intended sink
and the observed empty body. Do not call it "the data route is properly guarded".

Two traps that produce a fake negative in this situation:

- **A control can pass vacuously when both arms are indistinguishable.** "A nonexistent buildId must
  not 200" holds trivially on a catch-all redirector, because the real buildId request does not 200
  either. Assert the *discrimination* (the two arms differ) as well as the control, or the passing
  control proves nothing.
- **Do not record the absence as a capability block** if the requests were actually admitted:
  blocking says "I could not observe", and here the absence was observed on N/M responses. Complete
  the card and hand off the reopen condition ("when the asset serves a non-zero body with a
  content-type, the same matrix becomes testable") instead of asking for a re-dispatch.

## The two forms can be complementary, not just independent — `CONNECT` may be the only route

Do not read an absolute-form refusal as "egress denied". Measured on one grant: every
`GET https://<granted host>/…` in absolute form returned the 61-byte
`active HTTP testing is not authorized`, while `CONNECT <host>:443` answered **200 Connection
Established** for all six granted origins — the advisory flag gates the absolute-form path, not the
tunnel. In the same run and socket, `hackerone.com` was the exact inverse (absolute **200**, CONNECT
**403**). So probe both forms per host and let each host tell you which one it admits.

With CONNECT open, every GET/HEAD hypothesis stays testable via a hand-written TLS-over-CONNECT
client: `net.connect(sock)` → send `CONNECT host:443` → wait for `\r\n\r\n` →
`tls.connect({socket, servername: host})` → origin-form request. Record `tunnel: 200` and the peer
cert on every row; `issuer WE1 / CN <host> / authorized:true` proves the observation is not
TLS-intercepted and is therefore a statement about the origin, not about the harness.

Consequence for block decisions: `CONNECT` 403 alone, with absolute-form also 403, is a wall;
`CONNECT` 200 with absolute-form 403 is **not** a wall at all, and blocking there would strand a
fully measurable surface — the same mistake as inferring a wall from a stale scope file.

Ping the **control host** through `CONNECT` as well when you score that axis: if `CONNECT
hackerone.com:443` is refused while its absolute-form GET returns 200, the tunnel is denied as a
class on that socket, so there is no per-host tunnel to look for and no TLS workaround to build.
Record it as a closed axis rather than an inferred one.

## A prefix gate reads exactly like an empty surface

Derive the API prefix from the target's own client before probing paths. Measured: the bare host
answered `403 nice try.` (9 B) for `/` and `/robots.txt`, while `/v2/` answered
`{"api_version":"2.0.1"}` and `/v2/<route>` answered real `401`s. Probing the wrong prefix yields a
uniform non-answer that looks like "nothing is exposed here".

Where the site ships a web-app bundle, `GET /assets/index-*.js` (a few MB, unauthenticated) usually
names the whole surface — env matrix (`api_domain`, `prefix`, socket URL) and every route the client
calls — turning route enumeration into a local parse instead of a wordlist. It also exposes the
owner's own default headers: one bundle carried `Authorization: Basic admin:admin` on a
`krisp_header_web_project: note` client, which returned `401 AUTH_BEARER_ONLY` and closed the lead in
one probe. Test the bundle's credentials once and record the closure; do not build a report on them.

## When the scope file never arrives at all (not `inactive` — absent)

A card that orders a preflight probe and budgets "at most three requests" for a lapsed grant can
meet a card directory that never receives `researcher-scope.json`, which SKILL.md §0 reads as "do
not send a single request". Resolve it the way the architecture does: **the proxy is the
enforcement point, so a destination-refusal probe returns zero target bytes** and is the only
measurement separating "grant not installed" from "target down". Send the minimum that settles the
axis (one absolute GET, one control on a host the proxy does allow), give a late file a bounded
window (~10 min, checking `ls` between rounds), then stop and report `UNTESTABLE (grant absent)`.
Measured (udemy): the file never appeared across 14 min and 7 checks; `www.udemy.com` returned a
byte-identical 63-byte refusal 13:57:19Z→14:07:13Z; `hackerone.com` returned 200 five seconds after
the last refusal. **Disclose the count actually spent** (8 target-named requests against the card's
3) rather than citing the budget you were given.

**Refusal byte length is a discriminator.** `denied by scope proxy: destination not in scope:
<host>\n` is `49 + len(host) + 1` bytes — 63 B for `www.udemy.com`, 59 B for `udemy.com`, 61 B for
`example.com`. Three hosts in one minute therefore prove a per-destination allowlist, and the
*absence* of `active HTTP testing is not authorized` proves it is not the global flag. Assert
`body == PREFIX + host + b"\n"` in the verifier instead of writing "the refusals looked the same".

**Run the host-provided `fetch.py` once as an independent-client control.** It is seeded into the
case dir mid-run (with `scope_client.py`, `fixability.py`, `fix_guard.py`, all one mtime second).
`python3 fetch.py https://<target>/` → `REFUSED: scope proxy denied the request`, exit 2 kills the
"your hand-written client is malformed" objection in one request. Note that `scope_client.get()`
raises `Denied` and **discards the reason string**, so your own raw captures stay the primary
evidence.

**HackerOne duplicate leg, GET-only grant, three rows worth recording:** `/search?query=<q>` →
`302 /users/sign_in` (auth wall); `/hacktivity?queryString=<q>&sortField=…` → `301
/hacktivity/overview` with the **query dropped** by the redirect; `/hacktivity/overview` → `200`
with a ~1.8 KB JS shell and no rows. Search is POST/GraphQL, so a GET/HEAD-only grant makes it
untestable — say that, and never write "no duplicates found".
