# Asset eligibility — verify the row, not the card

Load this before spending a run on a card whose value depends on an asset being *in scope*.

## The rule

A scope row can read `asset_type: SOURCE_CODE`, `eligible_for_bounty: true`, `max_severity: critical`
and still pay **nothing**, because it is stamped `archived_at`. Elastic is the worked example: its
`elasticsearch`, `kibana`, `beats` and `logstash` source rows are archived (2023-07-04/05), so Elastic
trades no active source-code asset at all, and `elastic/connectors` was never listed. A card built on
"source review of this repo pays" was therefore unpayable from the start, and two runs were spent on
the lane before anyone read `archived_at`.

So, on the row you are about to spend the run on:

1. Read `archived_at` — non-null means **no asset**, full stop.
2. Read the asset's own instruction text, not the card's paraphrase of it. A repo can be listed
   `SOURCE_CODE` while the instruction narrows the payable class (Elastic's supply-chain row covers
   build/dependency integrity, not application logic).
3. Treat a card body that asserts liveness from a helper script's summary as a **claim**, not the
   scope table. The row is the source of truth.

When the row is archived, block `kind="capability"` *before* cloning, grepping or building. Source
review that is not payable is not research, it is hobby time — and it reads as progress in a run
summary, which is worse.

## A named in-scope project can still be explicitly bounty-ineligible — read the note beside the entry

An entry in the in-scope list is not an eligibility grant. Measured on `basecamp` (2026-12-04,
`GET https://hackerone.com/basecamp?format=json`, policy `sha256 d18e6ed7e625f7f121da426522b6d28bf641687a29fb6e96dae94a64f44daacd`,
13,306-byte `policy` string): the Open source list carries `- Fizzy: our open-source Kanban app. Used
by the Fizzy SaaS app.` (line 149), and 16 lines above it, under `## Fizzy websites and native apps`,
the policy says `**Note**: Fizzy is not eligible for bounties as it's a free app.` (line 133) next to
`In general, vulnerabilities in our open-source projects that don't translate into a vulnerability in
our paid in-scope apps won't be eligible for a bounty.` (line 156). A card can quote 149 and 156 and
omit 133, leaving Fizzy looking payable; the real answer is that every Fizzy-only finding is USD 0 no
matter how good the code bug is, because Fizzy's only named consumer is the free Fizzy SaaS app.

So dump the whole `policy` string to a file and grep `eligib|not eligible|\*\*Note\*\*|free app`,
then read ±10 lines around **each** in-scope entry you plan to hunt, before spending source budget.
Confirming a bug that pays nothing is the expensive failure mode; falsifying at the policy layer is
the cheap correct outcome, and it is a complete deliverable — say "falsified at the policy layer"
rather than inflating a code verdict you could not read.

**The policy layer is reachable even when every source host is denied.** An inactive grant
(`"status": "inactive"`, empty `in_scope`/`source_assets`) 403s every code host with
`denied by scope proxy: active HTTP testing is not authorized`, including `api.github.com` and
`raw.githubusercontent.com`, and including the mirror family (`cdn.jsdelivr.net`, `raw.githack.com`,
`archive.softwareheritage.org`, `web.archive.org`, `gitee`, `gitcode`, mirrors/proxies) — yet
`hackerone.com/<handle>?format=json` returns 200 with a chunked body. Dechunk on **bytes**, not str
(multi-byte chars desynchronise the chunk lengths), and record `Date`, body byte count and the
sha256 of the `policy` string so the quote is reproducible. Then decide: if the policy excludes the
target, finish the card on that evidence; if it does not, you have a precise `source_assets` ask for
the block.

## Two sandbox signatures that look similar and are not

Both arrive as a 403 from the scope proxy. They mean different things:

| Body | Meaning | Fix |
|---|---|---|
| `denied by scope proxy: destination not in scope: <host>` | policy: this case grants nothing (or nothing for that host) | host-side grant, or close the card |
| `denied by scope proxy: scope verification is stale` | the grant exists but is old | host-side re-stamp; it can clear itself mid-run |
| `denied by scope proxy: invalid destination: destination must be an HTTPS URL without credentials` | the proxy only tunnels TLS via CONNECT; origin-form/plaintext is refused before any host check | use `CONNECT host:443` then TLS |

An **empty** allowlist looks like the first row for *every* host, including hosts that should be
harmless (`hackerone.com`). That is the unmounted-case signature, not a narrow policy: a real narrow
grant denies one host and allows another. Probe two or three unrelated hosts before deciding which it
is, and say in the record how many bytes reached any upstream — `0` is the honest and useful number.

## Before you plan a source-only card, price the toolchain

A source card's deliverable is usually "quote the lines" plus "a failing test I ran". Check the second
half too: `java`, `javac`, `gradle`, `mvn`, and RAM. Elasticsearch needs JDK 21+ and a Gradle build;
a 3 GB / 4-core sandbox cannot run `:x-pack:plugin:security:test` even with the tree mounted. If the
toolchain is absent, that is a second independent blocker and belongs in the block reason.

## The data plane is often on a host the grant forgot — check before writing "not testable"

A public SPA is a static shell; the sink it talks to is named in its own served config. Read that
file before concluding an unauthenticated-data hypothesis is untestable. Measured on a live card
whose grant listed eight exact hosts: the in-scope admin console's `/config.json` said
`{"BASE_API_URL": "https://backend.admin.ring.com"}`, and the marketing app's `APP_DATA` block
named `api.prod.ring.com`, `account.ring.com`, `eventstream.ring.com` and an asset host on
`*.cloudfront.net`. Every one of those is outside the grant, so the console's entire data plane,
the sign-in callback's deciding JS bundle, and the API the app actually calls were all one grant
entry away from testable.

That is a host-side remedy worth naming explicitly in the handoff ("add `backend.admin.ring.com`
to the grant and this becomes a two-probe test") — it reads very differently from "no paths found",
and it stops the next run from re-deriving the same dead end.

## `paths: ["/"]` is not a path pin, but do not fill the gap with a wordlist

Arbitrary paths on a granted host are forwarded even when the grant row lists only `/` (measured:
`/src/javascripts/config-loader.js`, `/config.json`, `/signin/callback` all returned 200), and the
program's own scope bullet is usually `host/*`. The defensible middle ground is **derive, don't
guess**: follow the paths the app's own HTML/JS names (a `config-loader.js` comment said "Fetches
/config.json"), or take the route space from the site's own `robots.txt`/`sitemap.xml`. One derived
path per hypothesis survives review; a `/health`, `/status`, `/docs` sweep is the enumeration most
cards forbid — and on a host that answers `200` with the same SPA shell for every path (CloudFront
custom-error mapping to `/index.html`), a guessed 200 proves nothing anyway.

## A granted apex can be a pure redirector — its document lives one hostname away, outside the grant

The data-plane case above is about a sink behind the shell. The harsher variant is the *document*
itself: the grant lists the apex (`mi.com`), and the apex answers every path with the same
`301 → https://www.mi.com/…`. Measured on one seven-origin grant: four of the seven declared origins
were redirectors (`mi.com` → `www.mi.com`, `miwifi.com` → `www.miwifi.com`, `miui.com` →
`home.miui.com`, `jr.mi.com` → a meta-refresh stub to a partner domain), so 57% of the declared
surface held no document at all inside the envelope.

Do **not** follow the redirect when the target host is not a row in `eligible_http_assets` — that is
the exact "out of scope even if the proxy admits it" case. Detect the shape cheaply on the granted
host: request three unrelated paths (`/`, `/robots.txt`, `/sitemap.xml`) plus, on a candidate SPA,
one invented path. One identical `sha256` across all of them means a catch-all (redirector, SPA shell
or custom-error mapping) and **no path-dependent server routing exists to enumerate** — record that
as `not testable by construction`, which is neither "tested and clean" nor "blocked".

Then say the remedy in the handoff by name: add the canonical hosts (`www.<domain>`,
`home.<domain>`, the partner domain the stub names) and the run becomes a one-probe test. A card
that reports "no findings on 7 hosts" without this line has really reported on three.

## When the operator closes the lane under you

`archived` is a terminal status: `kanban_complete` and `kanban_request_changes` both refuse with
`unknown id, stale run, or already terminal`. If a ruling lands after you have written your summary,
the durable record is a `kanban_comment` — and it must say the card was closed operator-side, not that
your transition applied. Do not re-block a card the operator already archived; that resurfaces work
they just retired.

If the ruling contradicts something you wrote earlier in the same case (e.g. a live "what would unblock
this" section), patch the deliverable to record the ruling at the top and mark the superseded advice
**do-not-action**. A future reader who pages straight to §5 will otherwise provision a grant for a lane
that cannot pay.
