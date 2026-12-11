# Extracting state and schema from a Next.js App Router page (zero-request projection recovery)

Measured on `whatnot` (HackerOne 52975), 2026-11-19. All of it is local analysis of one `GET`.

## 1. The page embeds its own GraphQL operation documents

`GET https://www.whatnot.com/browse` (200, 945,228 B) contained **23 `fragment … on …{…}` definitions** in
the HTML, including the complete selection for a `LiveStream`:

```
fragment LivestreamBaseTile on LiveStream{id activeViewers adCampaign{id status}isHiddenBySeller
  livestreamLabels:labels livestreamCategories{id label deeplink}startTime status streamService
  tags{id label}thumbnail{id smallImage:url(...)}trailerUrl title
  user{username id profileImage{id url key bucket}premierShopStatus{isPremierShop}
       sellerBadges{label asset title}}...LiveStreamBookmark}
fragment LiveStreamBookmark on LiveStream{id isUserOnWatchlist totalWatchlistUsers}
```

**Why this is decisive:** GraphQL returns only selected fields, so the client's own selection *is* the
server's public projection. A hypothesis of the form "an unauthenticated read discloses private
seller/attendee fields" is refuted by the selection containing no such field — no payload battery, no
route discovery, one fetch. Extract with
`re.finditer(r'fragment ([A-Za-z0-9_]+) on ([A-Za-z0-9_]+)\{', html)` then brace-match each body.

Back it with a **field-token census** over every fragment: tokenise `[a-z][A-Za-z0-9_]*` inside each
body and diff against a sensitive-name list (email, phone, address, ssn, token, secret, streamKey,
rtmp, attendee, bidder, buyers, ipAddress, paymentMethod, kyc). Measured: 165 distinct tokens, 638
total, 0 sensitive — quote both numbers, because "0 sensitive" without the denominator is vacuous.

## 2. Two containers, and the flight extractor finds only one

| container | JS shape | parse as |
|---|---|---|
| RSC stream | `self.__next_f.push([1,"<json string>"])` | `json.loads` each string literal, concatenate |
| Apollo SSR state | `(window[Symbol.for("ApolloSSRDataTransport"] ??= []).push({"rehydrate":{…}})` | **JS, not JSON** |

A run that only decodes `self.__next_f` gets a clean 537,673-char flight stream and then reports
"0 FeedEntity objects" while the raw HTML census says 72. That contradiction is the tell.

**The rehydrate blob contains bare `undefined`**, so `json.loads` dies at the first
`"data":undefined` (measured: `Expecting value: line 1 column 40`). Substitute the bare token first:

```python
blob = re.sub(r'(?<![\w"$])undefined(?![\w"])', 'null', blob)
obj = json.loads(blob)
```

Then walk for `o.get('__typename') == 'LiveStream'` etc. Two refinements: the blob may sit under a
query key like `"rehydrate":{"_R_<hash>_":{…}}`, and an app can emit **more than one** transport push,
so iterate every `"rehydrate"` occurrence rather than taking the first.

## 3. A config-gate literal can falsify the lead that named it

A prior run carried `idsRequiringAuth` as an unexplained literal and a future-run lead ("suggests a split
between ids that do and do not require auth"). Grep found it **twice in the homepage HTML already
captured**, and brace-matching the enclosing object gave:

```
staticSettings.live = {"idsRequiringAuth":[],"usernamesRequiringAuth":[]}
staticSettings.doomsday = {"allLivesRequireAuth":false}
```

It is a per-stream config gate, **not a route table, not a route literal, not a query document**, and both
arrays are empty. So unauthenticated livestream reads are the *configured product state*, and the list
that would create an auth split does not exist. That is a **closure by citation**, strictly stronger
than the discovery-exhaustion verdict the previous run was stuck on.

Rule: after grepping a lead literal, always brace-match the JSON object it lives in and read its **value**
before planning requests around it. A lead whose value is `[]` or `false` is a falsified premise, not a
target.

## 4. Soft 404s look like rich pages

`/live`, `/v1`, `/sitemap.xml` all returned **404 with 600–610 KB of `text/html`** — a full Next.js error
render. Never read `Content-Length` as evidence of a page: the discriminator is
`cache-control: private, no-cache, no-store` plus the error render, and the contrast case is a real 200
document in the same run. Trailing-slash variants 308 (`/live/` → `/live`) before the 404, which reads
like a route and is not.

## 5. `services.*` entries are proxies, and the proxy tells you the method

The public runtime config names `{api, auction, live, graphql, events}` as `{path, url}` pairs, where
`path` is the same-origin proxy and `url` is the internal origin. Probing the proxy is how you learn a
route's *method* without the internal host:

| path | result | reading |
|---|---|---|
| `/services/api/v2/login` | **405** `{"detail":"Method Not Allowed"}` (31 B, FastAPI) | route exists, POST-only |
| `/services/graphql` | **307** → `http://api.whatnot.com/graphql/` | rewrite exists, POST-only |
| `/services/graphql/` | **404** `Not Found` (9 B) | control: trailing slash does not route |
| `/services/events/v1` | **307** → `/v1/` | proxy target soft-404s on the web host |

Under a GET/HEAD-only envelope a 405 is the *end* of that route, not a hint to try harder. Record
"POST-only, method-closed" and stop.

## 6. Distinguish catch-alls per host — they are not one population

`live-service.` and `auction-service.` roots → **34 B** `sha256 ff73da17…` (byte-identical across both, and
identical to the previous run). `api.` root → **404, 0 bytes** (`e3b0c442…`, the empty-string sha). Same
status code, different body — so a verifier that counts `status == 404` as "one catch-all" merges two
distinct behaviours. Always group by `(status, body_sha, length)`.

## 7. HackerOne's HTML hacktivity search cannot answer a duplicate query

`GET /hacktivity?queryString=<anything>` → **301** to `/hacktivity/overview`, **discarding the query**.
`/hacktivity/overview?queryString=<x>` → 200, **1,795 B**, a JS shell; a real query and a
guaranteed-absent query return the identical shell **except the per-render `csrf-token`**. Normalise that
token before comparing or the shas differ and it reads like a real result. Conclusion for the ledger:
`duplicate_check = NOT COMPLETED (no machine-readable search available)`, never `completed`.

## 8. An absent program-record key needs a control program

`resolved_report_count` is absent from whatnot's `/whatnot?format=json`. Fetch a program that certainly has
disclosures and compare key sets: `gitlab?format=json` carries `resolved_report_count: 2280`, and it is the
**only** structural difference (whatnot 50 keys, gitlab 51). That makes "absent" a property of whatnot's
record rather than of the format — otherwise the absence carries no information in either direction.
