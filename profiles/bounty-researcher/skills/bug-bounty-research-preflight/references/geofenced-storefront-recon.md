# Geofenced / locale-routed storefronts

A single-origin e-commerce target can look empty when only the apex is probed. Before
concluding "no reachable surface", enumerate the locale roots, because the country gate is
usually applied to *some* prefixes and not others.

## Rules

1. Probe the apex and two locale roots first (`/`, `/en`, one non-English locale). A `302` to a
   country-selection page on `/` says nothing about `/xx-yy` prefixes.
2. Gulf / non-core locales are frequently left open (they are served by a different pool). On
   trendyol.com: `/`, `/en`, `/de`, `/ar`, `/tr` all 302 to `/en/select-country`, while `/ar-kw`
   (and `/en-kw`, `/ar-qa`, `/ar-om`, `/ar-bh`, `/ar-iq`, `/ar-jo`, `/ar-lb`) render the full
   server-rendered storefront. The whole testable surface existed only under the open locale.
3. Do not try to bypass the gate: it is a UX/routing control, not a security boundary, so a
   bypass has no impact and the policy's unproven-impact rule kills it. Confirm it is not
   cookie-keyed (send the cookies the edge itself set, plus `<CC>_ELIGIBLE=1` variants, plus
   `Accept-Language`) and record the 302s as the gate's property, then move on.
4. Read `robots.txt` for the internal API route families (`/{loc}/get/api/<family>/*`). They are
   recon gold, but expect them gated on gated locales and 404 on the open one — test with an
   identifier you actually saw in public HTML, once.
5. Storefront HTML is a shell; PDP and account data come from a separate API host
   (`apigw.<brand>.com`) that is often in program scope but not in the worker's provision. Say
   plainly that the API half of the hypothesis is out of provision rather than implying it was
   tested.
6. Two sinks to check whenever a search page is server-rendered: the HTML sink (`<h1>`, title,
   breadcrumb) and the embedded JSON blob (`"query":{"q":…}`, `"originalURL"`). Send one marker
   containing `' " \ < > &` and compare encodings per sink; re-run once — the sink string must be
   byte-identical even though the page body length is not (merchandising widgets rotate).
7. Catch-all control must be *content*-discriminating: compare the 404 body size for a random path
   against the size of the 404 family returned for `/config.json`-style paths. Different sizes
   prove a real route table; identical sizes warn of an SPA catch-all.
