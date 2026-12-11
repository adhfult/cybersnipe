# CDN edge walls: diagnosing "nothing came back" without guessing

Use when an authorised origin answers every request with a CDN error page instead of a document.
The goal is to say which layer refused you and to avoid labelling untested hypotheses as refuted.

## The signature of an egress-level refusal

Measured on one live card (flickr, `www.flickr.com`): 10 target HTTP rows returned the same 915-byte
`403 … Bad request.` CloudFront page, byte-identical after masking the per-request `Request ID`,
across `/`, a query route, `/favicon.ico` and `/robots.txt`, two header shapes, and **10 distinct**
`via: 1.1 <hash>.cloudfront.net` nodes over 8 m 43 s.

Four checks, in this order, each one request or zero:

1. **Mask the edge request ID before comparing bodies.** `x-amz-cf-id` / `Request ID:` is per-request,
   so raw digests differ on every hit and a naive compare reports "different responses". Mask it and
   re-hash; one masked sha across every row is what proves a single fixed document.
2. **Include a static asset and a plain-text route** (`/favicon.ico`, `/robots.txt`). If they are
   refused too, no document route is reachable and no WAF rule on document paths is implicated.
3. **Read the vendor's reason line literally.** CloudFront says `Bad request.` for a malformed
   request and `Request blocked.` for a WAF match; Cloudflare's bare `403 Forbidden` page (553 B) is
   its block action. The wording decides between "my request shape is wrong" and "a rule matched".
4. **Try `CONNECT`.** A `200 Connection Established` followed by `SSLEOFError` on the TLS handshake
   (reproduce it twice) means the tunnel is granted and then dropped at/behind the edge — that is not
   an application 403 and not a scope-proxy refusal.

## Tell the proxy's refusal apart from the target's

The scope proxy's own refusals are short plain-text bodies (61–174 B) with **no vendor `Server:`
header**, e.g. `denied by scope proxy: destination not in scope: <host>`. Target rows carry the CDN's
`Server:` header plus a per-request edge ID. Quote that pair in the ledger: it proves the proxy
forwarded rather than refused, which is the difference between "harness blocked me" and "target
blocked me".

## Controls expire — re-measure every run

A prior tick's 200 from a control host is not a fact about today. Here `hackerone.com` (the
pipeline's own record host) and `registry.npmjs.org` both returned one byte-identical 553-byte
Cloudflare 403 in the same minutes, where an earlier tick had measured 200 from `hackerone.com`. That
cross-zone identity is the evidence that the refusal is **not program-specific** — and it also
destroyed the last positive control, which is why the honest verdict was `blocked (capability)` with
two candidate causes named and explicitly **undiscriminated**.

## Verdict rules for this situation

- Zero documents, zero payloads delivered ⇒ every hypothesis is `blocked — capability`, never
  `refuted`, never `secure`. A negative is a claim about server-side handling and the server saw no
  input from an application route.
- Do not spend a second card re-shaping headers when path, shape, method, time and edge node have all
  been shown non-discriminating. The cheapest next step is one `GET /` from a different egress.
- A required input document that is itself behind the wall (here `html.gne`) is **not obtained**. Say
  so; do not transcribe an allow-list you could not read and do not infer what it permits.
- If the program record host is also refused, the policy pin cannot be re-verified: mark the hash
  `UNVERIFIED THIS RUN` and label every quoted policy fragment `CARD-ONLY`.
