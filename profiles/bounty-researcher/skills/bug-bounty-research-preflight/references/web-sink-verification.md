# Verifying a web sink on a live, source-less target

Measured recipes for the three questions that dominate a live-only web card: can I reach the origin
at all, is the reflected input data or markup, and is that grant file actually mine.

## 1. A Cloudflare managed challenge is triggered by request SHAPE, not by the path

Measured on `www.udemy.com` (2026-11):

| request | result |
|---|---|
| default client UA, `GET /` | `403`, `text/html`, `"Just a moment..."`, `window._cf_chl_opt`, `__cf_bm` cookie, 5,414 B |
| same, `GET /robots.txt` | identical challenge, 5,465 B |
| same, through `CONNECT host:443` | identical challenge, 5,414 B |
| real Chromium UA + `Accept` + `Accept-Language` + `Sec-Fetch-Dest/Mode/Site/User` + `sec-ch-ua*` | **200, 191,284 B** real document |

So: (a) the challenge is emitted **before origin routing**, and therefore a challenged path tells you
nothing about whether any route exists; (b) the fix is a header set, and the header set is the *only*
difference, so record it verbatim in the log (`req_headers` per row) rather than describing it;
(c) keep the plain-UA response as the "no origin body" control and the browser-shaped one as the
positive control.

Do **not** plan to solve the challenge in a real browser when the challenge's own script host is
off-allowlist: the page needs `challenges.cloudflare.com` to run, the scope proxy refuses it, so the
attempt is blocked by scope rather than by the target. Say that instead of "the browser is detected".

A `CONNECT` result and a payload-shaped request are **independent**: here `CONNECT` succeeded *and*
returned the challenge, while the absolute-URI form with the right headers returned the document. Test
both, and count the tunnel as a wire request in the ledger.

## 2. Prove inline-script/RSC escaping by EXECUTING it, not by counting backslashes

Next.js App Router documents carry the page's data in `<script>self.__next_f.push([1,"..."])</script>`.
A grep for `\\"` cannot tell you whether the attacker string broke the literal. Run it:

```js
const pushes = [];
const selfStub = { __next_f: { push: (x) => pushes.push(x) } };
for (const src of inlineScriptsContaining('__next_f')) {
  new Function('self', 'window', 'document', src)(selfStub, {}, {});   // throws on breakout
}
let flight = '';
for (const p of pushes) if (Array.isArray(p) && typeof p[1] === 'string') flight += p[1];
// flight is `id:json` rows; JSON.parse each payload, walk it, collect every string value
```

Score two things: **no script threw** (the literal survived) and **some string value equals the payload
exactly** (the app received the attacker string as data, not as code).

Failing twin: before evaluation, replace the unicode-escaped tag
(`\\u003e\\u003cy\\u003e`) with raw `"><y>`. The literal must then break with
`SyntaxError: Unexpected token '<'` and the checker must exit non-zero. Keep both runs in `evidence/`.

## 3. Pair it with an HTML-parser check on the same bytes

`html.parser` with `convert_charrefs=True` answers the attribute/text question directly:

- `handle_starttag` -> collect attribute values containing the payload; assert the value **equals** the
  payload (entity-encoded source decodes back to the exact string, which is the proof it is data);
- count elements named after the **invented** tag (never `<script>`); require **0**;
- `handle_data` -> assert the text node equals the payload.

Failing twin: `--mutate` that replaces `&quot;&gt;&lt;y&gt;` with raw `"><y>` must produce the invented
elements. Without that run the predicate is vacuous — `<y>` never appearing could equally mean the
parser never saw the payload.

For the browser-level version, build **two synthetic local documents** (raw vs entity-encoded) and load
them in real Chromium from `127.0.0.1`: the payload appends an `<img src=/bcn-xxxx.png>` so execution is
proven by a **server-side beacon hit**, and the DOM dump is scanned for the invented element. Positive:
beacon + element. Negative (the exact bytes the target returned): neither. That pair is what makes
"the target neutralises it" a measurement rather than a claim, and it touches no target host.

## 4. A `researcher-scope.json` with a past `grant_expires_at` may be the PREVIOUS run's file

Measured on one card: the file was read 48 s before the first probe and carried `grant_expires_at`
59 minutes **past**; the first request was refused `destination not in scope`; the same URL was admitted
18 s later. `stat` showed the file rewritten **13 s after that first request** with a fresh
`verified_at` and a four-hour expiry.

So a "stale expiry" read and an "allowlist warm-up" are the same event: a grant hand-off. Before writing
a grant or capability diagnosis, check the file's **mtime** against the first request instant, and re-read
it. An expiry-lapse diagnosis written from the pre-run read would have blocked a run that was authorized
seconds later.

## 5. Log column vs body text, when a heuristic is corrected mid-run

If you fix a classifier mid-run, do not rewrite earlier rows. Leave them and add a derivation from the
artifact that agrees with the ledger — e.g. count proxy denials by `body.startswith('denied by scope
proxy')` rather than by the column the heuristic filled, and print both counts. Reviewers accept a
disclosed defect in the log; they do not accept a log that disagrees with the write-up.
