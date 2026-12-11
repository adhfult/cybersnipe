# Offline browser harness for JS/DOM source lanes

A source-review lane is only worth commissioning when the researcher can *execute*
something. Reading JS source with no interpreter confirms nothing (the failure mode of
15 prior runs). This image can run a real DOM, and this file is the proven recipe.

## 1. Chromium binary

`/usr/bin/chromium` is a **broken wrapper** in this image:

```
/usr/bin/chromium: 92: .: cannot open /etc/chromium.d/*: No such file
```

It prints no DOM. Use the real binary:

```
/usr/lib/chromium/chromium --headless=new --no-sandbox --disable-gpu \
  --allow-file-access-from-files --virtual-time-budget=8000 \
  --dump-dom file:///tmp/page.html
```

`--allow-file-access-from-files` is REQUIRED for `<script type="module">` from `file://`
(otherwise: blocked by CORS, origin `null`). `--virtual-time-budget` lets promises and
`setTimeout` settle before the DOM is dumped. JS genuinely executes: a probe page whose
inline script sets `textContent` returns `js-ran:2`.

Harmless noise on stderr: dbus, fontconfig, `Failed to parse environment variable http_proxy`.

## 2. Getting JS libraries with no npm

There is **no npm registry egress** (only `hackerone.com`, `www.hackerone.com`,
`github.com`, `api.github.com`, `raw.githubusercontent.com`) and no `node_modules` cache,
so `npm install` always fails. Fetch single ESM builds from raw instead and mount them
with an HTML import map:

```html
<script type="importmap">{"imports":{"dompurify":"./purify.es.mjs","trix/":"./src/trix/"}}</script>
```

Proven example: `https://raw.githubusercontent.com/cure53/DOMPurify/3.4.2/dist/purify.es.mjs`
(68,879 bytes, imports cleanly). A repo's own `dist/` is usually **not committed** at a
tag (e.g. basecamp/trix has no `dist/`), so point the import map at `src/`.

## 3. Measuring execution, not reasoning

Insert sanitized output into a live element, then check a flag the payload tries to set:

```js
window.__xss = 0;
sink.innerHTML = sanitized;               // scripts never run in an innerHTML write
await new Promise(r => setTimeout(r, 60)); // give onerror/onload a turn
const executed = window.__xss;
```

Pay a payload only if `executed > 0`. Also dump the sanitized string: a *surviving
attribute* (e.g. Trix's `data-trix-*` force-kept JSON) is a channel, not yet a bug — the
bug needs a sink that consumes it.

## 4. Replicating a library's sanitizer faithfully

Copy the library's own wrapper logic verbatim into the harness rather than approximating
it: hooks, pre-passes, config object, and the order they run in. Example (Trix v2.1.19,
`src/trix/models/html_sanitizer.js`): `uponSanitizeAttribute` hook force-keeps
`/^data-trix-/` and drops `data-trix-serialized-attributes`; a `sanitizeElements`
TreeWalker removes forbidden elements/comments and non-allowlisted attributes; lists get
re-parented; then DOMPurify runs with
`{ADD_ATTR:["language"], SAFE_FOR_XML:false, RETURN_DOM:true}`.

Baseline measured that way (2026-11-28, DOMPurify 3.4.2): 8/8 standard mXSS payloads
neutralised. That is a **falsification result to record**, not a reason to fall back to
code reading — extend the corpus (namespace confusion around math/svg/mglyph/style/table,
`template`, `foreignObject`, `<noscript>` reparsing) plus library-specific nesting.

## 5. What to put in the card

Give the researcher the exact command line, the exact raw URLs and byte sizes, the
harness snippet, and the baseline results — then a falsification gate: "if nothing
executes, record falsified with the harness output and stop". Never hand over a pin
without telling the researcher whether it is executable.
