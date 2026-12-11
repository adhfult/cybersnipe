# Verifying a sink you only have source for

A grep hit for the sink is not the finding. Most "unvalidated sink" hypotheses die on **reachability**, and
reachability is a separate proof from the sink's existence.

## The three-part test

For every `If <input> reaches <sink> without <check>` claim, prove all three or the claim is not a candidate:

1. **Sink shape** — the sink exists and takes the value (grep is enough here).
2. **Reachability** — the *path* from the sink to an event an attacker can cause, including which branch
   and which user gesture. Find every call-site of the enclosing function, not just its definition.
3. **Input path** — the attacker's value actually arrives at the value under test. Grep the *whole* module
   for the reader (`location.search`, `URLSearchParams`, `document.referrer`, `postMessage`) feeding it.

A measured example: a bundle looked like it navigated to an attacker-controllable `postLoginRedirectUri`
"immediately after tokens are stored". In fact the single `window.location.href =` write lived in a
`try again` handler bound **only** to a button rendered **only** in the error branch, and the success branch
contained no navigation at all. Sink shape ✓, reachability ✗, and the stated impact ("leaks the fresh
session") was also mechanically wrong because the tokens sat in origin-scoped `sessionStorage`.

So: **dump the surrounding branch structure, and list every `onClick`/caller that binds the function.** A
one-line grep for `location.href =` would have produced a false candidate here.

## Harness pattern: slice the shipped bytes, do not retype them

Do not re-implement the code under test — copy it out of the artifact at runtime and print its hash, so the
test cannot silently drift from the pin:

```js
const a = src.indexOf("i = () => {");
const chunk = src.slice(a, src.indexOf("return R(() => {", a));
const expr = chunk.slice(chunk.indexOf("() => "), chunk.lastIndexOf("}") + 1);
console.log(sha256(expr));                       // the bytes under test
const fn = new Function("a","b","window", `return (${expr});`)(...);
```

Pitfalls that cost time here:

- An **end marker that swallows the closing token** (`), foo(` instead of `, foo(`) yields an empty slice and
  every later check fails with `undefined`. Assert the slice is non-empty / non-zero-length before using it,
  and put the slice's own sha256 in the log so a reviewer can tell an empty slice from a real result.
- Self-referential handlers (`window.removeEventListener("message", n)`) need the binding evaluated inside
  the same scope: `let n; const h = (n = (EXPR)); return h;`.

## Always pair one negative with one positive control

A harness that only shows "safe input stays safe" is vacuous — it would pass against a broken extractor.
Required set:

- **negative control(s)**: the safe input must not trigger (default value, library-imposed same-origin default);
- **positive control(s)**: a deliberately hostile value **must** trigger, proving the harness can observe the
  bad outcome at all;
- **guard control**: run the same hostile input against a locally patched copy with the check added and show
  it stops firing — and show a benign input still fires through the guard, so the guard is not over-strict.

## Impact is its own claim

Confirming the mechanism does not confirm the impact. Grade it against the program's out-of-scope text
before writing a candidate: forced logout, "session not invalidated after logout", low-impact login/logout
CSRF and theoretical-without-PoC vectors are commonly excluded verbatim. A 5/5 harness proving a forced
logout is a *rejected* lead with clean evidence, not a finding.

## When the source host is open: pin-verified reads and a runnable dist

Host allowlists are per-case *and* per-worker — probe `raw.githubusercontent.com`, `github.com`,
`codeload.github.com`, `api.github.com` and the registry separately; raw+api answering 200 while
github/codeload answer `403 denied by scope proxy` is a normal split. With raw open you can read the real
pin, so never substitute main or a tarball "because GitHub is usually blocked".

- One request gives every blob SHA: `api.github.com/repos/<o>/<r>/git/trees/<sha>?recursive=1`. Assert
  `truncated:false`; a truncated tree silently loses paths.
- Then fetch each file from `raw.githubusercontent.com/<o>/<r>/<sha>/<path>` and verify it is the pinned
  byte sequence: `sha1(b"blob %d\0" % len(body) + body) == tree_entry_sha`. 62/62 matches across
  `packages/`, `e2e/`, `docs/` is a provenance claim you can put in the report; a single mismatch means
  stop and re-read.
- Cite docs from the same pin: shipped `docs/**` is the authoritative statement of intended behaviour,
  and the "demo/reference code is out of scope" exclusion bites findings, not doc quotes.

Running the published package is the strongest way to settle an "is this a real defect" question:

- Verify the tarball against registry metadata: `registry.npmjs.org/<pkg>/<version>` gives
  `dist.shasum` (sha1) and `dist.integrity` (sha512) — compute both on the downloaded `.tgz`.
- `npm` cannot use the sandbox's unix-socket proxy (`EINVALIDPROXY`), so fetch the tarball with the socket
  helper and unpack by hand instead of `npm install`.
- The published `dist` is ESM: import modules by **relative path** (`./node_modules/<pkg>/dist/src/x.js`),
  because the package `exports` map does not expose `dist/src/*`; the file's own `#alias/*` specifiers still
  resolve through the package's `imports` map. Minified dist means match symbols, and line numbers come from
  the pinned `.ts`, not the `.js`.
- External deps only need to *link*, not work: walk the import closure for bare-package names and write an
  inert stub exporting exactly those (`export const x = () => ({})`), iterating on `ERR_MODULE_NOT_FOUND`.
  Document the stub — the tested modules stay unmodified published bytes.
- Ship the `.tgz` inside the PoC zip plus a `setup.sh` that sha1-checks then extracts, and prove the zip
  from a clean unzip (`unzip -d /tmp/x && sh setup.sh && node run_poc.mjs`) before claiming it works.
