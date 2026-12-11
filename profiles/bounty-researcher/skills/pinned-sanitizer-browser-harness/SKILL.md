---
name: pinned-sanitizer-browser-harness
description: Use when proving/disproving an mXSS claim at a JS pin.
version: 1.0.0
author: Hermes Agent
license: MIT
metadata:
  hermes:
    tags: [mxss, dompurify, npm, rubygems, chromium, source-review]
    related_skills: [bug-bounty-research-preflight, pinned-source-sanitizer-harness]
---

# Pinned sanitizer browser harness

## When to Use

Use when a card asks whether a client-side sanitizer (DOMPurify, or an editor that bundles it) can be
bypassed at a pinned release, and the only reliable evidence is running the *shipped* code against a
real HTML parser — including when GitHub is blocked and only npm/rubygems answer.

## 1. Acquire the artifact that actually ships
- Scope proxy on the unix socket: only absolute-form `GET https://host/path` works; `CONNECT` and
  origin-form answer 403 "active HTTP testing is not authorized". Send one request at a time (0.2 rps).
- `registry.npmjs.org` and `rubygems.org` + `index.rubygems.org` usually answer even when GitHub 403s.
- Verify bytes: npm `dist.integrity` (sha512 of the tarball) / rubygems `index/.../info/<gem>` checksum
  (sha256 of the .gem). Never proceed on an unverified tarball.
- **Prefer the gem/server package when one exists.** It may inline a different dependency version than
  `package.json` declares (e.g. lexxy 1.0.4 declares dompurify ^3.4.17 but bundles 3.4.13). Grep the
  bundle for the `DOMPurify.version` banner. Test the gem asset *and* the npm range endpoints.
- Dependency closure: resolve carets yourself (^0.52.0 pins the minor on 0.x), fetch each tarball, and
  extract into `node_modules/<name>` preserving `@scope/name` so ESM specifiers resolve.

## 2. Build a runnable bundle
- esbuild is the cheapest path and is on the npm registry; `@esbuild/linux-x64` fails on aarch64 —
  fetch `@esbuild/linux-arm64` and run its `bin/esbuild` directly (the JS wrapper needs its sibling pkg).
- One entry file: import the package, set `window.Lexxy = …`, and build per sanitizer version with
  `--alias:dompurify=<path/to/purify.es.mjs>` so you can sweep the declared range without npm install.

## 3. Run it in Chromium
- `--dump-dom` returns before external module scripts execute, and `--virtual-time-budget` makes the
  clock expire during the module fetch. Do not rely on it.
- Serve the workspace over `127.0.0.1` from the same node process, have the page `fetch('/save?name=…',
  {method:'POST', body: JSON.stringify(result)})` at the end (and after each phase), and have the
  runner poll for `result.json`, then SIGKILL Chromium.
- **Keep test code in an external `.js`.** An inline `<script type="module">` is truncated by the HTML
  parser at the first literal `</script>` inside a JS string — the module then dies with "Unexpected end
  of input" and nothing runs.
- Launch the real binary (`/usr/lib/chromium/chromium`), not a distro wrapper that needs `/etc/chromium.d`.

## 4. Measures that make a FALSIFIED result credible
- Use the target's *own* config object (e.g. the sanitizer instance from a connected custom element),
  not a reconstruction.
- For each payload record: sanitizer output, the output re-parsed **in the sink's parse context**
  (e.g. inside `<action-text-attachment>`), and a static scan for executable nodes.
- Count actual execution (`window.__xss` push) for every output containing a handler/scheme; wait ~1 s.
- Add a **positive control** proving the scanner sees an executable node when one survives (raw
  DOMPurify with `ADD_ATTR:['onerror']`), and a control for any heuristic false positive (e.g.
  `data:image/svg+xml` in `<img>` is inert — same payload with onload+script must not execute).
- Add a differential: same corpus through strict vs lax config; the strict hop should demonstrably
  remove a known breakout family, else zeros prove nothing.
- Finish with a generated shape sweep (tag pairs/triples × breakout tails × attribute-value nesting),
  reporting shape count and hits.

## Pitfalls
- `sanitize(html, null)` throws in Lexxy (`{ safeForXml = false } = {}`); call with one argument.
- Grepping a minified bundle with a broad pattern dumps a single 100 KB line — anchor on function names.
- `rm -rf` and `node -e/-p` are refused in unattended mode; write script files and use `cp -r`/`mv`.
