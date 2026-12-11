# When the source host is refused: npm registry as the pinned-source route

Measured 2026-11-28T12:2xZ, case `research-vercel`, scout sandbox (bwrap, only egress =
`/run/scope-proxy/proxy.sock`).

## The proxy has two channels, and they fail differently

| call | meaning | behaviour here |
|---|---|---|
| absolute-URI `GET https://host/path` (`scope_client.get`, `fetch.py`) | directory read | allowed only for hosts on the static directory list — `hackerone.com` yes, `registry.npmjs.org` yes |
| `CONNECT host:443` (`scope_client.fetch`, `ghfetch.py`) | tunnelled/active | **403 everywhere**: `denied by scope proxy: active HTTP testing is not authorized` (`researcher-scope.json` had `allow_active_testing: false`) |

Same host, both modes, `raw.githubusercontent.com` / `api.github.com` / `codeload.github.com` /
`objects.githubusercontent.com` / `cdn.jsdelivr.net` / `unpkg.com` / `esm.sh` / `gitlab.com` → 403 with
the 61-byte body above. Do not conclude "GitHub is reachable" from a previous tick's transcript: an
earlier scout run in the same case did read `raw.githubusercontent.com` at 11:18Z, and the same host
was refused an hour later. **Re-probe each tick; report the probe, not the memory.**

Never edit `researcher-scope.json` / the case scope to widen your own reads. Report the wall and the
one operator action that clears it.

## Fallback: the published artifact is the pinned tree

If the program's asset is an OSS repo and the package is published, `registry.npmjs.org` is usually
readable, and the npm manifest pins the commit:

```
GET https://registry.npmjs.org/<pkg>              # packument
  → versions["<v>"].gitHead        # must equal the pinned commit
  → versions["<v>"].dist.tarball   # https://registry.npmjs.org/<pkg>/-/<pkg>-<v>.tgz
  → versions["<v>"].dist.shasum
```

Verify before quoting anything: `sha1sum` of the bytes you stored must equal `dist.shasum`.

**Binaries: `fetch.py` writes text (`open(..., 'w')`, utf-8 `replace`), which silently corrupts a
`.tgz`.** Use a byte-exact client (`scope_client.get` → `write(..., 'wb')`); a 187,847-byte tarball
arrived as 341,536 bytes of replacement characters before that was fixed.

## What the package does and does not contain

Typical obuild/rolldown CLI package (`skills@1.9.1`, 27 entries): `dist/{cli,index}.mjs`,
`dist/_chunks/*`, `bin/cli.mjs`, `docs/`, `package.json` — **no `src/`, no `.map`, no
`sourcesContent`** (grep `sourceMappingURL` → 0).

So you can recover:
- complete function bodies, unminified, original symbol names (`readLocalLock`, `downloadToFile`, …);
- `package.json` `scripts`, `dependencies`, `engines` verbatim (npm does not rewrite `scripts`);
- shipped `docs/*.md`, which often state design intent better than the code does.

You cannot recover: per-module import headers, local-import specifier style (`./x.js` vs `./x`),
duplicate-import risk, original `src/` line numbers. **Label every block `dist/…:N-M`, never
`src/…`**, and say in the handoff which questions stayed open.

## Make the CLI runnable offline (unblocks a functional PoC)

The published tarball's external imports (`yaml`, `tar`, `nostics`, …) are not bundled. Resolve them
from the same allowed host: read each package's packument, pick the highest stable version matching
the caret range in the parent manifest, download `dist.tarball`, check `dist.shasum`, extract
`package/` into `node_modules/<name>`, then walk `dependencies` recursively (~16 fetches for
`skills@1.9.1`). Then `node bin/cli.mjs --version` → `1.9.1`, exit 0.

## Verify the transcription against disk, not against your eyes

Assemble the comment from file slices with a script, then re-parse the assembled markdown: for each
`**`path:start-end`**` label, slice the artifact and compare byte-for-byte. 9/9 identical is the only
basis for the word "verbatim".
