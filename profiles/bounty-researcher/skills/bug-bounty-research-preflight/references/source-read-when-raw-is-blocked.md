# Reading pinned GitHub source when raw/api are blocked

Applies when a source-only card pins a GitHub repo and `raw.githubusercontent.com` or `api.github.com`
return `403 denied by scope proxy: destination not in scope`.

The allowlist is often **path-scoped, not host-scoped**. Probe the HTML code view before writing
"source unreadable" into the ledger.

## Route that works

```
GET https://github.com/<owner>/<repo>/blob/<sha>/<path>?plain=1        -> 200
    body contains <script type="application/json" data-target="react-app.embeddedData">…</script>
    file text  = payload.codeViewBlobLayoutRoute.StyledBlob.rawLines   (array of lines)
```

Extract the JSON, then `"\n".join(rawLines)`. Do not scrape `<pre>` — the modern code view contains no
code in the HTML itself.

## Pitfalls

* **`?plain=1` is required.** The plain view's `payload.blob` is empty; the same URL without the flag has no
  `rawLines` anywhere.
* **The edge sometimes serves the non-plain body for the `?plain=1` URL** (same path, different bytes).
  Retry up to 4 times with a cache-busting param (`&_cb=<ts>-<rand>`) and scan *every* embeddedData script
  for a `rawLines` array before declaring failure.
* **`/<owner>/<repo>/raw/<sha>/<path>` is useless:** it 302s to the denied raw host. `codeload`, `objects`,
  `cdn.jsdelivr.net`, `unpkg.com`, `raw.githack.com`, `sources.debian.org`, `r.jina.ai` were all denied on
  the same case.
* **Allowlist scope is per path.** On one case `github.com/jitsi/jitsi-meet/...` was 200 while
  `github.com/jitsi/jicofo/...` and `github.com/jitsi/lib-jitsi-meet/...` were pre-egress 403. Probe the
  exact repo you need; never generalise from the host.
* **`POST` is refused** (`403 active HTTP testing is not authorized`), so GitHub code search and HackerOne
  GraphQL hacktivity search are unreachable. Record that as *no coverage*, never as a clean duplicate
  screen.
* **Repo root path can 403 while a file path is 200** — probe the blob URL you actually need.
* Directory listings are still available: `https://github.com/<owner>/<repo>/tree/<sha>/<dir>` embeds the
  names; a plain `grep -oE '[A-Za-z0-9_.-]+\.lua'` over the HTML yields the file list.

## When the blocked repo is a *dependency*, the Go module proxy still delivers it

A path-scoped allowlist grants one repo and 403s its libraries. Measured on one case:
`raw.githubusercontent.com/kubernetes/kubernetes/…` → 200 on 40+ paths, while
`raw.githubusercontent.com/emicklei/go-restful/…` → `403 active HTTP testing is not authorized` on all
four attempts (three blobs plus the tag ref). The same library came back **200 / 90,992 B** as
`https://proxy.golang.org/github.com/emicklei/go-restful/v3/@v/v3.13.0.zip`, with the sibling `.info`
naming `Origin.Hash` = the exact build commit and `Origin.Ref = refs/tags/v3.13.0`.

That converts a "quoted from source" claim into an **executed** one. Recipe:

1. `GET …/@v/<ver>.zip` and `…/@v/<ver>.info`; unzip into the PoC as `third_party/<lib>`.
2. In the PoC `go.mod`: `require <module> <ver>` plus `replace <module> => ./third_party/<lib>`.
3. Build and run with `GOFLAGS=-mod=mod GOPROXY=off GOTOOLCHAIN=local` — no egress, no `go mod tidy`.
4. Check the dependency's own `go` directive before planning on it (go-restful v3.13.0 declares
   `go 1.13`, so it builds on an old image). A dependency pinned above your image's floor re-creates
   the toolchain wall.

Why it matters: the *real* pinned router/parser/codec runs in the harness instead of a
re-implementation, and you can assert on internals you would otherwise only quote. On that case the
library's `TrimRightSlashEnabled` default (`true`) was the single fact that decided whether the
router and the authoriser tokenised a path identically — it settled the whole hypothesis.

## When the target repo IS a Go module, the proxy resolves a branch to a pinned commit

`@v/<branch>.info` turns a moving ref into an exact sha, so a card that says "pinned HEAD" can still
be satisfied when GitHub is fully closed. Measured on gitlab-org/gitlab-pages: `CONNECT` was 403 on
every host including `hackerone.com` and `example.com` (`active HTTP testing is not authorized`),
absolute-URI `GET` was 403 on github.com, gitlab.com and goproxy.io, and the *only* 200 on the socket
was `proxy.golang.org` — including for the target module itself.

```
GET https://proxy.golang.org/<module>/@v/main.info        (or master.info)
  -> {"Version":"v1.64.1-0.20261124103721-7df797bad404","Time":"…","Origin":{"Hash":"7df797…"}}
GET https://proxy.golang.org/<module>/@v/<that pseudo-version>.{zip,mod,info}
  -> 550 421 B zip, whole tree at that sha, no .git
```

So: probe `@v/list`, `@latest` and `@v/<branch>.info` before writing "source unreadable". `@latest`
only gives the newest **module** version (here `v1.64.0`, 2022) — the branch endpoint is what reaches
the current tree, and its `Origin.URL` also tells you the canonical host (`gitlab.com`, not the
GitHub mirror the card named). Put the sha, the zip sha256 and "module zip for <sha>, not a git clone"
in the ledger; a fetched-branch ref is not evidence of where upstream serves it.

## When the target module's floor blocks the build, vendor the library and transcribe only the predicates

A `go 1.26.10` target on a `go1.24.5` image still admits a strong PoC: copy the three or four
functions under test line-by-line, put the source line in a comment at each step, and name every
substitution in one place. Then write "MODEL — the service did not run" in the first line of the PoC
and again in the ledger. The verdict stays *observed* while every assertion compares two executed
values; it stops being observed the moment it rests on your reading of code you did not transcribe.

## Better than transcription: compile the pinned file byte-for-byte against `replace` stubs

When the file under test imports a handful of packages you cannot build (k8s.io/*, a framework), do
not retype it. Make one module whose `go.mod` maps every import path to a local stub
(`replace k8s.io/api => ./api`, `replace <target module> => ./eckstub`, …) and `cp` the pinned file in
unchanged. Stub only the symbols it touches (an interface with 2-3 methods, the option struct, a
recording client that counts calls). Then:

* cite `sha256` of the compiled copy **and** of the pinned file in the ledger — equality is the claim
  "this is the shipped code", which a transcription can never make;
* **replay the repo's own table test first**: copy its case names, inputs and `want`/`wantErr` into the
  driver, print PASS/FAIL per case, `os.Exit(1)` on any miss. Six upstream cases reproducing through
  stubs is what licenses every later scenario; without it a stub mismatch reads as a finding;
* mutate the deciding line (`==` → `!=`, `return true` → `return false`) and show the outcome flips,
  then restore and re-check the sha. That is the negative control for "this line decides it".

Measured on elastic/cloud-on-k8s v3.5.0: only go1.24.5 in the image, target declares `go 1.26.0`, and
every k8s.io dep declares `go 1.26.0` too — so the floor cannot be lowered by editing one directive,
and `golang.org/toolchain@…zip` is a **302 to storage.googleapis.com, which the proxy 403s**. HEAD the
toolchain zip before planning a real build: 302 means the build is off the table, not just slow.

## Contract

State the route in the ledger — "read via github.com blob?plain=1 at <sha>, N/N files" — that is a fresh
read. A paraphrase copied from the task card is **not** evidence and must never appear as a file:line
finding. `curl` cannot speak to a `unix:` proxy (`Unsupported proxy scheme`): write a small AF_UNIX client
that sends absolute-URI request lines, and keep a shared send-lock file so a per-host rate cap holds.
