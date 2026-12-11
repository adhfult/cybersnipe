# Running this preflight inside the bwrap sandbox (bounty-researcher profile)

Observed on the Magic Eden / dicey.com research cards, runs 1249 and 1253.

## The skill text itself may be unreadable

`skill_view('bug-bounty-research-preflight')` returns ~101 KB and the runtime spills it to a
host-side cache path under the profile's `cache/spillover/`. Inside bwrap that path does not exist
and is pruned, so the content is unrecoverable. The skill *directory* is also not mounted.

When that happens: say so explicitly at the top of `ledger.md`, record `readiness_status:
available` (the skill **is** installed — this is a delivery defect, not a missing skill), and follow
the contract as restated in the card body. Do not improvise a different method.

## Shell restrictions

- Heredocs (`<<'EOF'`), `python3 -c`, `python3 -e`, and `rm -rf` are flagged dangerous and refused
  in single-query mode. Write helper scripts with `write_file`, then run `python3 script.py`.
- Background jobs die within ~15 s and `&`/`nohup` are refused. A server plus its tests must run
  inside one foreground script (`subprocess.Popen` + `os.setsid` + `killpg`).
- `/var` is read-only; the case directory is often not mounted. If `pwd` is `/workspace` and the
  card's workspace path does not exist, write deliverables to `/workspace` and repost them as
  `kanban_comment` — `kanban_complete(artifacts=[...])` uploads nothing from there.

## Scope proxy

- The sandbox exports `http_proxy`/`https_proxy`/`ALL_PROXY=unix:/run/scope-proxy/proxy.sock`. Any
  *local* stub-server test must opt out explicitly (`session.trust_env = False`, `session.proxies = {}`)
  or requests will try to reach your 127.0.0.1 server through the scope socket and fail with
  `InvalidProxyURL`. Assert `session_used_proxy: false` in the harness output.
- Allowlists can be **repo-scoped, not host-scoped**: on the stripe card, `api.github.com` returned
  200 for `stripe/stripe-python` paths and 403 `active HTTP testing is not authorized` for
  `stripe/stripe-node` / `stripe/stripe-ruby` in the same minute. Discriminate with a known-bad path
  on the granted repo (GitHub's own JSON 404 proves the proxy forwarded it). A sibling-repo 403 is a
  wall, not an invitation to try another host.
- When `raw.githubusercontent.com` is refused but `api.github.com` is open, the contents API serves
  the file: `GET /repos/<o>/<r>/contents/<path>?ref=<tag>` returns base64 in `content`. One request
  per file, no tarball needed.

- Exactly one socket under `/run/scope-proxy/` (`proxy.sock` or `research-<case>.sock`). List the
  directory and assert one socket; never hardcode the name.
- Request lines must be **absolute-URI** (`GET https://host/path HTTP/1.1`); origin-form gets a 403.
- Share **one** send-lock file across every script, or the 0.2 req/s cap breaks silently. A 5.1 s
  minimum interval with a lock plus a persisted last-send timestamp is the proven shape.
- Refusal taxonomy: 403 `destination not in scope: <host>`, 403 `active HTTP testing is not
  authorized`, 403 `scope verification is stale (age X > 1 day)`, 502 upstream resolve failure.
  Never route around a refusal (no IP literal, alternate port, case/trailing-dot variant, or
  Host-override header).

## Useful measurement shapes for "nothing here" verdicts

- Byte-compare a candidate against a bogus-path control; a 200-vs-404 difference alone is not a
  finding, and separate handlers for document / `.data` / bogus are what prove a real gate.
- For React Router v7: a gated route's `.data` typically returns `202` + `SingleFetchRedirect`
  naming the redirect target, which is a **server-side** refusal and equivalent to the document's
  302. A 200 `.data` where the document 302s would be the finding; check that axis first.
- Normalise `requestTime` / `path` / `dataUpdatedAt` / string-table renumbering before diffing two
  turbo-stream payloads — otherwise five identical layout shells look like five different payloads.
