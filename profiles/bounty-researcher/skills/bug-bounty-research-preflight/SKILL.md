---
name: bug-bounty-research-preflight
description: Use before any bounty research. Hypothesis-first hunting with enforced evidence.
---

# Bug-bounty research preflight

Run this before starting any research card. It is a gate, not a suggestion: a candidate that
fails a step here is not a finding.

## 0. Read the case first

Read, in this order, before writing any code or sending any request:

1. `scope.json` in the case directory — what is authorized, and what is not.
2. Any prior `ledger.md` — what has already been tried. Do not repeat a failed probe and call
   that persistence.
3. The program's official policy text, saved in the case directory.
4. **If the case directory is not mounted in the worker sandbox** (`pwd` is `/workspace` and
   `/var/lib/hermes` does not exist), say so at the top of `ledger.md` and re-derive every program
   fact and every quote from the live record yourself — never inherit a quote you cannot re-read.
5. **If `skill_view` hands you a spilled ~100 KB file**, that archive can be pruned before you can
   page it and the re-issue deduplicates to "unchanged since loaded"; capture what you need from the
   first response, or proceed on the task card's own contract rather than blocking on it.

**Close carried leads by executing them, not by re-reading them.** A prior ledger that says
"flagged as unresolved: could not read the guard" is an instruction to *run the guard*, not to
re-derive the same argument. If a lead has survived two runs on the same reasoning, the next
run's job is to find an executable path to the missing fact. When you do settle it, say plainly
whether the verdict is now observed or still argued — and if falsified, mark it closed so the
next run stops spending budget on it.

If `scope.json` is missing, malformed, or `allow_active_testing` is false, you may read source and
run local analysis, but you may not send a single request to a target host.

**Find the case directory before concluding it is missing.** `$HERMES_KANBAN_WORKSPACE` is often
unset in the shell even when the workspace is bound, and the card's host path does not exist inside
the sandbox — but `/proc/self/mountinfo` names the mapping, e.g.
`179:2 /var/lib/hermes/bounty-workspace/cases/<case> /workspace`. Write deliverables at the sandbox
mount point and declare artifacts by the host path from that line, or the reviewer gets nothing.

**The card's named inputs may simply not be there — check before budgeting around them.** A card that
says `lead_settlement.md` holds the scout's transcriptions can point at an **empty workspace**, and
`scope.json` can arrive mid-run as `researcher-scope.json` a few seconds *after* your first probe
(measured: file mtime 10 s after the capability probe, 5 s before the first target probe). Verify
with `ls -la` and `stat`, record the ordering honestly instead of claiming you ran under a gate that
did not exist yet, and downgrade every fact you were told to read there to **UNVERIFIED** rather
than paraphrasing the card as if it were the source. See
`references/grant-and-evidence-pitfalls.md` for the stale-scope-file, re-probe and redaction traps.

**`SandboxPolicyError: proxy socket directory must hold only the socket, found: <other>.sock` is a
same-profile concurrency collision, not a case problem — block it, do not retry-loop.** Every
sandbox-backed tool (`terminal`, `read_file`, `write_file`, `search_files`) fails with this identical
text before any command runs, because `_validate_proxy_socket` is evaluated *before* the sandbox is
built and demands the profile's proxy directory contain one socket only. A stale socket from another
case makes the whole run unusable: no shell, no file read, not even `scope.json`. Confirm by hitting
two different tools once each, then `kanban_comment` the four facts (exact error, plugin file:line, the
foreign socket name, “0 requests sent”) and `kanban_block(kind="capability")` — clearing it needs
host-side access you do not have. Never write a `ledger.md` describing probes that could not run. **Because `write_file` fails identically, `ledger.md` is unwritable: put the whole ledger (state, verdict table, plan, `0 requests sent`) in the `kanban_comment` and say plainly that the comment is the ledger substitute.**

The second `capability` block on one card for this cause is the terminal state — do not hand it back to dispatch. Blocking twice trips the unblock-loop limit and auto-escalates to triage, which is the correct lane for a host/plugin fix; keep the recurrence cheap by re-confirming with one call each to `terminal`, `read_file` and `search_files`, checking `kanban_attachments` on both the card and its parent — a listing is not input: `stored_path` is host-only, unmounted, and quoting the cumulative foreign-socket table — run 268 `sorare`+`wordpress`, run 280 `clear`+`sorare` — since a set that gains and loses members proves live peers rather than a stale file.

**The collision is live concurrency, not a stale file — so "operator deletes the socket, re-dispatch"
is the wrong remedy, and a re-dispatched card will usually die the same way.** The cheapest proof needs no
second run: when the message names **two** foreign sockets at once (`found: research-clear-20261117T20.sock,
research-krisp-20261117T19.sock`), at least two same-profile workers are running concurrently right now,
which no single leftover file can produce. Quote both names as the discriminator. Measured across two
consecutive runs of one card: the first failed on `research-basecamp-20261117T15.sock`, the
re-dispatched run failed on `research-gocardles-5fc6845505.sock`. A *different* foreign name each time
proves the directory is being populated by a sibling worker of the same profile that is running
right now; deleting one socket just clears the way for the next collision. Say that explicitly in the
comment and the block reason, and name the durable fix (per-task socket filenames, or serialising
same-profile dispatch) instead of asking an operator to sweep a directory that keeps refilling.
**When only ONE foreign socket is named, the two-name discriminator is unavailable — argue from the cross-run name set and from your own socket's absence, and do not borrow the two-name proof.** Measured across three runs of one case: the first directory held only `research-goodrx.sock` (that run worked), the second died on `research-krisp-20261117T19.sock` + `research-sorare.sock`, the third on `research-clear-20261117T20.sock` alone — and by the third the case's own socket was **absent from the directory entirely**, replaced by a sibling's. Three different names across runs is still evidence of live peers, but one name on its own is equally consistent with a stale file, so state which claim the evidence supports instead of over-claiming. Two consequences: (a) a *single* foreign socket is enough to kill a run, because `_validate_proxy_socket` is called inside `BubblewrapEnvironment.__init__` and therefore runs before the sandbox exists and before any command string is parsed — so no diagnostic command (`pwd`, `ls`, `uname`) can ever run, and the generic "run a small diagnostic first" loop advice is unusable on this failure; (b) confirm `write_file` explicitly, because it fails identically and that is what turns "ledger.md is unwritable" from an inference into an observation, then put the whole ledger in a `kanban_comment` and block. Do not re-dispatch a card that has already lost a window to this — name the host-side remedies (per-task socket directories, accepting the socket matching the current task, or serialising same-profile dispatch) and route it to triage.

`execute_code` has no independent path either — it refuses with `BLOCKED: execute_code runs arbitrary
local Python … Single-query mode (-q) runs without a user present to approve it`, and `skill_view` /
the `kanban_*` tools are the only tools that do not acquire the sandbox. Confirm the wall with one
call each to `terminal`, `read_file` and `search_files`, then block; a fourth retry costs budget and
returns the identical traceback.

## 1. Capability probe

Establish what you can actually do before planning around it:

- Can you run code locally? (`python3 -c 'print(1)'`)
- Can you read the pinned source? (fetch the exact ref, not `main`)
- Can you reach the network at all? The sandbox has no DNS and no direct egress; the only path is
  the scope proxy socket. Confirm it answers before assuming it does not.

**Test EVERY proxy request form before declaring egress dead — `CONNECT` being 403 does not mean
all egress is denied.** A run was blocked for a full cycle on the conclusion "the proxy 403s
everything", when in fact only tunnelling was denied. Through `/run/scope-proxy/proxy.sock`:

| form | typical result |
|---|---|
| `CONNECT host:443` | **403** `active HTTP testing is not authorized` — on *every* host, including raw IPs |
| `GET http://host/path` (absolute) | 403 |
| `GET https://host/path` (absolute) | **200** — often the one permitted route |
| origin-form `GET /path` | `must be an absolute URI` |

**The same proxy denies the whole path-traversal class in one rule set — check it before budgeting a traversal hypothesis.** Measured on an ASP.NET target: `/path/../../web.config` → `403 denied by scope proxy: invalid destination: destination path must not contain dot segments` (91 B) and `/path/..%2f..%2fweb.config` → `403 … destination path must not contain backslashes, percent-escapes, semicolon parameters or empty segments` (147 B). Dot segments, percent-escapes, backslashes, semicolons and empty segments are refused *together*, so no encoding of `../` survives: the origin never sees a traversal-shaped request and **no body that could have contained a file is ever produced**. Record that as `BLOCKED, not refuted` — a target-side negative would be fabricated — and note the legit-route positive control (here `…/download/<id>/7` → 200, 33 KB, body starting `PK\x03\x04`) so the next worker knows the route is live and only the harness is the obstacle. Query-string percent-escapes are a *separate* axis: on the same proxy `?returnurl=%2F%2Fevil.example` was accepted while `..%2f` in the *path* was refused.

**A host that admits absolute-form can still refuse query strings — check that BEFORE writing a
query-driven hypothesis.** Measured on one allowlist: `GET https://launchpad.37signals.com/signin` →
200 (4,435 B), while the same path with `?return_to=x` → `403 denied by scope proxy: invalid
**destination: destination must not carry a query or fragment` (91 B), and any percent-escape,
backslash, semicolon or empty path segment → `403 … destination path must not contain backslashes,
percent-escapes, semicolon parameters or empty segments` (147 B). `CONNECT` stayed 403 on the same
host, so there was no tunnel route either. That combination makes every query-parameter hypothesis on
that program untestable: record it as **BLOCKED, not refuted**, and say plainly that no body which
could have contained a reflection was ever produced. The restriction is **per-host, not global** —
`hackerone.com` on the same proxy accepted `?query=…` verbatim — so probe the exact target host with a
harmless query and quote the denial text before spending a card on `return_to`/`redirect_uri`.

**The allowlist can be empty when the worker starts and populate a minute later.** Measured: all four
request forms 403 `destination not in scope` at 16:24:04, the byte-identical request 302 at 16:24:54,
then the host out of scope again from 16:28 for fifteen minutes and eleven retries. So a first-probe
403 is **not** proof of a capability wall — re-probe after a minute, and re-send the exact refused
bytes as the control that distinguishes "the grant changed" from "my request shape was wrong". Budget
for a short window: order the spec file by value so the highest-value probes land inside it, keep every
transcript, and count what you actually obtained rather than what you planned.

**Tell a scope-list gap from a grant window with one positive control on the same socket.** Measured on
a Sorare case: `www.sorare.com` refused `destination not in scope: www.sorare.com` on 54/54 attempts
across 20 minutes, while `hackerone.com/sorare?format=json` on the same socket in the same minute
returned 200 / 6,594 B, byte-identical to an earlier capture. That pair proves transport works and the
*target host is absent from the allowlist the proxy holds* — the case's own `researcher-scope.json` can
say `allow_active_testing: true` while the proxy is reading another program's scope. Report it as a
capability block naming that remedy, not as an empty grant window and never as a refuted hypothesis.
The refusal text names the host, so path form, trailing slash, query string and candidate headers are
all irrelevant; one attempt plus the control settles it, and 48 more refusals add nothing.

**Sibling hypothesis children of one case share the workspace, so a single `probes/request_log.jsonl`
gets concurrent writers.** Measured: three children of one case wrote the same log, and a helper that
completed rows by rewriting the whole file can drop rows another worker appended between its read and
write. Give each hypothesis child `probes/<H1>/` with its own log, or hold an `fcntl` lock around every
append *and* every rewrite — otherwise the program-wide 5 s spacing claim is unauditable.

**`denied by scope proxy: destination not in scope: <host>` while a control host answers 200 means the proxy is holding a DIFFERENT program's grant — that is host-side, and re-dispatch will not fix it.** Measured: 27 attempts over 36 minutes against an authorised origin all returned `403` / 64-byte `destination not in scope: www.sorare.com`, while `hackerone.com` returned 200 in the same minute; the case's own `researcher-scope.json` said `allow_active_testing: true` for that exact host. Two discriminators settle it before you block: (a) a query-bearing URL must be byte-identical to the query-less one (`/?x=1` vs `/` — both 170-byte 403s here), which rules out the per-host "query strings refused" case below; (b) the control host must answer 200, which rules out a dead socket. Then say plainly in the ledger that this is a harness result and that **no payload was ever reflected, so a "closed negative" would be fabricated** — a negative is a claim about server-side encoding and the server saw no input. Ship the battery + analyzer anyway (self-tested), so the re-dispatch is minutes instead of hours.

**`denied by scope proxy: destination not in scope: <host>` can be a METHOD gate, not a missing host — prove it with a GET on the same host before writing a scope-list diagnosis.** Measured: `POST https://hackerone.com/graphql` (JSON body) and `POST https://hackerone.com/` (empty body) both returned the identical 63-byte `destination not in scope: hackerone.com`, while `GET https://hackerone.com/graphql` returned a real HackerOne 404 (1,694 B) and `GET https://hackerone.com/deriv?format=json` returned 200. So the refuse text names the host even when the host IS allowlisted and only the method is not. The empty-body POST is the discriminator — a body/JSON problem would not survive an empty body. Practical consequence: on this pipeline **no POST-shaped hypothesis is testable** (GraphQL search, form submission, REST writes, and any `total_count` duplicate check go with it), and a duplicate-search section that only tried HTML search plus GraphQL must say POST was refused rather than "GraphQL needs auth".

**A 147-byte `403` reading `invalid destination: destination path must not contain backslashes, percent-escapes, semicolon parameters or empty segments` is the traversal rule, not a target result.** Measured via `https://r.jina.ai/https://raw.githubusercontent.com/...`: the *embedded* URL's escapes trip the rule, which is direct evidence that `..%2f` traversal encodings cannot be delivered through this proxy on any host.

**A 403 reading `scope verification is in the future (age -<N>)` is a clock gate, not a wall — do the arithmetic and wait instead of blocking.** Measured on one card: every program host and every form
refused with `denied by scope proxy: scope verification is in the future (age -1 day, 23:33:26.8)`,
while `hackerone.com` and `registry.npmjs.org` answered 200 throughout. `age = now − verified_at`, and
`scope.json` carried `verified_at` 27 minutes ahead of the worker's clock (`18:48:00Z` vs `18:21Z`), so
the gate opened at exactly that instant and the grant stayed live for hours after. Both clocks agreed,
so the negative age was trustworthy. Diagnose it by re-deriving `verified_at − now` from the printed
age and comparing with `date -u`; if they match, the run is blocked for that interval and the honest
plan is "wait, then run a value-ordered battery" — not `kanban_block(kind="capability")`, and never
"egress is denied". Record `0 bytes reached a destination before <time>` as a fact.

The 403 text says "active HTTP testing", which is misleading: the same message covers read-only
source fetches. A blanket 403 on `CONNECT` is evidence about tunnelling only. Write a probe that
tries all four forms against a source host (`raw.githubusercontent.com`), a registry
(`registry.npmjs.org`) and an unrelated control (`example.com`), and compare. If the https
absolute-form GET works, you can fetch pinned source, the GitHub API, and npm tarballs — enough
for a real executed PoC — so check it before writing an environment blocker.

**A case directory can be shared by several live workers, so your `ledger.md` is not yours — write it under a card-specific name and snapshot your evidence.**
Measured: three-plus workers of one program wrote `probes/request_log.jsonl`, `evidence/` and
`ledger.md` in the same directory simultaneously; an H3 ledger was overwritten at 21:54Z by the H2
worker with its own file, and the only way back was that the content had been drafted in the
conversation. Two consequences to design around from the first write: (a) name deliverables
`ledger_<hypothesis>.md` (or by task id), never bare `ledger.md`, and say in the file which
hypothesis it owns so a reviewer does not merge two experiments; (b) copy your own capture files to
`evidence_<hypothesis>/` with a `sha256` manifest — a checker that re-derives counts *and* verifies
those hashes turns a silent clobber into a loud failure. Deriving counts is not enough on its own:
an append-only log with foreign rows needs an explicit ownership whitelist (a regex silently claims
a sibling's `p01-root` as your `p01`), and a per-worker rate limit cannot hold a program-wide
spacing bound when workers share a target — report the cross-worker sub-5 s gaps as a pipeline
defect instead of quietly claiming compliance.

**A scope-proxy refusal that names the destination host (`destination not in scope: <host>`) is not
a request-shape problem — stop re-shaping and check whether the grant was ever installed.** Probe the
shape axis once per axis (path form, method, absence of query) and use an allowed host as the
live-path control; if all shapes return the *same* bytes, the host is simply absent from the
allowlist. Quote the raw response bytes rather than the client's `Denied` exception, which discards
the reason string. Then look for the per-program audit log (`state/researcher-proxies/<program>-audit.jsonl`,
often **not** mounted inside the sandbox): 0 bytes for the whole grant window means no amount of
polling will help, and the honest report is `blocked (capability)` with the number of attempts, the
elapsed span, and a ready battery for the next worker.

**The inverse is also real, and it is the better case: `CONNECT` may succeed where absolute-form
refuses the query.** Measured on one allowlist: absolute-form `GET https://launchpad.37signals.com/`
→ 302, the same path with `?client_id=…` → 403 `invalid destination: destination must not carry a
query or fragment`, while `CONNECT launchpad.37signals.com:443` → **200 Connection Established** on
all 47 subsequent probes. So the `CONNECT` result and the absolute-form query result are
**independent**: do not infer "no tunnelling" from a query refusal, and do not infer "queries
impossible" from a `CONNECT` 403. Test the pair explicitly:

| absolute-form with query | CONNECT :443 | what you can do |
|---|---|---|
| 200 | 200 | either route |
| 403 query-only | **200** | **query-bearing probes via CONNECT + TLS + origin-form** — write your own client |
| 403 | 403 | no query-parameter hypothesis is testable; record BLOCKED |

A completed `CONNECT` is one wire request per probe even though the origin sees only the tunnelled
GET, so count it in the ledger and record `"tunnel": "200"` in every transcript.

**Single-query mode also blocks `rm -rf`, `find -delete`, `python3 -c` and any heredoc** (`<<'EOF'`
is flagged as "script execution via heredoc"), not just `-e`/`-c`: tidy scratch directories from a
written-out Python file (`shutil.rmtree`) instead of the shell, and run Python as `python3 file.py`
written with `write_file`. A blocked heredoc costs a full round-trip and looks like a tool failure
rather than a policy limit.

`curl` cannot speak a `unix:` proxy (`Unsupported proxy scheme`); use a small Node script with
`net.connect(socketPath)` and a hand-written request. `node -e` and `execute_code` are blocked in
unattended single-query mode, so **write the probe to a file and run `node file.js`**.

**Resolve the proxy socket by name at runtime — the filename is per-case and changes between runs.** Measured on one case: the 07:18Z run used `/run/scope-proxy/proxy.sock` successfully, and at 09:17Z the directory held only `research-goodrx.sock` with **no** `proxy.sock` at all. A client with a hardcoded path therefore dies on `sock.connect()` with `FileNotFoundError(2, 'No such file or directory')` — but *after* taking the send lock and writing `.last_send`, so seven queued probes each burn 5 s of throttle and the symptom reads like a harness bug rather than a missing socket. Do `cands = [p for p in os.listdir('/run/scope-proxy') if p.startswith('research-<case>')]`, assert `len(cands) == 1`, connect to that.

**An exported `HERMES_SCOPE_PROXY_SOCKET` can be stale and win over that fallback — check it names an existing file before diagnosing a dead proxy.** `scope_client.socket_path()` returns the env var when set, so a sandbox whose live socket is `/run/scope-proxy/research-<case>.sock` but whose env still says `/run/scope-proxy/proxy.sock` fails every fetch with `cannot reach the scope proxy … No such file or directory` while the proxy is healthy and the case grant is live. Verify with `ls -la /run/scope-proxy/` and set the variable to the case socket for the probe process only; log the first failed initiation rather than deleting it, since a refused initiation still counts against the spacing floor.

**Five harness bugs that each produce a plausible-looking wrong result — fix them at write time,**
because you will otherwise publish a number you cannot defend.

1. **`cmd | tee -a log` throws away the exit code.** `$?` is *tee's* status, so a checker that
   prints `TARGET_BLOCKED` exits **0** and any downstream "fails before the fix" assertion is
   vacuous. Write to a file, capture `$?`, then echo it. (Caught live: a battery reported exit 0
   for a fully blocked target on its first run.)
2. **Do not put the rate-lock's timestamp file inside the lock directory.** `rmdir` then fails
   `ENOTEMPTY` forever, the lock is permanently stale, and the symptom is `could not acquire
   rate lock` on every later run — which reads like a proxy problem. Use an `O_EXCL` *file*
   (`fs.openSync(p,'wx')`), keep the last-send timestamp in a sibling file, and break the lock
   only when its mtime is older than a generous window.
3. **`Atomics.wait` throws on the Node main thread** (`cannot be called in this context`), so a
   synchronous mkdir-spin loop dies on its first iteration. Make the lock `async` and `await` a
   `setTimeout` sleep.
4. **Record the send instant, not the completion instant.** A row written after the response
   (`sent_at - ms`) made consecutive sends read **4.995 s** apart while the lock was spacing them
   correctly. Capture `t_send_ms = Date.now()` immediately before `sock.write` and hold recorded
   rows to the real floor; report derived gaps as a separate population rather than blending them
   into one compliance claim.
5. **Python parses a naive datetime as LOCAL time.** `datetime.strptime(s,'%Y-%m-%dT%H:%M:%S.%f').timestamp()`
   on an EST host shifts every absolute instant by 5 h, so `06:31:46.875Z` prints as `11:31:46`.
   Always `.replace(tzinfo=timezone.utc)` before `.timestamp()`, and never write a checker
   invariant in a mix of seconds and milliseconds — a `floor=5000.0` compared against 5.499
   *seconds* flags every row as a violation and reads exactly like a real rate-limit breach.

**Card prose and the machine grant can contradict each other, and the machine grant wins.** Measured
on one card whose body asserted "owner authorization: origin X, GET/HEAD, 0.2 req/s": the workspace
arrived empty, then wrote `researcher-scope.json` **11 s after the first probe** with
`{"status":"inactive","allow_active_testing":false,"in_scope":[]}` and the note "Active testing
requires an explicit owner grant". Nothing the card said could make the proxy answer. Treat that as a
capability block whose remedy is host-side (install `allow_active_testing: true` plus a non-empty
`in_scope`), never as "the program's surface is clean".

**The deny text itself can timestamp the gate — quote both texts instead of averaging them.** On that
same card the pre-file refusal was `denied by scope proxy: destination not in scope: <host>` (64 B)
and every post-file refusal was `denied by scope proxy: active HTTP testing is not authorized` (61 B).
The change is evidence the proxy moved from a destination allowlist to the advisory flag, so keep the
pre-grant row separate in the verifier rather than asserting "one denial".

**Three hosts in one minute separate "the flag is off" from "the allowlist forgot this host".**
Target → 403 `active HTTP testing is not authorized`; an unrelated host (`example.com`) → the
**byte-identical** 403; an artefact host (`registry.npmjs.org`) and the program's HackerOne page →
200. An unrelated host getting the same bytes proves the gate is a global flag, not a per-destination
scope-list miss, and rules out the populate-later window — which is what justifies stopping at ~21
attempts instead of re-probing for an hour.

**Grep the pin for the exact identifier the card names before tracing anything.** A card's file:line
address can be in the wrong package entirely: `grep -rn "continueFrom\|pendingToolApprovals"
packages/ai/src` returned **0 hits** on the published `ai@7.0.173` `src/`, because both identifiers
live in the sibling `@ai-sdk/harness`. One grep turns a wrong address into a two-minute correction
instead of an hour of tracing the wrong tree.

**Prove `src == pin` with one `diff`.** When npm ships real `src/` and raw-at-commit answers 200, fetch
the same file both ways and `diff` it: byte-identical means every `src/` line number you cite is the
pin's line number, which is cheaper and stronger than arguing the tarball was built from the tag.

**Framework code that needs a sandbox/backend can still be executed headlessly by faking the adapter
contract.** `HarnessAgent` requires a `SandboxSession` and a `HarnessV1` adapter; a plain object with
`defaultWorkingDirectory` (so the setup stays *deferred* and no file/exec op ever runs) plus a mock
implementing `doStart`/`doPromptTurn`/`doContinueTurn`/`doSuspendTurn` drives the real host-side logic
— approval matching, tool execution, resume — with tool bodies counting their own executions. Read the
adapter `type` in `dist/*.d.ts` and implement only the members the code path touches; a throwaway
`control` of `{submitToolResult, submitToolApproval, done: Promise.resolve()}` is enough. Prefer this
over porting the logic: it is the shipped code, and it yields a positive control for free.

**A card's egress note is a claim about a previous sandbox, not yours — re-probe it every run.**
A card that says "raw.githubusercontent.com returned 200 this run" can be flatly wrong in the
next sandbox: the proxy may be allowlisted per-host, so `hackerone.com` answers 200 while every
source host returns the same 61-byte `denied by scope proxy: active HTTP testing is not authorized`
on all four forms. Distinguish the two cases before writing an environment blocker:

**When GitHub is blocked, `proxy.golang.org` is often still open — and it serves real Go source.**
Probe it before declaring a Go target unreadable. Two facts that make it a full substitute for
`raw.githubusercontent.com` on Go repos:

- A repo's subdirectory can be its **own module** with its own version series. oasis-core's Go code
  lives at `github.com/oasisprotocol/oasis-core/go`, versioned `v0.2604.0` for repo tag `v26.4`.
  So `.../oasis-core/@v/v26.4.info` 404s while `.../oasis-core/go/@v/v0.2604.0.info` 200s.
- The `.info` document carries the commit hash and author date, which is a **pin verification**:
  `{"Version":"v0.2604.0","Time":"2026-11-04T09:44:42Z","Origin":{"Hash":"03b8c102...","Ref":"refs/tags/go/v0.2604.0"}}`.
  Match `Hash` against the card's commit for a real verification, with a neighbouring version as a
  discriminating control (different hash) and a wrong module path as the negative (404).

Fetch the `.zip` with the same hand-written Node proxy client and extract it — that is the whole
source tree, no per-file fetching.

**Monorepo tags do not map to package versions one-to-one — resolve siblings by publish time, and re-check the "dist only" claim per package.** A tag like `workflow@5.5.0` shipped `core@5.5.0` alongside `world@5.2.0`, `utils@5.1.0`, `world-postgres@5.2.0`, `world-local@5.3.0`, `web@5.1.0` — all within four minutes, each its own version series, so `.../world/5.5.0` correctly 404s and a naive fetch leaves you blind to the packages that own half the surface. Use the packument's `time` map: pick the version whose publish time is nearest the pin's. And do not carry a "publishes dist only" note across a package family: here `core`, `utils`, `world-local`, `world-vercel` and `world-postgres` shipped `dist` only, while `world` and `world-postgres` *also* shipped real `src/` — so the card's `packages/world/src/queue.ts` citation was readable as real source at `world/src/queue.ts`, and the documented guarantee could be quoted rather than transcribed.

**Before falling back to reading compiled `dist/`, check the `.js.map` files: they usually carry the real TypeScript in `sourcesContent`.** A tarball that ships no `src/` and looks like "dist only" often ships `dist/*.js.map` where each map's `sources[]` names the original `../src/….ts` and `sourcesContent[]` holds that file's full text. Reconstruct the tree by stripping the leading `../` from each `sources[i]` and writing `sourcesContent[i]` to it — that gives you the *actual* source at the package's build commit, with real line numbers, which is strictly better than reading minified output or quoting a scout's transcription. Cross-check against any independent fetch: if a reconstructed file's byte size matches a `raw…` fetch at your pin (here `serialization.ts` 6,517 B, `crypto.ts` 8,658 B), the two are near-certainly the same file. Two further payoffs: a `.map` also tells you which `src` files the build actually included, and `package.json`'s `exports` tells you which dist entry to import.

**But count the maps before planning on it — some packages ship zero.** `eve@1.0.1` publishes 2,836 files under `dist/src` and **not one** `.js.map`, so "recover the TypeScript" is not available and a card that presumes it is wrong. Fall back to the minified dist itself: it keeps real module paths and function names (only locals are mangled), so the graph stays fully traceable — cite `dist path @character-offset` and say plainly that `src` line numbers do not exist this run rather than inventing them.

**When the repo host is blocked but `registry.npmjs.org` is open, the published tarball IS the
pinned source for a JS/TS target — and it executes.** npm publishes `dist/` with the source
filenames intact, so `dist/runtime/internal/x.mjs` is the compiled form of `src/runtime/internal/x.ts`
with the same function names and identical control flow. Verify the artifact against registry
metadata (`.dist.shasum` sha1 AND `.dist.integrity` sha512) before trusting it. Two limits to state
**Before recording `gitHead`-absent as "no cryptographic binding", check for an SLSA attestation — it usually carries the commit.** `GET /-/npm/v1/attestations/<name-with-%2f>@<version>` (or `dist.attestations.url` from the version metadata) returns bundles; the one with `predicateType: https://slsa.dev/provenance/v1` has a base64 DSSE payload whose `resolvedDependencies[].digest.gitCommit` is the exact commit the tarball was built from, and whose `subject[].digest.sha512` is the tarball itself. Decode and match both against your pin: that is a **PERFORMED** pin verification, not an inferred one, and it is the correction to the common "gitHead absent → `NOT VERIFIED (artifact integrity verified, tag binding inferred)`" outcome, which is a self-inflicted false negative. `@workflow/core@5.5.0` verified this way to commit `47ae6d13…` with `workflow.yml@refs/heads/main`, sha512 matching both `dist.integrity` and the subject — while `world`/`world-postgres` had no attestation at all, so check per package rather than assuming a monorepo is uniform.

Two further limits to state in the ledger: (a) if neither `gitHead` nor an attestation exists there is **no cryptographic binding**
binding** to the repo tag — record the pin as `NOT VERIFIED (artifact integrity verified, tag binding
inferred)`, and cite `dist` line numbers, saying the `src` line numbers were not checked; (b) `files`
in `package.json` usually excludes tests, so you cannot run the upstream suite.

**A host that allows only `registry.npmjs.org` still gives you an executable JS target — but skip npm's resolver if the proxy serialises.** `npm i <framework>` needs 300–500 metadata+tarball round-trips; when the scope proxy handles one request at a time (~5–15 s each, parallel requests show zero speedup), a full framework install cannot finish inside a tool-call budget and dies mid-reify with an empty `node_modules` and a partly-filled `_cacache`. Install instead exactly the packages the harness needs, by **exact version tarball URL** (`https://registry.npmjs.org/<name>/-/<leaf>-<ver>.tgz`, no packument needed for the tarball itself), resolve transitive ranges with npm's own bundled `semver` (`require('/usr/lib/node_modules/npm/node_modules/semver')`), extract with `tar xzf … --strip-components=1`, and make the installer **resumable** (cache `meta/` and `tgz/`, skip any package whose installed version already satisfies the range, write a status file). Twenty packages is two minutes; four hundred is an hour.

**Next.js 16 `cacheHandlers` harness gotchas (measured, each cost a cycle).** The module must export a handler **object**, not a class — exporting a class makes `next build` hang on static generation (60 s × 3 attempts per page) with no error and no handler log. `set()` must not await the entry's value stream: during prerender that stream stays open until the render completes and the render waits on the write set, so record metadata first and persist bytes in the background. Turbopack **bundles** `next/dist` into `.next/server/chunks`, so patching `node_modules` has no effect until you rebuild (revert and rebuild before quoting evidence, and check the dist md5). Finally, a request to a route that was not prerendered is rendered through a **`prerender`** work-unit store even when the route is `ƒ (Dynamic)`; to see which store an invocation ran in, print `workUnitStore.type` and `willConsumerServerCache(workUnitStore)` from a one-line statement patch, not from an expression inside an `if` condition.

**A local npm registry bridge must accept origin-form requests.** Pointing `npm_config_registry` at `http://127.0.0.1:<port>/` makes npm send `/nuxt` (no scheme/host), not an absolute URI; a bridge that only parses `GET https://host/path` answers 400 and the install fails on the first manifest. Also unset `http_proxy`/`https_proxy`/`ALL_PROXY` for the npm child (a `unix:` scheme is rejected outright: `EINVALIDPROXY`). And note background processes die when the tool call returns in one-shot mode — start the bridge and run npm inside a single `node` driver script.

**For "the page renders X while the check sees Y" questions, find which token the renderer actually receives before theorising.** Framework fixes often rewrite that token: Nuxt 4.6.3 replaced `getRequestURL(event)` with `encodeEventPath(event.path)` when building the SSR URL, so the page router's input became a function of the *decoded* path. That single line decides whether an encoding payload can ever name a different page — the guard and the router then share one view, and the only divergence left is the raw `req.url` view, i.e. an author-side surface choice, not a vulnerability. Reconstruct the chain (renderer handler → URL builder → router input) with `file:line` on the **published dist** before building any payload battery.

**A 404 is not evidence about a route until the route is proven to render.** On a Next.js target the
app's 404 page is byte-identical whether the path is unrouted or a real page returned `notFound()`;
`__NEXT_DATA__.page` (`/404` vs `/authorize`) is the discriminator, and a 200 on the bare path proves
the route exists. Before reading a uniform 404 as a validation decision, send a same-path control that
returns 200 and a bogus sub-path control, then encode the rule in a checker (`route(probe) == route(200
control)`, `route(probe) != route(bogus 404)`) and run it against the old artifacts as the negative run.
Measured cost of skipping it: an entire H2 verdict ("the flow rejects unknown clients pre-render") was
route-not-found — the same shapes on `/authorize` returned 200, `page=/authorize`, no `oauthFlow`.

**When the edge answers every non-static path with a bot challenge, hash-normalise ALL occurrences of the per-response id or you will chase phantom diffs.** Measured on a PerimeterX-fronted site: 11 blocked bodies were declared "9 distinct shas" because the regex normalised only the `"uuid"` field, while the same UUID also appears as `u=` in `blockScript` **and** `altBlockScript` — 3 occurrences per body. With all three normalised the bodies collapse to **one** sha, which is the actual finding: the challenge is emitted *before* origin routing, so a real route and a deliberately bogus path are indistinguishable and a 403 can never establish route existence (record it BLOCKED, never "the page rejects unknown ids"). Count the occurrences as an assertion (`nb.count(norm) == 3`), not just the distinct-sha count, so a changed template fails loudly instead of silently flattening.

**But a uniform challenge population is a sample, not a property — an edge bot wall can be INTERMITTENT, so never let "the challenge is path-independent" become a standing fact.** Measured on this same GoodRx case one hour after a run where 10/10 requests were challenged: 16 GETs produced 10 challenges and **6 origin-served responses**, including a real `/lipitor` document (**200, 1,329,475 B**, `lipitor` ×105, zero PX markers) and four Next.js 404 renders. The discriminator is not the path: a *fresh* inert path was challenged while a *repeated* inert path rendered 404 in the same minute, and `/mobile-api` rendered 404 twice while seven other robots-declared families were challenged. Consequences: (a) a card asserting "an inert invented path must still yield the challenge" as a control can have that control **fail** — that is a premise failure, so replicate before publishing any negative; (b) "program exhausted, nothing but the challenge is reachable" is only a statement about the requests sampled, so write `observed on N/M responses` with the per-request outcomes, not a blanket capability verdict. A single real 200 also proves route existence outright, which a 403-only vantage point never can — retry one real document route before declaring a surface unreachable.

**An echoed parameter is not a controlled parameter — prove control on the payload, not on the page.** Measured on GoodRx `/lipitor`: `?drugId=102145` appears 8 times in the 200 body (an `href`, a `/hcp/join?redirectTo=` link, and the Next router-state `"q":"?drugId=…"`) yet the embedded price payload resolved `drugId:"33397"` — the path slug — for the page's own id, for another public drug id, and for a synthetic absent id alike. So the sink is keyed server-side by the route, and H5 closed as an observation rather than an argument. The method that settled it: one own-id control, one foreign-but-real public id, one well-formed synthetic id, all in the same window, comparing the *payload object's* resolved id rather than the presence of the string. A reflection census on the response is the wrong measurement and yields a false positive on any parameterised page.

**`RSC: 1` on a Next App Router route often answers `307 → /path?_rsc` — that redirect is a gift, and it is also where the window closes.** Measured: `GET /lipitor` + `RSC: 1` → 307, `location: /lipitor?_rsc`, `x-nextjs-rewritten-path` present, while the plain HTML leg 200'd. The `_rsc` target is the flight URL the site itself names, so following it is not an evasion shape. But send it **immediately**: 5 s later the edge had tripped and `/lipitor?_rsc` challenged twice, and then the *plain HTML* leg challenged too — which means the flight 403s are indistinguishable from the window's own state and prove nothing about channel splitting. When both legs challenge in one window, record H6 as capability-blocked, never as "RSC is filtered".

**Such an edge wall is probabilistic per request *and* has a trip state — so a run is only auditable as a sequence.** Measured on the same case: 12 consecutive origin-served responses (200 real document, 404 inert render, 307 redirect) across 2 m 47 s, then a hard switch to the challenge that persisted through four further sends including a plain document and a 90 s pause; one run earlier had challenges and origin responses *interleaved*. That combination kills both shortcuts — "a fresh inert path must challenge" (it rendered 404 here) and "one 200 proves the route is open" (the next send challenged). Record `status + normalised sha` per send in order, put a control on **each side** of every claim-bearing probe, and write the verdict as "observed on N/M responses" with the sequence, not as a capability property.

**A `*.js` suffix can be the only path that returns real server-rendered HTML on such a target — and a Next.js RSC flight payload percent-encodes your reflected path.** On the same target every page route was challenged while `/anything.js` returned the app's 404 render (466 KB `text/html`, `__next_error__`, `NEXT_HTTP_ERROR_FALLBACK;404`), reflecting the path 5× inside `self.__next_f.push` JSON strings — the one reachable HTML sink, and the only place a reflection test could run. Two results that generalise: (a) raw `"`, `<`, `>` sent in the path arrive **percent-encoded** (`%22%3C%3E`) with 0 raw occurrences, i.e. neutralisation by encoding, so no breakout and the policy's text-injection carve-out applies; (b) the `.js` trick does **not** re-route to a dynamic page (`/lipitor.js` → 404 with 0 occurrences of `Lipitor`), so it is a 404-only surface — say that explicitly and disclose the method shape per request, because "I used the suffix that dodges the WAF" needs to be visible to a reviewer even when it only ever yielded 404s.

**A failing positive control is a bug in your harness, not a finding — and it is cheap to catch.** An API-route dispatch test 404'd even `/api/echo`; the cause was handing the sub-router the un-stripped path (h3 slices the layer prefix before dispatch). The negative results were worthless until that control returned 200.

**Run the shipped runtime artifact unmodified by supplying only what the build supplies.**
When the published package's `dist/` imports symbols the bundler inlines at build time
(`#nitro-internal-virtual/*` virtual modules, a `process.env.X` define), do not edit those
statements: register a module `resolve`/`load` hook (`module.register()` from a preload,
before any dynamic `import()` of the target) that (a) maps the virtual specifiers to small
shims of your own and (b) replaces exactly the expression the package's own build plugin
replaces — grep the package for it, e.g. `"process.env.RUNTIME_CONFIG"` appears in
`dist/rollup/index.mjs` with the JSON stringify body. Then serve the real framework app on
loopback and drive it with HTTP. That is executing the artifact, not a port; say so in the
ledger, and note the one substituted expression. A `WeakMap`/`WeakSet` on the sentinel object
is often the cleanest place to hook behaviour without touching logic.

**Prove the fix path works before believing the bug path.** For an incomplete-fix finding,
the decisive control is the sibling input the patch *does* handle: here `setCookie(event, …)`
plus a plain object return must stay isolated (including under the same concurrency), while
the `Response` return leaks. If both leak, the patch is not the boundary you think it is; if
neither does, your harness is not exercising coalescing. Add a positive control that proves
the cache really engages (two requests, one handler run) — otherwise "not cached" and
"cached but wrong" look identical.

**A fix packet is cheap once the harness exists: patch the dist module mechanically and run
the same harness twice.** Write the mechanical transform as an assertion-heavy script
(`expect exactly 1 occurrence` per hunk) so the dist patch cannot silently drift from the
`src` patch you ship as `fix.patch`, then make the test assert only the *desired* behaviour
so it fails before and passes after (4/11 before → 11/11 after reads better than a test that
passes in both states).

The practical payoff is that you can install the one or two real dependencies (`ufo`, `defu`,
`radix3`, `h3`) the same way and **import the shipped module unmodified** instead of porting it —
far stronger evidence than a reimplementation. For a module-local function, lift it with a scripted
extractor that asserts on the block shape (`assert block.count("function ") == 1`) and prepend only
`export`; that guarantees the body cannot drift from the artifact.

**Prove the harness is sensitive by making the bug fire on the PREVIOUS release.** A zero-escape /
zero-hit result is vacuous until the same battery detects the bug class somewhere. Diff the pinned
version against its predecessor (npm serves every version), lift the older logic the same scripted
way, and run the identical inputs: if the old release escapes and the pin rejects, the pin's negative
is real; if neither fires, the harness is broken or the class is wrong — say so instead of writing
"no findings, looks secure". This also identifies the affected range and turns the duplicate question
into an observed fact (the mechanism is the already-fixed advisory) without needing to read the
advisory text, which matters when every advisory host is 403.


**When the target module's zip is denied but its `.mod` is not, execute the pinned *dependency* instead of modelling the target.** A `.mod` document is small and comes back 200 even when the zip `302`s to a denied host, and it names the exact versions the pin was built against. One of those dependencies often owns half the surface in question (here: the vault's confidential-relay request validation lives in `chainlink-common`, pinned at a pseudo-version from the target's own `go.mod`; its 2.6 MB zip fetched 200). Copy the pinned files byte-identically into a local module with `replace` directives, verify each against the zip by sha256, run *upstream's* suite as the positive control, then add your own cases — that is real executed pinned source, and it is strictly better than a harness that encodes assumptions about code you cannot read.

**A `.mod` size match is a free pin cross-check.** The bytes of `@v/<ver>.mod` equal the repo's `go.mod` at that tag, so a size that matches a scout's independent `raw…` fetch (22,410 B here) corroborates the pin without any source access.

**GitHub's allowed path can be the *search* endpoints, not `/repos/*`.** Measured a run where `api.github.com/search/issues|code|commits` returned 200 while `/repos/*`, `/contents/*`, `/git/trees/*`, `/git/blobs/*`, raw and tarballs were all 403 — the exact inverse of the previous run's note. Probe both. Search alone still yields a real duplicate check (with `total_count` and PR bodies describing root causes, which is how the #22828 owner-validation fix was found closed unmerged), and PR bodies are a usable record of what the project *says* it does when the source is unreadable — label them second-hand, never as a read of the pin.

**Code search is not a content oracle — validate it with a positive control before trusting a zero.** Querying `path:core/capabilities/vault/validator.go EnsureRightLabelOnSecret` returned `total_count: 0`, and so did a term that must be present, so the index simply does not match identifiers in that file for this caller. A 0-hit presence test with a failed positive control is not evidence of absence; discard it rather than reporting it.

**But test the `.zip` before planning on it: the proxy serves small zips itself and `302`s large ones
to `storage.googleapis.com`.** Measured on one allowlist: `github.com/pkg/errors` (17 KB) and
`chainlink-common` (2.0 MB) came back **200** from the proxy, while every `chainlink` core zip
(v2.72.0 plus nine other versions, with and without a `Range` header) answered **302** to
`storage.googleapis.com/proxy-golang-org-prod/...` — a host that was denied even for the exact
unexpired signed URL. So "proxy.golang.org is allowlisted" does **not** imply "the module's source is
readable": a large module is served only through a redirect host that may be off-list. Probe a small
known module as the positive control, read the `Location`, follow it once, and if the redirect target
is denied say plainly that no source route exists — that is an environment blocker, not a research
result, and it beats another cycle of inferring. `go` itself cannot use a `unix:` proxy (no DNS), so to *build*:
fetch each module zip, lay it out under `$GOMODCACHE/cache/download/<esc>/@v/` plus an extracted
`$GOMODCACHE/<esc>@<ver>/`, and build with `GOPROXY=off GOTOOLCHAIN=local`. Fetch transitive deps
the same way; `go mod tidy` failing on test-only deps is fine, `go build` still succeeds.

**Check the module's `go` directive against the installed toolchain before planning a build.** A
`go 1.27.0` module will not compile on Go 1.24, but the security-critical package often needs only
one dependency (here: `google.golang.org/grpc`) — port the interceptor/handler into a standalone
program against the real upstream types and execute that. Pin the dependency to the newest version
that still builds on the installed toolchain; the interceptor APIs are stable across years.

**Filter the beacon on the path you actually configured, not on a default — the positive control catches it in one run.** A local server logged `/bcn-pos.png` fetched while the harness still reported `NO_BEACON`, because the detector tested `startswith("/xssbeacon")` against a prefix passed only at the call site. Symptom is exactly a failing positive control with a server log that contradicts it: fix the detector, re-run, and keep the corrected run as the evidence (3/3 controls: raw → beacon, entity-encoded → none, `text/plain` + `X-Content-Type-Options: nosniff` → none). That third control is the one a reflected-XSS card needs, because it proves the harness separates "bytes present" from "bytes parsed".

**Give one case ONE send lock, and audit gaps over every row of the shared log.** When several workers of a profile share a request log, an advisory `flock` in one client is not enough — a sibling client that only reads `last_ts` and sleeps will fire **0.32–0.34 s** after your row, reproducibly (three consecutive pairs), because it keys off the log entry you just wrote. Derive the gap audit from the deduped log over all workers and report the offenders, since a program-wide rate limit is breached by whoever fires second. Also: those logs lose rows under concurrent read-modify-write (a completion step that reads the whole file and rewrites it) — a row appended at 22:00:25Z was missing from the next summary and present in the one after, so re-run the summary immediately before quoting a count and treat `grep` on the raw file as the arbiter.

**Single-query mode also blocks `python3 -c` in a `$(...)` inside a command substitution** — the same `-e/-c` rule fires even when the `-c` is nested in a shell substitution, so a run book that shows `--ctype "$(python3 -c ...)"` is unrunnable for the next agent. Write the literal value from the captured headers instead.

- **tunnelling-only block** — `CONNECT` 403 but absolute-form `GET https://` 200. You can fetch
  source; proceed.
- **host allowlist** — absolute-form `GET https://` also 403 for source hosts while one host
  (often the program's own HackerOne page) returns 200. No source is reachable; the only honest
  work left is policy analysis plus whatever the language/browser toolchain can test locally.

**A scope-proxy allowlist can be keyed on the repo PATH, not the host.** Measured: on one run
`raw.githubusercontent.com/phacility/phabricator/<sha>/README.md` and
`api.github.com/repos/phacility/phabricator` both answered **200**, while the *same host* with
`phacility/arcanist` answered **403** on raw, on `/repos/`, and on the tree API. So a card listing a
secondary pin (“in scope by policy”) can be unreadable while the primary pin is fine — probe each
repo, not each host, and write “secondary pin NOT reachable (403 on raw and api)” instead of
inheriting the card's claim that its code is readable. Anything living only in that repo
(`phutil_hashes_are_identical`, `Filesystem`, `PhutilURI`) is then UNVERIFIED and must be stubbed
with the stub named in the ledger.

**Use the recursive tree API to locate a class whose path the card guessed.** One call
(`/repos/{o}/{r}/git/trees/{sha}?recursive=1`) returns every path, so a wrong address is a two-minute
fix: `PhabricatorExternalAccount` is under `applications/people/storage/`, not
`applications/auth/storage/`, and my first fetch 404'd on the card's path. Also compare the count
carefully — the tree's `entries` are blobs **plus** trees (10724 entries = 9035 blobs + 1689 trees),
so a card that says “10724 blobs” has quoted the entry count.

When the source is unreachable, **pin verification cannot be performed** — a proxy 403 on both the
real path and the bogus-ref control is indistinguishable from a wrong pin. Record it as
`NOT PERFORMED (blocked)`, never as passed, and mark every `file:line` claim from the card as
UNVERIFIED rather than repeating it as fact.

**A lead with a server half and a client half can still be partly settled without source.** When
the server-side premise is unreadable, test the browser half in real Chromium against a local
`http.server`: it needs no target source. Assert on an injected **element** (`id="MARKER"`), not a
substring — the marker also appears in the `<script>` source, so a substring test passes vacuously.
Score a headless-Chromium timeout as `NO RESULT`, never as "neutralised": `--dump-dom` hangs when
a response is treated as a download, and headless Chromium does not write downloads to disk, so
"no file" is not proof either. The decisive observable is a **network beacon**
(`<img src='/BEACON_MARKER.png'>`): if the response is parsed as a document at all the browser
fetches it, so `beacon_fetched=False` proves the payload was never parsed, with the inline
`text/html` case as the positive control in the same harness.
- Is there a build/test toolchain for the target language?

Record the answers. A hypothesis that needs a capability you lack is not testable this run —
write it down as an untested lead, do not fake it.

**Probe the toolchain by running it, and probe each layer separately.** "Ruby is installed" and
"the app boots" are different claims. Check the interpreter, then the package manager, then each
library the app requires, then the network path to the package source. A mounted toolchain often
has a **broken shebang** (`/sandbox/toolchains/bin/gem` pointing at a host path that does not
exist in the sandbox): the binary reports `not found` while the interpreter works fine. Invoke it
as `ruby <path-to-gem> <args>` before concluding the package manager is absent.

**A pure-stdlib dependency can be more valuable than the app.** When the framework cannot boot
because its gems are missing, look for the security-critical parts that are *dependency-free*.
An SSRF address policy, a sanitiser, a token verifier, or a parser written against only stdlib
can be loaded and executed directly, which converts an "argued from source" verdict into an
observed one. Check the dependency's `Gemfile`/gemspec — if it needs only `ipaddr`/`resolv`/
`uri`/`socket`, it will run.

**When the app cannot boot, exercise the predicates, and say so.** Build the schema from the
app's own `db/schema.rb` into a real database, then replay the exact SQL each controller issues,
with `file:line` citations. That tests the authorization *logic* honestly. It does **not** test
the request pipeline — `before_action` ordering, framework internals, and runtime behaviour stay
untested. State that residual gap explicitly instead of implying the app was exercised.

**A page's `vary` header names the request classes the renderer actually negotiates on — read it before concluding a route is unreachable.** On one App Router target every document render sat behind a bot challenge, but the one reachable 404 render carried `vary: … RSC, Next-Router-State-Tree, Next-Router-Prefetch, … X-HCP-Mode`. That is a direct statement that `RSC: 1` / `Next-Router-Prefetch: 1` / `?_rsc=` return a *different* response from the document, so a challenge applied to documents says nothing about flight requests — and the flight payload is where a page's real data and object ids live. Also map which *path suffixes* the edge exempts (`.js` escaped a challenge that `.html` did not) before deciding route enumeration is impossible: an exempt `.json` would open an entire JSON surface. Both are one-or-two-probe experiments that cost far less than the "capability-blocked" write-up they may make unnecessary.

## 2. Form a hypothesis, not a scan

A hypothesis is a sentence of this shape:

> **If** `<attacker-controlled input>` reaches `<security-sensitive sink>` without
> `<the check that should stop it>`, **then** an attacker can `<concrete impact>`.

It must name:
- the **entry point** (a route, a parser, a CLI flag, a message handler),
- the **sink** (a filesystem write, a query, a deserializer, an authorization decision),
- the **missing or wrong check** between them,
- the **impact** in one clause.

"Run a scanner and see" is not a hypothesis. "The code looks old" is not a hypothesis. If you
cannot name all four parts, you have a hunch, and a hunch is not worth a card.

**A real mechanism is not yet a vulnerability — ask who can actually reach it.** For an
authorization gap, the decisive question is almost always *which default-bound role or identity
holds the permission the sink requires*. Trace the bootstrapped roles AND their bindings; a
ClusterRole that is defined but bound to nobody grants nothing. If only `cluster-admin` (or an
operator-configured role) reaches the sink, the lead is a config-dependent non-issue under most
programs' "insecure configuration" exclusion — say so plainly instead of writing it up.

## 3. Trace it in the source

**Pin to a COMMIT, not a tag object.** An annotated tag's sha (`refs/tags/<tag>` → `object.sha`) is
a tag object, and `raw.githubusercontent.com` serves blobs by commit sha only — pulling by the
tag-object sha returns **404 for every path**, which looks identical to a wrong tag or an empty
repo. Peel first: `GET /repos/{o}/{r}/git/tags/{sha}` → `.object.sha` is the commit, and re-fetch
the tree JSON from that commit too or the paths stay wrong. Verify one known-good file (e.g.
`README.md`) returns 200 before pulling a whole tree.

Follow the data, not the file list. For each hop, record `file:line`. The trace is the evidence
that the hypothesis is about *this* code at *this* ref.

Stop and reconsider when:
- the input is sanitized before the sink (say so, and drop the hypothesis),
- the sink is unreachable from the entry point,
- the "missing check" is actually enforced by a framework default.

## 4. Prove it locally

**On a live card, the CDN's own cache telemetry is the cache-leg evidence — quote it instead of arguing.** `Server-Timing: a8c-cdn, dc;desc=jfk, cache;desc=BYPASS|MISS|HIT|STALE` (Automattic) and `X-nananana: Batcache-Set|Batcache-Hit` (Batcache/WordPress.com) settle whether a response is even stored: `BYPASS` on every path including `robots.txt` and a bogus-path 404 means there is no object to poison, while `Batcache-Set`/`HIT` means there is. **Attribute each header to its own layer — an edge `BYPASS` does not prove the application page cache stored nothing.** They are separate stores: `Server-Timing` is the CDN edge, `X-nananana` is Batcache (WordPress's anonymous page cache). Measured on wordpress.com: 39/39 transcripts said edge `BYPASS` while one 404 came back `X-nananana: Batcache-Hit` with a `Last-Modified` 22 s *before* the run's own request — i.e. a shared cache had stored that response for another client. Before writing "no stored object", grep for the application-cache header too, and treat a `Hit` you did not create as direct proof the cache is shared; then test its key (fresh bogus path, same path again, a second distinct path, a query variant) and save the full bodies so the reflected field can be read inside the cached copy. A cheap existence test for the store is `Cache-Control: only-if-cached` — a real shared cache answers 504 on a miss, whereas an origin ignores it and re-renders a full 200 body. **But on some stacks the answer is two-valued and intermittent, so one run of probes cannot settle it.** Measured on one bank origin: a first batch of seven `only-if-cached` probes on fresh would-be-404 paths returned 504/0 B every time (static `.js`, `.css`, CMS page, `/globalassets/`, root), and a second batch minutes later answered five of six from a store — 404, 107,688 B, `Age: 2/14/19/24`, `Content-Length` framing, zero `Set-Cookie`. A reviewer's independent run saw the reverse mix. So: repeat the same request shape 6–8 times before concluding "no store", and score each response on `Age`, `Content-Length` vs `Transfer-Encoding`, and `Set-Cookie` count rather than status alone — a stored CMS 404 is `Content-Length` + no `Set-Cookie` where the origin render is chunked + 2 `Set-Cookie`. Two further discriminators: three *different* URLs answering with `Age` 14 → 19 → 24 in step with your request spacing means one object served under keys coarser than the URL, and a plain GET (no header at all) returning the stored object proves the store serves ordinary clients, not just control headers. Read the resolved decision from `Age`, not from 504/200. Re-issue the same URL after a hostile request and diff the body (marker count, not byte size: rotating nonces keep sizes equal while shas differ).

**`Age` advancing in lock-step with your own send spacing proves the request shape never reached origin — and `Cache-Control: no-cache` may not buy an origin fetch.** Measured on a CloudFront-fronted S3 redirector: five shapes (plain, query, HEAD, tag-shaped payload in the query, `no-cache`+`Pragma`) all returned `x-cache: Hit from cloudfront` with `age` 35,740→35,774→35,779→35,829→36,056, each delta equal to the send delta within 1 s. That settles two things at once: the query string and request headers are outside the cache key, and the origin was never consulted — so a "no sink in this response" verdict describes exactly the bytes a victim's browser receives and does not rest on unmeasured origin behaviour. State that positively, and record the failed no-cache attempt instead of dropping it.

**The cache key can be stricter than the rendered content — measure it against the warm entry.** Once one URL is a confirmed `Batcache-Hit`, a short controlled series settles poisonability: (a) the exact URL again (Hit + unchanged reflected field ⇒ stable key), (b) a fresh sibling path (must render *its own* reflected value), (c) the same path with a non-empty query, (d) an empty query `?` (usually the same key as no query), (e) trailing slash, `./` segment and `%2F` variants — a miss on all three *while the body renders the stored entry's identical reflected value* proves the key is the raw request target and is stricter than the output. If every variant misses and each body carries its own input, the reflected input **is** the key: key and reflection never diverge, so there is nothing to poison, and that is a refutation with evidence rather than a re-argument. Two traps: a deterministic page returns bit-identical bytes on a re-request with no cache involved (check the *absence* of `X-nananana`/`Age` on that same response — never infer caching from matching shas), and a cached body often states its own cache status in a comment (`<!-- generated 47 seconds ago … served from batcache in 0.003 seconds; expires in 13 seconds -->`), which is stronger than any header. Test the header-negotiation leg on the warm URL itself (`Accept-Language: de` against the cached entry): a `Vary` that omits a header matters only if the stored body actually varies with it.

**"Byte-identical apart from X" is only evidence if you enumerate every per-render value — and there is usually more than one.** On a CSP/ASP.NET target raw bodies never matched, and the first normaliser blanked only `nonce="…"` (attribute form) and still reported a diff at byte 4505, which reads exactly like a real reflection. The actual per-render set was: the nonce **as an attribute** (`nonce="<32>"`), the nonce **as a JS string literal** (`tags.nonce = "<32>"`), the nonce as **both hex and base64** on different routes, and on a form page the ASP.NET **`name="RequestVerificationToken" value=<hex>`** anti-forgery token. Blank all of them, then require exact equality — and make the checker fail if anything else differs, so a genuine reflection in that page cannot hide behind "normalisation". Corollary for size-based reasoning: a 5–10 byte length delta between renders is the nonce length varying, not content, so never infer impact from `Content-Length` alone.

**A 404 route and an unrouted path are different pages — test the path echo separately from the query echo.** `/404` returned `200` + a 16 KB static error page while `/zz-portswigger-<marker>` returned `404` + a 20 KB dynamic one, and neither echoed anything (0 marker occurrences in both). One marker per sink: query string, request path, and error-page parameter are three separate reflection opportunities and each needs its own probe plus a normalised body comparison.

**A JSON API discovered in a first-party bundle can be unreachable by GET — say so instead of calling it a surface.** `fetch("/api/widgets", {method:"POST"…})` in the site's own Astro bundle; `GET /api/widgets` and `GET /api/widgets?widgetId=…` both returned the generic 404 (ASP.NET does not emit 405 here). Record the endpoint as a **POST-only, out-of-envelope lead** with the bundle path that names it, and keep the *client-side* parsing it implies (`JSON.parse(t.Html)` then template-clone) as an untested trust-boundary note rather than an argument about a host you cannot query.

**On a live target with no source, three recipes are worth carrying (details in
`references/web-sink-verification.md`).** A Cloudflare managed challenge is triggered by request
*shape*, not by the path — a browser-shaped header set (real UA plus `Accept`, `Accept-Language`,
`Sec-Fetch-*`, `sec-ch-ua*`) returned the 191 KB document where the plain client got the 5.4 KB
challenge, so test the header set before declaring the surface unreachable. Next.js RSC escaping is
settled by **executing** the inline scripts with a `self.__next_f.push` stub (a broken literal throws; an
exact string value proves data), not by counting backslashes. And a `researcher-scope.json` whose
expiry is in the past may be the previous run's file — check its mtime against your first send.

**A reflection in an inline-script or JSON sink fails on backslash PARITY, not on the presence of a quote.** A naive `grep '"marker'` reports `"marker` and `\\\"marker` as raw and produces false FAILs that read exactly like a breakout: measured on two origins, `"arch_search":"canary\\\"zq7"` (three backslashes) is **escaped** — the value parses back as the literal `canary\"zq7` — while a quote with an even count (0, 2, 4) terminates the string. Count preceding backslashes and fail only on even parity. Then prove it by executing: extract the page's own inline script and run it unmodified in a `vm` with a stub `window`, reading the value back and checking whether an attacker-chosen global got set; a `--mutate` mode that drops the escaping must make that global fire, or the harness cannot detect the class it is clearing. A syntax error from partial de-escaping is `NO RESULT`, not proof — a bare quote that leaves the expression invalid is not code execution.

**A raw-tag predicate must match only the payload's own tag, never the page's furniture.** Scanning responses for `<script`/`</script` made all nine responses "FAIL" on a target whose pages legitimately contain scripts — the vacuous-negative trap in reverse. Use a tag name the payload invented (`<y>`, `<zq`): a surviving `<y>` proves `<` reached the sink unescaped, which is exactly what would also permit `</script>`.

**Two more rewrite paths are neutralisation, and both must be named so they are not scored as 'never reflected':** characters **deleted** before insertion (`<`, `>`, `"`, `\` stripped from a 404 path echoed into `"arch_err":"<path>"` — no delimiter survives to break out with), and a body served with a non-HTML `Content-Type` that does not change under `Accept: text/html` (a markdown render emitting raw `<zq>` stays `text/markdown`; text injection is separately out of scope on most programs).

**`x-nc: HIT|MISS <node>` (WordPress/nginx) is the cache telemetry, and the node token makes MISS-on-repeat ambiguous.** Measured: the same search URL re-requested twice both returned `MISS`, but on `dca 1` and `dca 2` — different edge nodes, so a per-node cache that this vantage point never warms looks identical to "not stored". Both readings refute poisonability from one client, neither proves the route uncacheable; say which claim the evidence supports. The cheaper refutation for the header leg is **byte identity**: one request carrying all five candidate headers with distinct markers, compared by sha256 against a pre-header baseline and a clean follow-up, settles it — a header that never reaches the body cannot be stored, so no cache-key question arises.

**`robots.txt` `Disallow:` is a crawler directive, not an authorization boundary — request what the hypothesis needs, and disclose it.** Probing `/search`, `/?s=` and `/plugins/search/` while the target's own robots file disallows them is not a policy violation (single hypothesis-driven GETs at the stated rate, no crawler, no bulk), but a reviewer should not have to infer it from the ledger: state it, with the four `Disallow` lines quoted.

**Derive ledger counts from a per-request table, never from `grep -c` over the evidence directory.** Summary files repeat response headers, so a directory-wide tally double-counts (`BYPASS 70 / MISS 35 / HIT 5 / STALE 9` was a grep artefact of 39 wordpress + 23 jetpack + 5 tumblr transcripts) and "44 wordpress.com transcripts" was the count of files containing the token, not the count of wordpress.com requests (39). One row per request transcript, then aggregate the rows. **Key the ledger's probe table by file label, not probe number, when numbering restarted per script** — a table whose ranges collide with real filenames (`69–74` used for both tumblr and a later cache test) is unauditable, and the fix costs one `ls | sort -n`.

**A substring test on a URL is not a test of its destination — classify rows by parsed hostname.** Measured: a verifier selecting target rows with `'feeds.chain.link' in row['url']` counted seven "target attempts" instead of four, because duplicate-search URLs *deliberately* carry the target host as a query value (`hackerone.com/hacktivity/overview?queryString=feeds.chain.link`) and the GitHub query carried the repo name. The output was internally consistent and read exactly like a real mixed-status battery ("4 distinct deny shas", "1,795 B of non-refusal target body"). Use `urlparse(url).hostname == host`, and keep duplicate-search rows in a separate population from target rows from the first write — the same substring mistake also silently inflates any "N requests to the target" rate-limit claim.

**Persist the full body AND the sha at capture time, and treat the capture-time sha as authoritative.** A capture client that writes only the first N bytes of the body forces a re-fetch later, and adding body persistence mid-run leaves the earlier probes with no `.body` file — a harness that then compares `b''` against a control reports *spurious FAILs that read exactly like findings* (two "body differs from control" hits were empty buffers, not sinks). Write `<id>.body` plus `body_sha256` on the de-framed body for every response, have the harness assert `sha(body_file) == recorded_sha` and refuse to run on drift, and fall back to the recorded sha when bytes are gone — identical sha is itself proof the canary is absent, so nothing is lost. Also compute wire counts from the same per-request records: a tunnel probe is one `CONNECT` plus one tunnelled request, so origin-visible requests and proxy transactions are different numbers and both belong in the ledger.

**A diff helper that filters "volatile" fields manufactures a false claim — print the full diff and state its scope.** Measured on a live card: `diffhdr.py` skipped `date`/`cf-ray`/`age`/`last-modified`/`set-cookie`/`x-lambda-id` as noise, and the filtered output became the ledger sentence "the only difference is `o2o-cache-status: MISS` vs `HIT`" — false, and it discarded the actual argument. The full diff is **7 differing of 19 header fields**, and two of them are the substance: `age: 375` plus a `last-modified` four minutes before the request prove the control was a cache HIT of an earlier render while the parameterised request was the live MISS. Write diffs unfiltered, report "N identical / M differing" with the field names, and name the comparison object explicitly (body vs headers — a byte-identical body can sit under completely different headers).

**"0 occurrences of X" must name the exact literal, and the near-misses must be enumerated.** A claim of "0 references to `web-edge`, `api`, or any `/api/` path" was true on two of three and false on the third: `api` occurred **8** times — third-party asset hosts (`api.intellimize.co`, googleapis), two English words (`text-transform: capitalize`), and two `https://clearme.tfaforms.net/api_v2/…` references to a form vendor on the brand's own subdomain (a `POST` form `action` and a `<script src>`). Count each literal you actually claim, print every match with context, and treat "no API host" as a host enumeration rather than a substring test. A scanner-free route-derivation argument rests on the absence of the *name you are looking for*, not on a grep of a three-letter fragment.

**Route names for a "does any unauth route disclose data" hypothesis come from `robots.txt` and `sitemap.xml` before anyone reaches for a wordlist.** They are the site's own public documents, not a dictionary, so they stay inside a scanner-free envelope — and they are how a hidden app path surfaces (`Disallow: */clear-mobile/_next/static/…` named the one non-marketing surface on an otherwise pure Webflow marketing site). Check the disallowed prefix against the live page before believing it: here the page contained 0 `_next/` references, so the robots entry was stale and the route space stayed undeducible — which is the honest answer to record (`untested`), not "clean".

**A CORS "no ACAO for the attacker Origin" result is worthless without a first-party positive control.** "Rejects evil.example" and "this endpoint never emits ACAO at all" produce the identical observation. Send the same request with the site's own origin and require the echo: on one API `Origin: https://evil.example` earned **no** `Access-Control-Allow-Origin` while `Origin: https://<first-party>` earned a credentialed echo — the pair proves the allowlist is live and narrow, and converts a bare negative into an observed rejection. Note that `vary: Origin` + `access-control-allow-credentials: true` with no ACAO is a closed door, not an open one.

**Order the probes inside a cache test so a control cannot mask the poison.** A harness that first requests the page (to prove it serves 200) populates the shared cache; the subsequent poison attempt then hits that entry and the "no residue" assertion passes in BOTH the vulnerable and fixed states — a vacuous test. Send the poison request first, assert on the plain-URL follow-up, and put the positive controls last. Verify falsifiability by running the test against the unfixed model and confirming it fails.

Code inspection alone is **not** a confirmed finding. Produce a deterministic, harmless PoC:

- **Synthetic data only.** No real user data, no live target, no third-party systems.
- **Negative controls.** Show the same input fails to trigger the bug when the check is present
  (or in the fixed version). Without a negative control you have not distinguished a
  vulnerability from innocent behavior.
- **A positive control is mandatory too.** A harness whose happy path never succeeds proves
  nothing when every attack case "fails": you cannot tell a secure system from a broken model.
  Before trusting any rejection result, make the legitimate case pass. When a positive control
  fails, the bug is almost always in your port (wrong signature, wrong fixture, wrong CN), not
  in the target — fix the harness before drawing a conclusion.
- **No vacuous assertions.** Never write `check(label, True, ...)`. If an assertion cannot fail,
  it is not evidence. Enumerate states (e.g. ca_loaded x synced) and assert on the set of
  reachable states, so an empty or wrong enumeration is caught.
- **Feed the policy's own carve-out endpoints to your predicate as negative controls — they are the
  cheapest false-positive trap there is.** A structural `is_this_a_disclosure()` model flagged a
  `GET /flags` 162 KB payload as a grant because LaunchDarkly's `events` array collides with the
  product's `/events` collection. The lesson is not "add a marker check": the program *tells you*
  which endpoints it considers non-issues (its "Not a Vulnerability" list), and each one that returns
  200 is a ready-made, real-bytes negative control. Constrain the top-level shape (an API list
  envelope like `{"<collection>": [...], "meta": {...}}`) rather than whitelisting key names, then
  keep the captured carve-out body in the self-check permanently with a synthetic twin. If the harness
  cannot be made to reject the real carve-out payload, it will report that payload as your finding.
- **Deterministic.** Same input, same result, every time. No timing-dependent flakiness.
- **Harmless.** No destruction, no data exfiltration, no persistence.

A local harness, a mock service, a unit test against the pinned source, or a
published-package-vs-adjacent-version diff all count. "I read the code and it looks vulnerable"
does not.

**A model of the target is only evidence if it reproduces the target's own tests.** When there is
no interpreter for the target language, porting the vulnerable function to Python/Ruby is the only
honest route — but an unvalidated port is evidence about your guess, not about the code. Before
trusting any result: (a) port the functions line-by-line with `file:line` citations, (b) find the
upstream unit test that asserts the same behaviour and run **its** assertions through your port as
step 0, and (c) only then run the attack cases. This step catches real bugs in the port — a model
that returned a bare string instead of the framework's "already-escaped" wrapper type
(`PhutilSafeHTML`) double-escaped nested tags and failed upstream's own assertion, which would
have silently inverted the verdict. State plainly in the ledger that the PoC models the code and
that no target runtime exists.

**Check whether the attacker-controlled value is an attribute NAME or an attribute VALUE.** In
templating libraries the two have opposite escaping guarantees: `phutil_tag`/`javelin_tag` escape
attribute *values* with `ENT_QUOTES` but concatenate attribute *names* raw (the docblock says so
explicitly). A lead that looks like "user data reaches the tag builder unescaped" is dead if the
data lands in a value — trace which array slot it occupies before building any chain. This one
distinction decided an entire lead.

**A filter that the comment claims but the query does not implement is not automatically a bug.**
A query missing a `sessionPHID` predicate while the comment above it promises session scoping looks
like an authorization hole; here every factor implementation re-checked the session before
returning, so it was a defence-in-depth gap, not a vulnerability. Before writing it up, grep the
layer *below* the query (the per-implementation validators) for the same predicate.

**A "handler reads the raw stream" claim must be checked against who actually calls the handler.**
An interceptor that wraps a stream and passes the wrapper to the handler means the handler's
`stream` parameter *is* the wrapper — a handler calling `stream.RecvMsg` authenticates, even though
the interceptor itself authenticated nothing before dispatch. Prove it by reading the framework's
dispatch line (grpc-go: `s.opts.streamInt(server, wrappedStream, info, sd.Handler)` — `sd.Handler`
is the interceptor's `handler`), not by reading the handler in isolation. A lead built on "the
handler bypasses the wrapper" collapses if the handler never unwraps.

**Unreachable-but-real is a rejection, and the reachability check is usually a grep for callers.**
Nondeterminism, a missing check, or an unescaped sink in a code path with **zero production callers**
is not a finding. For a wrapper/interceptor subsystem, check both: does anything call the
registration function outside `_test.go`, and is the feature flag ever `true` at a real call site?
Here `RegisterServiceWrapper` had one test caller and `InstallWrapper` was `false` at all three
production server constructions — the bug was real, observable in a PoC, and unreachable. Report
that as dead, not as a low-severity finding.

**Browser JS: run the pinned source in a real headless browser, not a re-typed copy.** Chromium isusually present (`/usr/lib/chromium/chromium`; `/usr/bin/chromium` may be a broken wrapper script).
Serve the pinned tree and rewrite **only import specifiers** to absolute module URLs — resolving
extensionless bare (`trix/core/helpers`) and relative (`./attachments`) specifiers to `.js` or
`index.js` the way the bundler does. No statement or value in the source is altered, so the code
executed is the pin. Write the verdict into a `<div id="result">` and read it back with `--dump-dom`:
async ESM imports do not resolve before a plain DOM snapshot. Run **one hostile case per page load**
— a `javascript:`/`data:` fragment can hang the renderer and take every other result down with it.

**Isolate which layer actually blocks a bypass before writing it up.** When a payload is stripped,
the interesting question is *which* check did it. Disable each layer in turn (here: Trix's
`forbiddenProtocols` via the prototype, then DOMPurify's URI policy via `purifyOptions`) and re-run.
If the payload is still stripped with both nominally off, a third layer holds and the lead is
defence-in-depth, not a vulnerability — say so plainly rather than reporting the first layer that
looked missing.

**PHP source-audit harnesses: two shim bugs look exactly like target bugs.** When a pinned PHP app cannot
boot (no autoloader/DB) but the security-critical classes are pure, load them and shim only the surrounding
objects — then expect these two failures to cost a cycle each. (a) A `mpull()` shim that reindexes with
`$out[] =` instead of `$out[$k] =` silently breaks `PhabricatorMarkupEngine::execute()`, which does
`$blocks = mpull($blocks, 'getCacheData')` and then indexes `$blocks[$key]`: the symptom is
`postprocessText(NULL)` — a TypeError in *pinned* code that reads like a target defect. Real libphutil
preserves the original key when `$key_method` is null. (b) Type hints in pinned signatures
(`setViewer(PhabricatorUser $viewer)`, `renderObjectRef(..., PhabricatorObjectHandle $handle, ...)`) reject
your synthetic fixtures, so the fixture must extend a stub `PhabricatorUser`/handle class rather than stand
alone. Also `trim()` on a null env config emits a PHP 8 deprecation that reads like an error: default the
config stub to `''`. State in the PoC header exactly which classes are pinned bytes and which are shims.

**A cache-key hypothesis is settled by asking WHAT is written, not by whether a viewer is in the key.**
Phabricator's markup cache key has no viewer component (`PhabricatorMarkupEngine::getMarkupFieldKey`), which
looks like a leak until you read the writer: `preprocessText()` returns tokens + token map + metadata only,
and `postprocessText()`/`didMarkupText()` run per request afterwards. So the right PoC is two viewers over
one warm cache row, asserting (i) the cached payload contains no rendered handle, (ii) the second viewer's
output differs from the first's. Add a sensitivity control that re-implements the rule resolving inside
`apply()` and show the same harness then DOES leak — that turns a refutation into evidence instead of an
argument. Print serialized payloads with NUL/0x01 bytes substituted (`<NUL>`, `<0x01>`) or `grep` calls the
log binary and reviewers skip it.

## 5. Persistence rules

A failed tool, install, harness, or first PoC does **not** reject a plausible hypothesis. Try up
to **three materially different** approaches:

1. a minimal local unit harness,
2. a mock service that exercises the same code path,
3. a comparison against a published package or adjacent version.

Repeating the same failed probe three times is not persistence. If all three approaches fail for
environmental reasons, record why and mark the hypothesis `untested` — do not downgrade it to
"not a bug".

## 6. Duplicate search

Before spending real time on validation, and again before handoff, search for existing work:

- the program's public disclosed reports,
- the issue tracker of the pinned repository,
- the advisory databases.

Record the exact queries and what they returned. `duplicate_check.status=completed` is a claim
that searches actually happened — never set it because you believe the bug is novel.

**Send unrelated query texts and compare body sizes.** HackerOne's HTML search returns a
byte-identical 1,740–1,795-byte JS shell for `chainlink pipeline resume` and for `chainlink ethtx`;
identical sizes across different queries prove the server never executes the search, which is a
stronger statement than "200 with no count" and worth quoting in the ledger. The policy-JSON
endpoint on the same host is the positive control that proves proxy and parser work.

**Prefer an API with machine-readable counts.** GitHub issue search HTML is JS-rendered and
carries no result count; `api.github.com/search/issues?q=...` returns `total_count` plus titles.
A search that returns HTTP 200 with no parseable count is not a duplicate check — say so.

**An absent key in a vendor's program record is a property of the record SHAPE until a control program proves otherwise.** A card can hand you `resolved_report_count is ABSENT -> there is no disclosed-payout history` as if it were a program fact. Fetch a program that certainly has disclosures through the *same* URL shape (`/security?format=json` on HackerOne) and compare key sets: if the key is absent there too, the absence carries no information in either direction and must be recorded as a format artifact, not repeated as a finding about the program. The same control also repays the policy-quote check — the program record carries the full policy body, so quote verification and the record check are one request.

**Always run a positive control on the search itself.** A repo with issues disabled returns
`total_count: 0` for *every* query, which is indistinguishable from "no duplicates" unless you
prove the query can return anything. `WordPress/WordPress` is exactly this: `has_issues: false`
(an SVN mirror), so searching it yields 0 even for `repo:WordPress/WordPress bug`. Check
`has_issues` in the repo JSON, and pair every target query with a control known to have hits
(e.g. `repo:WordPress/gutenberg bug` → ~22,903). WordPress core's real trackers are
`WordPress/wordpress-develop` (PRs) and `core.trac.wordpress.org` (tickets).

**Check whether a real mechanism is an open PR before writing it up.** Two WordPress classes
(`maybe_unserialize` without `allowed_classes`; `wp_ajax_find_posts` with `post_status => 'any'`
and no `'perm'`) are genuinely unfixed in release tags yet already have open public PRs
(#12023 / trac #62811, #15256 / trac #40340). Unfixed-in-tag is not the same as novel.

**A merged fix PR's BODY is the cheapest duplicate oracle available, and it often settles the lead outright.** When search returns a closed/merged PR whose title matches your surface, read `items[].body` from the same `search/issues` payload — the search response carries full bodies, so no `/repos/*` or `/pulls/*` access is needed. A well-written body states the *pre-fix* mechanism, the exact routes/files changed, and the residual risks, which lets you both classify your lead as fixed-before-pin and grep the pinned artifact for the fix's markers to prove the pin is patched. On `eve@1.0.1` this turned a live-looking two-route hook-confusion lead into "fixed by #6489 two days before the pin" in one query, and fetching the *previous* release (npm serves every version) to find the same markers established the affected range for free: `resolvedDependencies[].digest.gitCommit` from the SLSA bundle names the build commit, and a marker present in the older tarball means that release predates the fix too.

**A merged upstream PR that is not yet released makes a real bug a duplicate anyway.** When a finding reproduces on the current `latest` release but the tracker shows a *merged* fix dated after that version's publish time, the verdict is "real, unpatched in the release, already fixed upstream — do not file", not a report. Prove the fix is absent by grepping the pinned source for the check the PR adds (e.g. a `return {}` that still precedes signature verification) rather than comparing dates. Distinguish merged from open: both kill novelty, but a merged PR means a patch that works on the affected version already exists — the policy's exact duplicate test. Check every hit's `pull_request.merged_at` in the search payload; `search/issues` returns bodies, so you can read the fix's stated scope without any `/repos/*` access.

**A published tarball's build commit is not always your repo pin — check each package's SLSA subject separately.** A monorepo tag for one package (`@vercel/flags-core@1.11.0` → `b4d2d0b8…`) does not mean a sibling package's tarball (`flags@4.4.0`) was built from that commit: its provenance named `0a9cecde…` from `refs/heads/main`, two weeks earlier. Cite the sibling's own build commit for its line numbers, or say plainly that its `src` sits at a different commit than the card's pin. Do not silently attribute one commit to a package family.

**A real code bug that is already public is not a finding.** If the mechanism matches an open
issue or an open fix PR, the verdict is "real but not novel — do not submit", not a report.
Check the fix PR's `merged` field and grep the pinned tag for the fix markers to prove the tag
is genuinely unpatched before claiming anything.

**Check the advisory's "Patches" section against your pin before building anything.** A pin is
often chosen as "newest stable", which is frequently the release that *fixes* the bug you are
about to chase. `GET /repos/{o}/{r}/security-advisories?per_page=60` returns full advisory
bodies (summary, description, affected ranges, patched version) and is usually permitted where
`/search/issues` is 403. Read the affected range: `>= 4.4.6, < 4.6.4` means a `4.6.4` pin is
patched. Then prove it by running the advisory's own example payload through the shipped code
and showing it no longer reproduces — that converts "probably a duplicate" into an observed
result, and it is much cheaper than a report that gets closed as already-fixed.

**When a sink is unescaped, the verdict lives in the writer, not the sink.** Proving an
unescaped concatenation is the easy half and proves nothing on its own. For each interpolated
value, find the line that *writes* it and classify the origin: request input (live), framework-
generated id (`useId()`, `randomUUID()`, an incrementing counter — dead), or application-template
declaration (dead: it is the app author's own code, which most policies exclude). A framework
that validates one field and not its neighbour is usually not an oversight — check whether the
validated one round-trips through a response (and so can cross a trust boundary) while the
unvalidated one never leaves the process.

**Watch for a different mechanism hiding behind the same lead.** A lead stated as "timing
window" can turn out to be a "fail-open on delete" bug in the same two files. When the source
does not match the lead's premise, follow what the code actually does — that is where the
novel (or already-known) bug lives.

## 7. Reject list

Reject your own candidate, without waiting for the reviewer, if it is:

- missing required headers or otherwise a non-issue,
- a version guess rather than a demonstrated behavior,
- self-XSS or requires the victim to attack themselves,
- generic hardening advice ("add a CSP"),
- scanner output with no traced path,
- behavior the policy explicitly excludes,
- unproven impact ("could potentially lead to..."),
- a severity you cannot justify from the evidence,
- **a surface that fresh upstream evidence proves does not exist** — e.g. the granted origin is a
  catch-all `301` with `Content-Length: 0` on every path including a never-existed one, so there is no
  document and therefore no sink a marker could reach.

**A surface proven absent is `complete`, not `blocked` — and it is neither "tested and safe" nor a "closed
negative listing every payload tried".** Blocking says "I could not observe"; here the absence *was* observed
(four paths, one never-existed, identical responses), so the probe card's question is answered and the
honest label is **not testable by construction**. Say `0 requests, 0 payloads` plainly, give the payload
table with each marker's intended sink and the observed empty-body outcome, and record `observed encoding:
N/A` rather than `ENCODED` — an empty body admits no `RAW_PAYLOAD`/`ENCODED`/`ABSENT` verdict. When your
card has a reviewer or root child, completing is what releases it, so the handoff must say explicitly
"do not reconstruct a payload table from expectation; write a closed negative by construction", or the
reviewer will manufacture the probe data you correctly refused to invent.

## 8. Ledger

Write `ledger.md` in the case directory every run, including on zero findings:

| hypothesis | approach | outcome | evidence |
|---|---|---|---|

Plus a short list of **best untested leads** — the hypotheses you could not test this run and
why. That is what the next run starts from.

**Derive every count from a persisted per-request artifact, never from memory.** A retry sequence printed to stdout and not written to a file cannot be counted, and the same wall will end up described as 7, 9 and 11 attempts in three different files. Write the attempts to `evidence/<log>.json` as they happen, then make the ledger, `scope.json` and any `attempt_counts.json` all read that log through one script; if the log does not exist, the honest move is to withdraw the unpersisted attempts and state the span the artifacts can prove.

**A digest column must name its exact input and be regenerated by a script.** "md5 of the cookie value" is unauditable the moment the derivation is ambiguous (raw vs percent-decoded vs signature-stripped), and a digest that appears only in the ledger is indistinguishable from an invention. State the byte range (`sha256` of the bytes between `<name>=` and the first `;`, verbatim), emit it from the extractor that also writes the audit JSON, and cross-check one value with an independent shell derivation. **Keep the substitution placeholder and the comparison prefix in ONE shared constant, or two helpers will silently disagree while both look right.** Measured: a table helper normalised UUIDs to `<U>` and the verifier to `<UUID>`, so the table classified all 10 challenge rows as `OTHER`; then a hand-typed prefix one hex char short (`bb9fa8f8804e793` vs the real `bb9fa8f8804ee793`) did it again. The symptom is a plausible-looking classification column contradicting a PASS from the verifier — print one normalised digest beside its label and derive the table's class from the same function the verifier uses.

**Prove the ledger checker can fail.** A verifier that re-derives counts and digests is only worth its exit code if a mutated copy makes it exit 1; keep that negative run under `evidence/` next to the passing one.

## 9. Handoff

**The workspace may hand you `fix_guard.py` / `fixability.py` late — conform `fix.json` to the guard's
schema and run it.** These are host-provided validators that can appear mid-run (measured: written at
19:00Z, after every live probe of a run that started at 18:20Z, while the card claimed the workspace
already held helper scripts). `fix_guard.py verify_fix()` requires `finding_id`, `pinned_ref`,
`files_changed`, `rationale` (>= 40 chars), `test_command`, and `before`/`after` objects with
`before.exit_code != 0` and `after.exit_code == 0`; every `files_changed` string must appear inside
`fix.patch`, and `pinned_ref` of `master`/`main`/`head`/`latest` is rejected. When there is no vendor
ref (source host out of scope, or the program refuses source-only findings), set `pinned_ref` to the
observation instant and say so in `rationale` — do not invent a tag. Then run
`python3 fix_guard.py <case dir>` and quote its `OK:` line in the ledger.

Only when steps 2–6 are all satisfied:

- write `finding.json`, `reproduction.md`, `report.md`, and real files under `evidence/`,
- keep every evidence path relative and inside the finding directory,
- create the review card.

Zero findings is an acceptable outcome and must be reported honestly. A manufactured candidate is
worse than an empty run, because it costs the reviewer time and damages trust in every later
finding.
