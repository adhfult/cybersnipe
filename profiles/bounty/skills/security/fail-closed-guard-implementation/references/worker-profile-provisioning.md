# Adding a sandboxed worker profile to a multi-stage pipeline

When a pipeline has roles (scout, researcher, reviewer, submitter) and only some
are jailed, the remaining role is the largest hole — usually the one that touches
the target. This is the procedure for closing that gap, and the two defects that
surface when a chain of roles has never actually run end to end.

## Create the profile from a sandboxed one, not from scratch

Copying a working sandboxed profile is faster and safer than authoring config:

1. Copy `config.yaml` from an existing sandboxed role. It carries the model, the
   fallback provider, the toolset list, `terminal.backend`, and the plugin
   settings block — all of which are easy to get subtly wrong by hand.
2. **Copy the plugin directory too.** A profile with the right config and no
   plugin installed silently has no backend. Copy `plugins/<name>/` and drop any
   `__pycache__` so the new profile cannot execute stale bytecode.
3. Validate the plugin against the new profile's path before dispatching:
   `hermes plugins validate <profile>/plugins/<name>`. Expect the security scan
   to pass; a finding here is a real finding, not noise.
4. Confirm the profile is dispatchable: `hermes kanban --board <b> assignees`
   must list it with `ON DISK yes`. A profile that exists but is not registered
   will silently never receive cards.

## Verify isolation from inside, not from the config

Config inspection proves intent. Run a probe through the new profile and assert
the properties directly:

- `HOME` is the sandbox home, `PWD` is a scratch dir
- a known credential path (the profile's `auth.json`, `.ssh`, another profile's
  directory) reports `exists False` / `access False`
- a direct external connect fails with no-route (`Errno 101`), not a timeout —
  a timeout means something is filtering rather than absent
- the scope proxy socket answers a real `200` for an allowed host

A sandboxed role with **no scope** denies everything with the same 403 an
out-of-scope host gets. That is correct fail-closed behaviour, not a broken
proxy — but it means a research card must carry its own scope before the role
can do anything. Wire per-case scope into the handoff; do not widen the global
scope to make the new role work.

## Give the new role its OWN scope, derived automatically

"Wire per-case scope into the handoff" is the whole job, and the tempting
shortcut is wrong in both directions: the role must not inherit the previous
stage's scope (it was written for a different job — pinned to a directory host,
no source assets) and must not run with none (403 on everything, a role that
looks healthy and does nothing).

Write a small derivation module with a **fixed posture** and no parameter that
relaxes it:

- **The downstream role never gets the strongest privilege automatically.** For a
  research role that means `allow_active_testing: false`, `in_scope: []`,
  `status: inactive`, hard-coded — not a default the caller can override.
  Contacting a target stays an explicit per-case owner grant. If the posture is
  a parameter, some later caller will pass `True` and nobody will notice.
- **Refuse to derive from an absent or ineligible selection.** Zero findings,
  `cash_paying: false`, or a missing eligibility flag yields *no scope*, not a
  permissive one.
- **Carry the timestamp through** from the source artifact so the existing
  freshness window applies to the new role too; a scope with no date is
  unenforceable.
- **Require pinned references on anything it may read.** An unpinned URL is a
  moving target — the role cannot say what it read, so refuse it rather than
  guessing a ref.
- **Tighten the rate limit relative to the upstream role.** A role that only
  reads source should be slower than the one that enumerates.

Then give it its **own proxy instance and its own socket**, not the upstream
role's: a shared scope file means the two roles enforce each other's limits and
one overwrites the other. Point the new profile's `scope_proxy_socket` at the
new unit, and verify from inside the sandbox that an allowed record returns
`200` while an out-of-scope host is denied.

Publish it where the role is launched: derive and install the scope in the same
pass that verifies the upstream artifact, so a valid handoff automatically arms
the next stage. Verify the publish live (a real case naming a real record, then
a `200` through the new socket) — and feed the derived object through the real
`validate_scope` in a test, or the proxy will refuse to start on an object you
generated yourself.

**State the concurrency limit of a single live scope file.** One `scope.json`
means the role enforces one case at a time — whichever was published last. Fine
at one case per cycle; two concurrent cards would fight over it. Say so rather
than letting it be discovered later.

## The chain may never have advanced — check who creates the next card

A handoff that says "create a research card" does not say who it is assigned to.
A worker asked to create the next stage's card will often assign it **to
itself**, because that is the profile it knows. The tell: the research card's
assignee equals the scout's, and the chain stops there while every card reports
success.

Fix it in the task body with the exact profile name: "create exactly ONE research
card and assign it to `<profile>` (NOT to yourself)". Then verify by reading the
created card's `assignee` field, not by trusting the body text.

### The same body must also pin the workspace and the ref

Assigning the card correctly is only the first of three things the upstream role
gets wrong when it authors the downstream card. Check all three on the created
card, not just the assignee:

- **Workspace.** A card created without `--workspace dir:<case>` lands on a
  kanban *scratch* directory. The downstream role then writes findings somewhere
  the pipeline never looks, and nothing downstream can find them. Say in the body
  that the card MUST use `dir:<absolute research case dir>`. A scratch workspace is the tell,
  and it looks identical to a healthy card on the board.
  **The role cannot create that directory, so do not tell it to.** The sandbox has no host
  filesystem: a `mkdir` on the host path fails with a read-only filesystem, and a role told to
  "create the directory first" will block with "cannot create the mandated HOST workspace" —
  correctly, and repeatedly. Split the duty: the role NAMES the absolute host path in its
  artifact, the host-side tick creates the directory from that name before dispatching. Say
  "do not try to create that directory yourself" in the body, and sweep existing handoffs each
  cycle to create any directory a previous run named but could not make.
  **The path must be a HOST path, and the role will not know that.** A role that
  has spent its run inside its own sandbox names `/workspace/cases/<case>` — the
  in-sandbox view of the case directory — and that path does not exist on the
  host, so the card binds nothing while looking perfectly valid on the board.
  Give the literal host path in the upstream task body, and before dispatching
  assert the created card's workspace is absolute on the host *and* that the
  directory exists there. Warning against "a scratch workspace" is not enough:
  the failure here is a correct-looking absolute path in the wrong namespace.
- **Ref.** Told to read a repository, a role defaults to `master`/`main`. A
  finding against a moving branch cannot be reproduced and will be rejected.
  Require an exact tag, release branch, or commit SHA in the body and forbid
  `HEAD`/`master`/`main` explicitly — a "pin the ref" instruction that permits
  `HEAD` is satisfied by `HEAD`.
- **Body content.** The upstream role writes the downstream card's body, so a
  contract you added to your tick script only takes effect on cards created
  *after* the sync. A card authored before the change keeps the old body and
  runs the old process while looking perfectly valid. When you change a
  contract, expect the in-flight card to miss it and say so, rather than
  treating its behaviour as evidence about the new contract.

Each of these is verifiable from the created card alone (`show <id>`: assignee,
workspace, body) — do that before dispatching, because all three failures
produce a run that completes and reports success.

## Workspace binding for a new role: create the directory first

The plugin checks `isdir` at bind time, so a card naming a case directory that
does not yet exist falls back to a per-task scratch dir. Create
`cases/<role>-<stamp>` before creating the card, exactly as the tick does for
the existing roles.

## "Workspace not mounted" is usually right about the path, wrong about the conclusion

Inside the sandbox the case directory is `/workspace`; the host path does not
exist there. A worker that checks for the host path reports it missing and may
block. Confirm the binding by a different route: look for a file the worker
wrote in the host case directory. If it is there, the mount worked and only the
worker's path assumption was wrong — say so in the task body ("the workspace
root is `/workspace`") rather than changing the backend.

## A derived scope must allow the HOSTS it pins, or the role cannot do its job

Pinning a source asset with a `ref` and then allowlisting only the upstream role's
host is a self-defeating derivation: the scope names `https://github.com/<org>/<repo>`
as readable, the proxy refuses `github.com`, and the role reports it could not do the
work — correctly. The tell is a research card that completes with a policy analysis
but no source review, citing a 403 on the very host its own scope lists.

Derive the egress allowlist **from the pinned assets themselves**: for each source
asset, take its host and pass it to the role's proxy as an allowed host. Keep the
posture unchanged (GET-only, no CONNECT, source-only, no active testing) — this
widens *where it may read*, not *what it may do*. Test that a derived scope's host
set is exactly the union of its asset hosts, and that an unrelated host is still
denied.

Three refinements that each cost a wasted dispatch when missed:

- **Add the record and policy page hosts too, not just the asset hosts.** The role
  must read the program's own page to know what it may do; allowlisting only the
  code host leaves it unable to fetch the policy it is meant to obey. The union is
  `source_assets` hosts + `program_url` host + `policy_url` host — still exactly as
  wide as the handoff names, never a wildcard.
- **Let the proxy read the allowlist from the scope file, not from CLI flags.**
  Hardcoded `--directory-host` values in the unit file cannot follow a per-case
  scope: the scope changes every cycle and the flags do not. Merge the derived
  hosts into the allowlist inside the proxy so restarting the unit is enough.
- **Give the derivation a fallback for an unpinned repository.** A handoff that
  names a repository field instead of pinning assets should still yield a pinned
  asset (default the ref to `HEAD`) rather than an empty list, or the role gets a
  scope with nothing readable. Ignore a non-`https` repository rather than
  accepting it.

After widening, verify **both** directions in one probe: the pinned host returns
`200`, the record page returns `200`, and an unrelated host *and* a sibling
subdomain of an allowed host (e.g. `api.<allowed-host>`) are still denied. A
widening that only shows the positive case has not been tested.

**Prefer the raw-content host over the rendered HTML host for reading files.**
A code host's blob pages are full HTML documents (hundreds of KB each); at a
fraction of a request per second, a run that reads a dozen files this way burns
most of its budget on markup. Allowlist the raw host alongside the code host and
say in the task body to read raw files from it. Confirm the widening with one
real fetch through the role's socket and assert the body starts with the file's
content, not `<!DOCTYPE html>`.

### The same rule applies to the UPSTREAM role, and it is the one that stalls the chain

It is tempting to read the section above as advice about the research role only.
The upstream role is the one that usually fails, because its allowlist was
written for its original job (read the program directory) and its task body was
later upgraded to demand evidence that lives somewhere else (pin an exact commit
or release). The result is a role that reports a null artifact every cycle, each
time citing a different proximate reason, and never a handoff.

Check the pairing explicitly before believing a null run:

- **Enumerate the hosts the contract's evidence requires**, not the hosts the role
  happens to have. "Pin `source_ref`" needs the code host *and* its API host; "record
  a duplicate search" needs the search API; "cite the advisory" needs the advisory host.
- **Probe through the role's own chokepoint, not from the host.** A host that answers
  `200` from the operator's shell says nothing about a sandbox whose only egress is a
  path-restricted unix-socket proxy. The probe must use the same socket and the same
  client the role is told to use.
- **Widening for a read-only role keeps the posture.** Adding a code host to a
  directory-mode allowlist stays GET-only, no CONNECT, no active testing; it widens
  where the role may read, not what it may do.
- **A capability gap named honestly by the worker is a provisioning bug, not a
  worker failure.** "I could not pin the ref because the proxy refused the host" is
  the same class of message as "no compiler, so the hypothesis is untested" — fix the
  allowlist, keep the contract, and do not soften the evidence requirement to make a
  run produce something.

When the same role produces null runs for a *different* reason each cycle, stop
treating them as independent bugs: the common cause is that the contract has
outgrown the role's provisioning, and the fix is to reconcile the two lists in one
pass rather than chase the latest symptom.

### A worker can be right where you were wrong

When a role reports a host is blocked, replay its exact request before accepting
the conclusion — but also before dismissing it. A role that later contradicts an
earlier run's finding ("GitHub is reachable; the previous card was mistaken") is
often correct, and the real cause is the *invocation*, not the allowlist: a
plain `curl`/`git` against a unix-socket proxy fails because the client has no
route and DNS is dead, which reads as a denial. The working form is

```
curl --unix-socket /run/scope-proxy/proxy.sock \
     --request-target 'https://<allowed-host>/<path>' https://<allowed-host>
```

Put that literal snippet in the role's task body once it is known, and correct
the earlier conclusion in your notes rather than leaving two contradictory
findings on the board.

## A worker's own scratch can brick its own case directory

Two failures look like backend bugs and are both caused by what the worker wrote into its case
directory. Check them before touching the plugin.

**A stdlib-shadowing helper.** The case directory is on `sys.path`, so a worker that writes
`inspect.py` (or `json.py`, `types.py`, `os.py`) replaces the real module for every process
started there. The next run dies *during interpreter startup*, before any tool call, with a
traceback that points into the worker's own file — and it dies identically on every retry, so
it reads as a broken worker rather than a poisoned directory. The tell is the traceback's last
frame naming a path inside `cases/<role>-<stamp>/`. Fix: before creating a card, compare the
directory's `.py` stems against `sys.stdlib_module_names` and rename collisions to
`<name>.py.shadowed` (keep the evidence); tell the worker in the task body to prefix helpers
(`scout_inspect.py`). Rename the existing offender by hand so a stuck card can be retried.

**A shared scratch dir deleted by a sibling.** A session-scoped environment is rebuilt each
turn for the same task id, so an older environment's teardown can remove the `tmp` a live one
is using; every tool then fails mid-run with an isolation error naming a directory that "no
longer exists". Reference-count live environments per shared directory and skip removal while
the count exceeds one.

## Reproduction and fixing need CAPABILITIES the sandbox does not have by default

A research role can produce a correct, well-traced hypothesis and still be unable to finish the
job, because proving it needs a toolchain it does not have. The worker will report this honestly
("hypotheses are `untested`, not `not a bug`") and the run looks like a null result. Before
concluding the role is failing, check the four capability gaps that block the reproducer and
fixer stages — each one is a sandbox provisioning issue, not a design flaw:

**1. No compiler for the target language.** Without one there is no compiled PoC, no regression
test, and no way to verify a patch. Check the sandbox's `PATH` and bind mounts, not the host's:
a tool present on the host is invisible unless its directory is bind-mounted AND on the
sandbox's environment `PATH` (which is a fixed constant in the backend, not inherited).

**A toolchain stored at the shared workspace root is invisible to every bound-workspace card,
and this is the trap that eats the most cycles.** A bound-workspace sandbox binds *only its own
case directory* at `/workspace`, so `<workspace-root>/toolchains` — the obvious place to install
one, and the one the docs suggest — is never mounted. The worker then reports "no interpreter of
any kind, and none can be obtained" with a table of ten failed probes, which reads as a broken
sandbox and is really a missing mount. Bind the toolchain tree at its **own dedicated path**
(`/sandbox/toolchains` style), independent of whatever `/workspace` points at, and put that
path's `bin` on the sandbox `PATH`. Verify by running the interpreter from inside a real
sandbox and requiring a stdlib module — not on the host, where the compiled-in prefix resolves
and proves nothing.

Pick the mount point from the backend's own sandbox-only prefix (`/sandbox/...`), not an
arbitrary one. Mounting at `/opt/toolchains` made `/opt` visible inside the sandbox and a
filesystem-isolation test failed on `VISIBLE /opt` — the test was right: a new mount widens the
visible tree, so choose a path that no isolation assertion already covers, and re-run the
isolation suite after adding any bind.

Do not set a fixed `GOROOT`/tool-root env var pointing at the shared workspace: that directory
is not mounted at the same in-sandbox path for every card, so a hardcoded root is wrong for most
of them. Let the toolchain find itself from its own binary, and set only the cache/tmp vars to
sandbox-writable paths.

**2. No CA bundle.** A sandbox that binds only `ld.so.cache` and a few `/etc` entries has no
certificate roots, so *every* TLS client inside it (git, go, curl, python) fails verification
— which reads as a network denial and sends you hunting the proxy. Bind the public root store
(`/etc/ssl/certs`, `/etc/ssl/cert.pem`); it holds no secrets. Verify by making one real TLS
request from inside.

**3. The client cannot speak to a unix socket.** `git clone` and module fetchers dial TCP and
honour `HTTPS_PROXY`-style env vars; they cannot use a unix-socket proxy. Two consequences:
- a clone needs the proxy to accept the client's protocol, which for git is a **POST to
  `/…/git-upload-pack`** (the *fetch* endpoint). Allow exactly that path suffix and nothing
  else: `git-receive-pack` (push) and every other POST stay refused. Forward the request body,
  not just the head, or the fetch arrives empty.
- a package manager that cannot dial the socket will still fail on dependency downloads even
  with a working toolchain. The fix is a **loopback TCP relay** inside the sandbox that
  forwards to the proxy socket and printing its address for the tool's proxy variable
  (`GOPROXY=http://127.0.0.1:<port>`); the relay must use the plain-request path, not a
  tunnel, because a path-restricted mode refuses `CONNECT`. Recipe and the four traps:
  `references/egress-proxy.md`. Verify with a real build (`go get` then `go build` + run), not
  a `curl` of the relay. If the tool cannot be given a relay, say so as a limitation:
  stdlib-only harnesses against extracted source work, which is enough for most PoCs; a
  project with heavy dependencies may not be testable and the hypothesis should be recorded
  `untested` rather than faked.

**4. Duplicate search needs the read-only API host, not just the code host.** The contract
requires recorded duplicate searches; HTML issue pages often answer 406, so the search must go
through the API. Add the API host to the derived allowlist whenever the code host is pinned
(`api.<code-host>` alongside `<code-host>`), and keep sibling hosts that serve archives or raw
blobs refused. Verify both directions: the API returns `200`, an unpinned sibling is denied.

When a worker reports one of these, replay its exact probe before accepting the conclusion —
and before dismissing it. A worker that says "no toolchain, so the hypothesis is untested" is
correct and is telling you which provisioning step you skipped.

### Installing a toolchain without root

`apt-get` needs a password you do not have, and the sandbox runs as an unprivileged user. Fetch
the official tarball to a user-writable directory, extract it, and verify the binary runs — then
make that directory reachable from the sandbox (bind-mounted path + sandbox `PATH`). Confirm with
a **dispatched card**, not an ad-hoc session: an ad-hoc session's `/workspace` is a per-call temp
dir, so a toolchain placed in the shared workspace is invisible there and the probe proves
nothing about the worker's environment.

## A run that enumerates needs a budget it can finish inside

A correct rate limiter can still make a role useless: at a fraction of a request per second,
sweeping thousands of records exceeds the card's runtime cap and the run ends mid-sweep with a
partial (or null) result. Read the audit log's request count against the pool size and the
runtime cap before concluding the role is failing. The remedy is to shrink the pool — find a
discriminator in the listing that separates the records you want from the rest — or to raise
the budget, never to loosen the limiter that exists to keep the host happy.

### Incremental screening still needs a sampling order, or it crawls one letter at a time

Caching verdicts and screening a bounded batch per cycle fixes "the sweep never finishes", and
introduces a second trap: if the batch is taken from the head of the id list, the sweep grinds
through the first alphabet letter and never reaches anything else. A real directory of ~300k
handles had ~25k starting with one letter, so a 600-record batch needed ~42 cycles just to leave
it — every shortlist was early-alphabet records, and the good targets were never screened while
the cache grew healthily.

- **Bucket by first character and round-robin across buckets**, taking the head of each. Buckets
  are rebuilt from the *unscreened* set every cycle, so no offset bookkeeping is needed and a
  screened record simply stops appearing.
- **Advance any cursor by POSITION, not by batch size.** `cursor += batch` re-scans the same
  prefix every cycle when the pending list is filtered from the full id list; the sweep appears
  to progress (the cursor grows) while covering the same records.
- **Keep bookkeeping keys out of the result set.** A `__cursor__`/`__state__` entry in the same
  dict as the verdicts is counted as a record by anything that iterates the cache, and appears
  as a bogus eligible candidate. Filter keys starting with `__` at every read site, and count
  only real records in tests.
- **Verify coverage, not just volume.** After a few cycles, assert the set of first characters
  covered is the whole alphabet (or the whole range) — a count alone cannot distinguish
  "spread across the pool" from "stuck at the front".

## A role that cannot do the work must refuse the card, not fake a selection

The correct outcome for an upstream role whose candidate pool contains nothing it can work is a
null artifact with a reason — not a card for the least-bad candidate. Expect and accept that:
a run that re-verifies the top candidates, finds none with in-scope source, and writes
`selected: null` with the full screening evidence has succeeded at its job. Reporting it as a
failure, or relaxing the eligibility screen so a card gets created, is the wrong repair. The
repair is at the pool: widen what has been screened (see above) or seed the cache with programs
already known to qualify, so the next cycle has a viable target instead of an empty one.

## Report the coverage matrix, not a single claim

After adding the role, state which stages are enforced, which are detected, and
which remain uncovered. "Workers are sandboxed" is false while one stage runs
unsandboxed; the true statement names each stage. When the owner asks what is
next, the uncovered stage is the answer.
