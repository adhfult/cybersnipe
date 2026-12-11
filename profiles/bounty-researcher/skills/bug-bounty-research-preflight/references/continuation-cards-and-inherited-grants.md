# Continuation cards, inherited grants, and sibling evidence

The SKILL.md body is at its 100 KB limit, so this lesson lives here. Read it whenever the card says
"CONTINUATION", or whenever it asserts that a host has been provisioned into your scope.

## 1. A continuation card inherits a provisioning claim as a premise — and the claim is usually false

Measured on a continuation card whose body said in as many words:

> *"`https://app.grammarly.com` (`/ddocs/`) and `https://docs.superhuman.com` (`/`) are now in the
> scout handoff's `in_scope_assets`, so they should be provisioned into your scope. If a send is still
> refused with `destination not in scope`, that is a real capability wall."*

`researcher-scope.json` was present, `status: active`, `allow_active_testing: true`, `verified_at`
1 h 59 min before the first send, `grant_expires_at` 2 h after it — a live, non-empty grant. But:

```json
"in_scope": ["www.grammarly.com", "coda.io", "superhuman.com"]
"eligible_http_assets": ["https://www.grammarly.com", "https://coda.io", "https://superhuman.com"]
```

**Neither named host was there** — not as an origin, not as a suffix rule. Four sends were refused
`denied by scope proxy: destination not in scope: <host>` (403, 67 B / 69 B), byte-identical on a
re-probe 5 m 46 s and 5 m 53 s later, while `www.grammarly.com` returned 200 / 553,333 B and
`hackerone.com` 200 / 10,033 B in the same minutes on the same socket.

A scout handoff's `in_scope_assets` is a **claim**, and it is not the thing the transport enforces.
The **policy** wildcards (`*.grammarly.com`, `*.superhuman.com`) did authorise both hosts; the
**proxy** did not, because the handoff's list was never installed into the grant.

Practice:

- Read `eligible_http_assets` first. Treat the card's "now provisioned" sentence as **UNVERIFIED**,
  the same way §0 says to treat a quote you cannot re-read.
- Policy scope ≠ allowlist. A policy bullet that covers the host proves authorisation of *intent*, not
  a capability.
- One probe plus a control host in the same minute settles it. The refusal text names the host, so
  path form, trailing slash, query and headers are irrelevant; a second identical refusal 5 minutes
  later adds only the persistence fact.
- Report it as `blocked (capability)` naming the host-side remedy (install the origins into
  `eligible_http_assets`), not as a refuted hypothesis and not as a clean surface.

## 2. "Open because the proxy refused it" may already be a measured null in a sibling run

On that same card H1 read:

> *"still open: every form refused by the scope proxy with `destination not in scope`; 0 bytes
> reached the origin, so no body, title, metadata or `$FLAG` was ever produced"*

But an **earlier card's `evidence/` in the same case directory** held real captures from a grant that
*did* include the host. Re-read from disk (zero requests):

| request (2026-11-19) | status | bytes | sha256 | `location` |
|---|---|---|---|---|
| `/ddocs/1198436185` (the CTF doc) | 301 | 162 | `9e17cb15dd75bbbd…` | `https://www.grammarly.com/1` |
| `/zz-nonexistent-a7f3c9` (never existed) | 301 | 162 | `9e17cb15dd75bbbd…` | `https://www.grammarly.com/1` |

Same body, same sha, same destination — across six paths including `/login`. **A catch-all redirector
with no document surface.** That converts the lead from "blocked, retry later" to **NOT TESTABLE BY
CONSTRUCTION — never re-test it**, and it costs one `grep` plus a re-read of bytes already on disk.

A host can leave and re-enter the grant between runs (measurably: run A granted `app.grammarly.com`,
runs B and C did not), so "blocked in run B" says nothing about run A's captures.

Re-reading a sibling's capture is **not** inheriting a quote: check its sha256 against the recorded
`.headers.json`, then cite the artifact. Say plainly in the ledger that the measurement is N days old
and could not be re-taken, so the verdict's freshness is visible to the reviewer.

## 3. When the marker string appears in the program's own policy, split the population

A "0 `$FLAG` markers across all 16 captured bodies" assertion failed on **3 hits** — every one inside
the fetched HackerOne program JSON, because the policy sentence for the CTF quotes `` `$FLAG` ``,
`` `h1_ctf@grammarly.com` `` and the user id verbatim (offsets 7141 / 7194 / 7226).

Classify by `urlsplit(url).hostname` and assert **both directions**:

```python
check("0 markers in every target-origin body", target_hits == 0)
check("the only 3 are the policy quoting the CTF sentence", program_record_hits == 3)
```

Otherwise the harness either fails on a policy quotation or — worse — reports the quotation as the
flag. This is the same false-positive shape as scoring a program's own carve-out endpoint as a
disclosure: the program *tells you* the string exists, in its own words.

## 4. Two harness errors a verifier caught, worth expecting

- **Span by whole-second timestamps vs epoch.** `int((t1-t0).total_seconds())` on
  `%Y-%m-%dT%H:%M:%SZ` strings gave 373 s; the epoch delta was 373.763 s. Quote one, assert it, and say
  which one — never let the generated table and the verifier each derive their own.
- **Counts per corpus instead of per host** (above). Both were in the first draft and both were caught
  by the verifier rather than by re-reading the prose. That is the argument for writing
  `verify_ledger_<card>.py` alongside the ledger, and for running it with `--mutate` so its exit code
  means something.

## 5. Cheap ordering for a continuation run

1. `ls` the case dir for `ledger_*.md`, `evidence_*/`, `researcher-scope.json`; read the grant's
   `eligible_http_assets` before any send.
2. `grep` the sibling ledgers/evidence for each host the card names. If a sibling already reached it,
   re-verify its sha and reuse the result instead of re-probing.
3. One probe per card-named host + a control host in the same minute. Stop at the first refusal.
4. Spend the remaining budget on the **granted** origins, and ask the same sink question there — that
   is what turned H1 from "blocked" into "refuted on the granted origin" with a published positive
   control.
5. Write the verifier and the harness before the prose, so the numbers in the prose come from them.

## 6. A card that swears it is fresh can still sit in a case directory holding three prior ledgers

Measured on a card whose body said *"NO CONTINUATION BLOCK: this is a fresh program … There are no
inherited leads"*: the mount held `ledger.md` plus two preserved prior ledgers for the **same program**
(two earlier cards, same case dir), 40+ evidence files, and a `lead_settlement.md` that belonged to an
unattributable block about *other* programs.

- The freshness sentence describes the **card graph**, not the disk. `ls -la` the case dir and
  reconcile the two before planning; say in the ledger that the card's premise was false about disk
  state, so a reviewer does not read the run as a repetition it never saw.
- Prior ledgers are a register of what is **already refuted** — not material to inherit. Read them for
  the refuted list and the handed-over leads only.
- Re-derive every site fact anyway: the origin moves between runs. Here `/robots.txt` had gone from
  `200 / 332 B` of rules to the CMS `404` render, so the previous run's robots-derived route list was
  already history, and the home document had shifted ~1 KB (do not quote a prior byte offset).
- Pick angles the priors *did not execute*, and make at least one of them a **positive control they
  could not have run**: the priors had only ever probed all-zero / malformed identifiers, so a real
  identifier harvested from the served HTML (a dialog GUID inside an `onclick`) turned "endpoint returns
  404 for everything" into "endpoint returns exactly its public content payload and ignores nothing".
- Close handed-over leads by measuring, and expect them to close: the `/globalassets/` "edge vs origin"
  question was settled by one asset request (`etag` + `last-modified` + `x-envoy-upstream-service-time`
  = origin-served) plus a never-existed path (byte-identical to `/robots.txt`'s 404 = one renderer, no
  path echo). Two requests, one lead retired.
