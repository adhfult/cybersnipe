# Continuation lanes: goodrx, blocked cards, and the duplicate-search wall

## goodrx: no authorization sentence at all — screen for it before quoting one

GoodRx is the program where "the policy pays" and "the policy authorizes" came apart. Its 6,849-char
text has **zero** hits for `authoriz`, `safe harbor`/`safe harbour`, `legal`, `permission`; the one
`consent` hit is the disclosure clause. So `active_testing_evidence` cannot honestly be a grant — what
exists is program rules that *presuppose* testing (the automated-scanning refrain, "don't leave any
system in a more vulnerable state") plus the bounty sentence for price tampering:

> if you find a way to modify the prices that are stored on our server and displayed to other users, we'd obviously consider that in-scope for a bounty.

Report the asset, set `active_testing_evidence_status` to a presupposition, and record
`authorization_gap` — the portswigger class. Run the five-regex screen on every continuation program;
it costs one script and catches the case where four prior ticks quoted a bounty sentence as an
authorization.

Scope is policy-text-only: `https://www.goodrx.com` apex, with the four scanning-refrained prefixes
`/coupon/`, `/professionals/`, `/discount-card/`, `/jobs/` excluded, and
> Any vulnerabilities on subdomains or assets that are not explicitly listed in the scope.

The write sentence (*"modify the prices that are stored on our server"*) is **unreachable under a
GET/HEAD envelope** — reframe H1 read-side rather than letting the next run chase a sentence it cannot
satisfy. Accounts need a `wearehackerone.com` alias, so every authenticated bug is out of reach, not
merely blocked.

Untried unlocks carried to `t_cc7a819a` (2026-11-18T10): the captured headers carry
`vary: … RSC, Next-Router-State-Tree, Next-Router-Prefetch, X-HCP-Mode`, so a Next.js App Router
negotiates on `RSC` and prior runs only ever asked for documents — `RSC: 1` on a real drug path is the
highest-value probe left. Second axis: `.js` escapes the bot challenge while `.html` does not, so map
`.json`/`.xml`/`.txt`/`.map` on invented marker paths. H3 (attribute-context XSS) is **closed**: 21
bodies, payload arrived `%22%3C%3B`-encoded, 0 raw metacharacters, 0 `<zqb`.

Harness defect to fix first: `probes/proxy_client.py:20` hardcoded `/run/scope-proxy/proxy.sock`,
which no longer exists — the socket is now `research-<program>.sock`. Resolve it with
`os.listdir` and assert exactly one match; the stale path fails at `sock.connect()` *after* taking the
send lock, so it silently burns 5 s of throttle per attempt.

## Duplicate search is blocked on the scout lane too — do not promise it

`/<handle>/hacktivity` returns a **1,740-byte JS shell** (`js-application-root`, "JavaScript is
disabled"), the `?querystring=` form 301s empty, and `/hacktivity/overview?queryString=…&format=json`
returns **406 with 0 bytes**. Measured on goodrx 2026-11-18. Disclosed-report search is therefore
unavailable on *both* lanes; record the queries in the ledger and state duplicate risk as
**unmeasured, not low**. Do not spend a researcher's budget on it.

## A `blocked` research card is an empty lane — card afresh, and do NOT parent it

The SKILL.md guidance covers a card that is still `running`. A card that is `blocked` on a capability
or host defect is different: it will not be dispatched, so leaving the lane to it produces nothing.
Check `kanban_show` on it, and if the block is environmental (sandbox/proxy failure, 0 probes sent),
create a new card for the same leads, **reuse the same case dir** so the prior `probes/` and
`request_log.jsonl` carry over, and say in the body that it supersedes the blocked id.

Never express that supersession as `parents=[<blocked card>]`: parent gating keeps the child in
`todo` until every parent is `done`, and a blocked parent may never be done — the new card would sit
undispatched forever. Parents are for dependencies that actually complete.

When the researcher's own sandbox dies this way it should not report zero findings — it did not reach
the zero. It should post the verbatim error as a `kanban_comment` (comments work when `write_file`
does not) and `kanban_block(kind="capability")`.
