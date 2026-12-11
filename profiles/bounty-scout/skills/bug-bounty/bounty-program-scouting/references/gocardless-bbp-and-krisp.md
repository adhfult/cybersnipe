# gocardless_bbp and krisp — sandbox-origin details

Extracted from SKILL.md to keep the main file under the 100k cap. Read this before carding either program.

## gocardless_bbp is the live program that states where to test — six named sandbox origins

Rank 35 on the 2026-11-17T18 shortlist, and the first entry after the account walls. Every earlier skip was
re-confirmed from fresh `?format=json` that tick (superhuman L66 "Create your own test accounts", snapchat "Use
test accounts", airtable enterprise-account form, hubspot trial portal, affirm sandbox signup, deriv self sign-up
with alias, bykea Credentials tab, goldmansachs alias registration, enjin "only test with accounts that you have
created", anthropic alias + no prose host, notion L26 "Our application is self-sign up through Notion.so." with
L76 calling JS execution on `file.notion.so` "expected").

The policy (`open`, 138 resolved, usd, no agreement/clearance, changed 2026-11-02) has **no dollar figure** —
cash is L6 *"The bounty is typically paid out when a triaged issue has been remediated or within 30 days of
setting the report as triaged."* and the safe harbour is L122 *"All activities conducted in a manner consistent
with this policy will be considered authorised conduct…"*.

What makes it cardable is `## Test In Sandbox Only` (L47-L48) plus six per-host lines of the form
`* https://api.gocardless.com (please use https://api-sandbox.gocardless.com instead)` — so the six sandbox
origins are named in prose and are the policy's own test target: `manage-`, `api-`, `payer-details-`,
`oauth-`, `connect-`, `pay-sandbox.gocardless.com`. `ob.` and `mcp.gocardless.com` are in scope but *"only manual
testing is permitted"*. The six production origins are explicitly excluded ("we ask that you do NOT conduct
testing and research on our production environments"). Accounts need a HackerOne alias (L32), so the card is
unauthenticated-only; do not pin a repo either — L11/L73 require *"a PoC on a running instance of the service;
unit tests will not be accepted"*, which makes source-only findings ineligible on their face.

## The continuation handle can be a phantom derived from a policy heading

`CONTINUE PROGRAM gocardless-sandbox (https://hackerone.com/gocardless-sandbox)` — **404** (`{"status":404}`, 34 B).
The name is derived from this policy's own `## Test In Sandbox Only` heading (L48). Do not select a near-miss
handle on name similarity: `https://hackerone.com/gocardless` returns **200** but is the GoCardless **VDP**
(id 39605, `offers_bounties: null`, `resolved_report_count: null`, empty policy) — a cashless twin. The
attribution rule that worked: match the block's leg count and per-leg status line to the previous card's
hypotheses (three blank-titled legs, all `UNMEASURED — capability wall` ≡ `t_be05e259`'s H1/H2/H3).

## The prescribed grant check cannot run in the scout sandbox

`python3 -c "import sys; sys.path.insert(0,'scripts'); import active_testing_grant as g; …"` fails twice over:
`python3 -c` is refused by single-query mode, and there is no `scripts/` dir in the case dir — the import raises
`ModuleNotFoundError` from a script file too, and `find / -name "active_testing_grant*"` plus
`find / -name "AUTHORIZATION.json"` both return nothing. That leg is **missing, not `False`**: record it as an
unreachable leg in `handoff.json` (`selected.grant_check`) rather than parking the program, and rely on the grant
evidence a previous researcher read out of `/workspace/researcher-scope.json`.

## A stale `verified_at` is the gate, not a missing grant

`researcher-scope.json` carried a live grant (`ACTIVE TESTING GRANTED by the owner until …`) while `verified_at`
stayed frozen at the previous day's value, so the proxy's `now − verified_at > 1 day` check refused **all six**
origins pre-egress (122 B proxy-generated body, no origin headers). It self-cleared host-side two minutes after
run 1's first refusal; in run 2 it did not clear in 22 minutes because nothing re-stamped it. Consequences: a
walled run's legs are `UNMEASURED`, never `REFUTED`; the next card should be a **Phase 0 clock probe** (one origin
fetched twice, 60 s apart, classified `OPEN`/`UNCHANGED`/`FLAPPING`, with a 25-minute completion rule if closed)
instead of a 90-minute battery; and a `blocked` card is an empty lane — card afresh on the same case dir, no
`parents=[blocked]`.

## gocardless_bbp run history (check before carding — five cards exist)

- `t_9f574488` 2026-11-20 **done, zero findings**, 31 sends: H1 oauth `redirect_uri` matrix (foreign / suffix /
  userinfo / encoding) all 200 with **no `Location`**, query echoed only into escaped `__NEXT_DATA__`,
  `/oauth/authorize` and `/_next/data/production/authorize.json` both 404, no redirect sink in the bundle;
  H2 `/customers`, `/customers/CU…0001`, `/billing_requests/BRQ…0001` all `401 missing_authorization_header`
  while `/flags` on the same host is 200 (an authorization decision, not an edge block), and auth precedes route
  matching; H3 `manage /login` and `/dashboard` are byte-identical 2,515 B shells, `payer-details /` 439 chars of
  generic copy, `pay /` a zero-byte 200, `connect /` a 9 B 404. A `<script>` payload hit a Cloudflare managed
  challenge (`Cf-Mitigated: challenge`, 6,346 B) — never retried.
- `t_be05e259` 2026-11-21 **blocked** — stale-`verified_at` wall, 0 origin bytes, all three legs `UNMEASURED`.
- `t_26a11a87` 2026-11-21 run 3 — grant-clock gate plus the one surface run 1 never enumerated: routes
  **declared in the served bytes** (`_next` chunks, `_next/data/<buildId>`, form actions, inline-script endpoint
  literals), with byte-offset traces and three discriminating controls.  Guessing `_next` paths is already spent.
- `t_4486bc39` 2026-11-24 run 4 **blocked** — 0 origin bytes again, and it finally named all three walls:
  (1) stale `verified_at` (host rewrote the record 69 s before send 1 but moved only `grant_expires_at`);
  (2) `eligible_http_assets` held the six `*-sandbox` hosts but **not** `mcp.`/`ob.`/`developer.`, so the
  policy-authorized `ob`/`mcp` pair is not grantable; (3) the grant's methods are `GET/HEAD`, while M1
  (`tools/call`), M2 (`/register`) and O1 (consent callback) are all **POST-only**. 14 sends, all refused
  pre-egress; M1/M2/O1/O2 recorded `UNMEASURED`.
- `t_2c0bddc9` 2026-11-24 run 5 — carded by the scout on the **same** case dir (so run 4's 23 KB ledger,
  `duplicate-search.md` and `policy-2026-11-24.md` accumulate instead of splitting), O2 first, with STEP 0 =
  one `GET /` on `manage-sandbox` then `kanban_block` on a repeat refusal rather than a 90-minute battery.

**Rule earned across runs 2-5:** when a continuation's leads are all `UNMEASURED` for method/provisioning
reasons rather than measurement reasons, the next card must re-scope to the methods the standing
authorization actually allows (`GET`/`HEAD`) and mark the POST-only legs `PARKED (method)` in one line each.
Re-carding the same POST-only lead a fifth time is not depth, it is a loop. Say this in the card body, in
`lead_settlement.md`, and in the completion metadata so the owner can choose to allow POST or drop the legs.
The scout cannot measure either wall itself (no target egress, no `scripts/`), so it states them as carried
and relied-on — never as verified or falsified.

The card floor is unusually well set by the policy's own `## Not a Vulnerability` list, which the researcher must
be handed verbatim: public billing-request actions (L80, L86), `/flags` returning organisation/creditor IDs
(L84), tokens surviving user deactivation (L81), merchant read_only/read_write access to developer features
(L83), MCP `/register` (L87), client-side vendor keys (L88), GC4X role separation (L89), public Jira service-desk
registration (L90), Zendesk support submissions (L91) — plus open redirect (L117), user/email enumeration (L113),
missing cookie flags/headers (L102-L103), rate-limit issues capped Low (L27), and no bounty at all for leaked
credentials or WayBack reports (L119).

## krisp — carded and then blocked on a host-side sandbox fault

**krisp** is carded — do not re-card while `t_23a06329` is open. Shape: five main-scope origins in prose
(`account.`, `app.`, `api.`, `websocket.`, `upld.krisp.ai`, L44-L49) plus `stage.app.krisp.ai` from the test plan
(L34/L36), secondary `krisp.ai` + `*.krisp.ai` (wildcard — not expressible as an origin), safe harbour L95,
5 rps ceiling. No dollar figure in the 7,000-char text: cash is the `| Time to Bounty | 14 days |` row, L24
"will be awarded one bounty" and the `# Rewards` section — quote those three and invent no amount. L36 routes
accounts through `@wearehackerone.com`, so only the unauthenticated surface is workable. The policy's own
non-vulnerability list (L67-L92) is unusually long and is the duplicate screen; L92 puts "invitations and access
to other team members' details" at low/closed, which kills the obvious invite-token lead before any probing.
L15 "As this is a private program" is a disclosure restriction, not a gate (JSON `submission_state: open`).
**krisp is now `blocked`, not open:** `t_23a06329` stopped on a host-side `SandboxPolicyError`
(foreign socket `research-gocardles-5fc5505.sock` in the shared researcher proxy dir) after 19 real
probes. Its measured result is worth carrying and not re-deriving: `api.` and `upld.` answer a
uniform **9-byte `nice try.` Cloudflare 403** for every path, header set and query shape including
through the CONNECT tunnel — an edge rule, so K1 is blocked at the edge and K2 is *unmeasurable* by
this client, not refuted. K3 (reflection on `app.`/`account.`/`stage.app.`) never ran.
