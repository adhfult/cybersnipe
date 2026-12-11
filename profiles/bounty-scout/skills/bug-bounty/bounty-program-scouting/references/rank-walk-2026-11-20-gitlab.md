# Rank walk 2026-11-20T02, the gitlab pick, plus older skip quotes moved out of SKILL.md

## gitlab is the stated-dollar live entry that survives the account screen

Measured from that tick's `program_shortlist.json` (152 eligible entries) plus fresh `?format=json` reads of 25
policies. Positions are array indices in that file; ranks move between ticks, so re-derive rather than trust.

**`offers_bounties` lies again: `ruby`.** `hackerone.com/ruby` reports `offers_bounties=true`, `submission_state=open`,
79 resolved — and its own policy says *"Please note that we do not offer monetary payouts for vulnerability
discoveries."* Reject regardless of flag and resolved count; grep `payout|paid|reward|monetary` before believing cash.

Skip quotes, positions 6-38 (0-5 were refused in `t_6d01839a`; quote and move on):

- **eternal** L13 *"Please include a header `X-Hackerone: <h1_username>` when you test"* + L16 *"(so please use test
  accounts)"*. **anthropic** L8 *"you **must** use your `@wearehackerone.com` email address when creating any accounts
  and add a `X-HackerOne-Handle: <your handle>` header"*. **ring** L41 *"Make sure to use the User-Agent string
  RingResearcher_yourh1username while testing"*. All three are mandatory researcher identity we do not hold.
- **anker** L42 own account + L55 *"Web and mobile assets are self sign up."*; **hypr-corp** L2 *"request credentials …
  in this form"* + L47 *"Test only against tenants you own or that have been assigned to you."*
- **goodrx** 0 hits for `authoriz|authoris` and 0 for `safe harbor` → presupposition, not a grant.
- **semrush** L4 *"Test only with your own account(s)"* + L43 H1-username header; **hyatt** L43 + L54 *"Create World of
  Hyatt test accounts"*; **flutteruki** L23 own/test account; **databricks** L5 free-edition sign-up; **hilton** only
  prose host is `developers.google.com`; **crypto** *"if the vulnerability was caused due to a misconfiguration by
  us"*; **scopely** scope-table-only.
- **reddit** prose scope is real (*"This includes all subdomains of reddit.com and snooguts.net"*) but **0** hits for
  `safe.?harbor` / `authorized conduct` / `will not take legal action` → authorization gap, no active testing.
- **matomo** L6 *"Please **don't run automated tools** against live servers without contacting us first."* — a 0.2
  req/s scripted GET series is that. **mongodb** L54 Atlas accounts via `yourh1username@wearehackerone.com` + scope
  is a domain class. **trendyol** L36 alias; **smtp2go** L34 alias + registration; **wealthsimple** L39 *"You must
  create an account with your HackerOne email alias … to be eligible for bounty."*
- **wellsfargo-bbp** safe harbour + `www.wellsfargo.com` named, but no dollar figure and *"We cannot provide
  pre-configured test accounts or special access"*; scope is a WHOIS registrant class. **notion** L26 self-sign-up.
  **toolsforhumanity** scope table, no dollars. **pingidentity** L15 credentials via H1 Credential Management.
  **grindr** L55 own accounts. **bybit_fintech** testnet only + no automated scans. **moonpay** safe harbour present
  but the only `moonpay.com` string is `security@moonpay.com`. **shopify** L26 alias + L28 *"test only against stores
  you have created"*. **airbnb** policy_scopes tab. **mercadolibre** test users need a developer account.

**gitlab** (position 39, id 264): open, **2280 resolved**, usd, 978 researchers, `target_signal=1.0`, no agreement /
clearance / submission-requirement gate (`digital_custom_agreement_required=false`, `only_cleared_hackers=false`,
`submission_requirements_enabled=false`). Carded `t_854ae650`.

- Cash in stated dollars, L3 *"For reports with critical or high severity we pay $1000 at the time the report is
  triaged, and for medium severity reports we pay $500."*
- Authorization L199 *"The [Gold Standard Safe Harbor](https://hackerone.com/gitlab/safe_harbor) applies."* + L201
  *"Practices authorized under this GitLab HackerOne Bug Bounty Program policy are exceptions to GitLab's
  [Acceptable Use Policy]"*.
- Scope L86 *"All GitLab Inc. products are in scope unless explicitly noted otherwise."*; L1 names `GitLab.com` as the
  highest-rewarded asset; L67 is a section `## Testing on GitLab.com`.
- **No mandatory researcher header** (0 hits for `X-HackerOne`/`X-H1`). The alias clause L68 is *conditional on an
  account* (*"your `@wearehackerone.com` address must be associated with the testing account"*), so an
  unauthenticated-only GET/HEAD card never engages it — and L19 calls unauth findings *"a lot more impactful"*.
- Source of the running product is public: `https://gitlab.com/gitlab-org/gitlab` (real Ruby, so a fix packet can be
  a real diff instead of a contract mock).

**Pin trap:** the scout egress allowlist is directory hosts only, so `gitlab.com` tags are unresolvable at scout
stage — `source_ref` goes null with a `source_ref_note`, and the card's step 0 is the researcher resolving
`/api/v4/projects/gitlab-org%2Fgitlab/repository/tags?per_page=5` and recording `tag_name` verbatim (`v18.x.y-ee`).
File reads: `/api/v4/projects/gitlab-org%2Fgitlab/repository/files/<urlencoded>/raw?ref=<tag>`.

Carry into any gitlab card: no DoS on GitLab.com (L54), rate-limit findings excluded (L147), metadata/enumeration
out of scope *unless* it is a privacy breach exposing confidential data (L178), open redirects informational (L165),
third-party-service subdomains strictly out of scope (L88), and `/api/graphql` is POST-only so the GET/HEAD envelope
closes it.

## Portswigger pays for portswigger.net but grants no authorization

Rank 2, `#### Critical - $15,000` / `- SQL injection on portswigger.net`, 120 resolved, and the only origin
restriction is do-not-touch-subdomains. It still cannot be carded for active testing: the policy has **zero** hits
for `authoriz`, `legal`, `safe harbor`, `consent` — no sentence grants testing, so `in_scope_assets` must stay
absent, and Burp's code is closed, so there is no source-only fallback. Record it as an authorization gap. If a
later policy adds a safe-harbour sentence it becomes the highest-value live target in the file.

## Ranks 89-133 re-screened 2026-11-17T21 — quote and move on

Measured from fresh `?format=json`, so the next run does not refetch nine policies:
**stripchat** (50 resolved) L27 *"Testing is only permitted on accounts that you have created yourself"* +
L80, no prose host · **starbucks_china** (40) L121 *"only accounts that are your own personal/test
accounts"* + L481 *"Starbucks does not offer test accounts or test cards."*, only prose host
`mobile.starbucks.com.sg` · **starbucks_japan** (22) same template · **shein** (161) L31 *"limited to the
accounts you own ... register an account with your HackerOne Email alias"*, no host · **coinspot** (104)
L27 *"You may register for up to two free accounts on https://www.coinspot.com.au"* + L28 alias ·
**epicgames** (2,651) L31 test account must contain *"sectest"* + L38 *"only test on content you've
created"* · **greenhouse** (251) L13/L14 *"We do not provide test accounts."*, no host · **bookingcom**
(1,551) L0 `@wearehackerone.com` + L29/L31 *"Use test accounts"*, no host · **linkedin** (resolved count
absent) — the only `www.linkedin.com` string is the `legal/user-agreement` link at L49, so it is
scope-table-only → ambiguity, skip. Nothing here was screened on the flag alone.
