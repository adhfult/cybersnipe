# Auditing a client-side config whitelist (the axis that produced the pipeline's one confirmation)

## When this applies
A live web app whose deployment config can be overridden from the URL (Jitsi, Grafana-style dashboards, embed
players, white-label widgets). The productive card is not "one key at a time" — it is **enumerate the whitelist,
then map each entry to a sink**.

## The recognition rule: a continuation block can *be* a PoC check table
If a block's `traced so far` lines are an attack URL, `no fragment`, `+ analytics.disabled=true`,
`+ non-whitelisted projectId`, `config.__proto__.polluted=1`, and its `why it is still open` lines are
`applied`, `blocked`, `0 calls`, `exploited: sdk.init(...)` — that is **not** a list of open leads. It is the
eleven checks and negative controls of a PoC that already ran. Settle it by `kanban_show` on the last scout
task → its `research_card_created` → that card's comment/metadata, and quote the PoC verdict (`11/11 exit 0`,
`fix-test before exploited=true / after exploited=false`). Then continue on the *same program* along an untested
axis rather than opening an unrelated program; the body's "settled leads authorise a fresh pick" is satisfied
either way, and depth on a burning program beats a fresh gated one.

## Recipe (scout-side, directory hosts only)
1. Read the whitelist at the pin from the scout lane — this works and is cheap:
   `https://raw.githubusercontent.com/<owner>/<repo>/<tag>/<path>/configWhitelist.ts` → 200, ~8 KB.
   Percent-encode `+` in a ref (`v2255.0.0%2Bfb7890da`) or the request 404s.
2. Extract every quoted entry with a regex (`re.findall(r"'([A-Za-z0-9_.-]+)'", text)`) and print them grouped by a
   URL/nav-shaped regex (`url|uri|link|endpoint|host|domain|src|image|logo|branding|deep|button|toolbar|live|record|stream|hidden|token|key`).
3. Cross-validate against the **deployed** extraction the researcher already did: if the source list's leaf entries
   match the served bundle's array exactly (Jitsi: 12/12 `watchRTCConfigParams.*`), the source pin and the live build
   are the same code, so source citations are safe to hand over.
4. Publish the *negative* entries too. They are the card's built-in controls: `analytics.rtcstatsEndpoint` and
   `dynamicBrandingUrl` are **absent** from Jitsi's whitelist, so a candidate that depends on them is a false
   positive.
5. Note that whole-object entries widen: `configWhitelist.ts:8` states whitelisting an object admits every subkey
   (`constraints`, `e2ee`, `flags`, `lobby`, `logging`, `notifications`, `p2p`).

## Card shape that works
- Primary hypothesis: "If a whitelisted key still feeds a URL host/scheme, a fetch/XHR/WebSocket target, or a
  navigation target in the **deployed** build, then a crafted link makes the victim's client contact an origin the
  deployment never configured." Require all four legs: key whitelisted, consumer in the deployed build, URL built from
  it with no allow-list, effect observable or provable offline.
- Fix shape is the one that already worked: delete the offending entries from `configWhitelist.ts`; `fix-test` must
  flip `exploited=true → false`.
- Bundle-grep caveat that cost a card: the SDK lives in a **separate script tag** (`libs/lib-jitsi-meet.min.js`) from
  the app bundle. A grep of `app.bundle.min.js` alone returns 0 hits and produces a false negative — enumerate the
  page's `<script src>` list first.

## Scope screens measured on the 2026-11-20 shortlist (all refused on their own policy text)
Use these before re-fetching: basecamp L7/L80 (`@wearehackerone.com` accounts, "only test against accounts you
create"); enjin L53/L55 (own accounts + `X-H1-Username`); hypr-corp (credentials by Google form, phone app);
anthropic L9 (H1 alias + `X-HackerOne-Handle`); anker L43/L56 (own account, self sign-up); notion L28 (self sign-up);
krisp L37 (register at app.krisp.ai, scanners only on staging); walt_io L87 (Telegram Mini App signup); blend-labs L93
(borrower self sign-up, lender creds by form, no public source); udemy L28 (create a new account/team plan); valve
(scope table only, `help.steampowered.com` is a support redirect); moonpay (no host named in prose, no source);
priceline (`*.priceline.com` is real but the interesting sink is a **POST** chat turn, and no public source for a fix
packet).",
    