# Live-lane screening: deriv (selected 2026-11-18T12)

Measured facts from the deriv `?format=json` capture at 2026-11-18T12:16:24Z (policy 14,866 chars, sha256
prefix `7ff3c9a4`, `submission_state=open`, 291 resolved). Recorded so a later tick does not re-fetch and
re-read it.

## Why deriv passes all four legs

- **Cash with a real table**, not a claim: *"| Business type | Bounty |… | Important business | Up to $5,000 |"*
  (critical $5,000 / high $2,500 / medium $500 / low $100). A reflected XSS on an important business is a
  **medium**, so do not let the $5,000 headline set expectations.
- **Named live origins in prose**, under `### Important businesses:` — `cashier.deriv.com`, `oauth.deriv.com`,
  `https://app.deriv.com/bot`, `https://app.deriv.com`, `https://smarttrader.deriv.com`; edge: `*.deriv.com`,
  `https://ct.deriv.com/`.
- **Genuine grant**: *"Any activities conducted in a manner consistent with this policy will be considered
  authorised conduct, and we will not initiate legal action against you."*
- **Public source tied to a live origin.** `deriv-com/derivatives-smarttrader` README at the pin says it *"contains
  the static HTML, Javascript, CSS, and images content of the [Deriv SmartTrader](https://smarttrader.deriv.com)
  website."* That README sentence is the proof the pin matches the host — use it instead of guessing from a name.

## Two traps

- **`deriv-com/deriv-app` is archived** (last commit 2026-07, archived on GitHub). Do not pin it: it is the old
  app, so a fix.patch against it fixes nothing. The maintained repos are `derivatives-smarttrader`,
  `dtrader-template`, `derivatives-charts`.
- **Policy asks for a per-request header** in its Test plan: `X-HackerOne-Research: [H1 username]`, and allows
  self sign-up. The header is satisfiable with a placeholder (record the deviation); account creation is not
  allowed by this pipeline, so any authenticated surface is out of reach.

Pin chosen: `deriv-com/derivatives-smarttrader` @ `79303dc91cb6bb303e62b00d799aecf7538217d5` (master,
2026-11-16, Apache-2.0, not archived). Only `smarttrader.deriv.com` was authorised even though other hosts are
named — the pin covers that one host, so only there can a confirmed candidate also be fixed.

## Screening order note

The shortlist is regenerated per case, so **ranks drift between ticks** (priceline was rank 16 in the 11:00 case
and rank 141 in the 12:00 case). Screen in the order of the file you actually have, and key the notes to the
handle, never to the rank. Ranks 1–3 in the 12:00 file failed as: snapchat table-only scope ("The systems and
products that are in-Scope are defined in the “Scope” tab in the HackerOne portal."), hubspot trial-portal
account creation, affirm's sign-up-gated `https://sandbox.affirm.com/`.

## deriv is EXHAUSTED at `79303dc` — settled by the scout, not the researcher

Card `t_63a0d5ad` (blocked, capability 2026-11-18T12:36Z) could not do its source half: the researcher sandbox
403s **every** GitHub route and its proxy holds no grant for `smarttrader.deriv.com`. The scout sandbox reads
`api.github.com` and `raw.githubusercontent.com` at **200**, so the scout settled all four hypotheses at the pin
and posted them as comment 232 on the card. **Do not re-card deriv and do not re-select it on a recycled
`CONTINUE PROGRAM deriv` block.** The verdicts, with the bytes to re-check:

- **H2 `postMessage` origin trust — REFUTED.** `postMessage` → `total_count=1` and that hit is
  `.github/workflows/security-nclc-review.yml`; `addEventListener('message'` → `total_count=0`. No window message
  handler exists in the app source (LiveChat's widget is third-party, not this repo).
- **H1 query/path → HTML sink — REFUTED.** The URL-state readers (`Url.param`/`paramsHash`/`searchParams` in
  `url.js`, `redirect.js`, `binary_pjax.js`, `page.js`, `pages/trade/defaults.js`, `traffic_source.js`,
  `scroll_to_anchor.js`, `tab_selector.js`, `language.js`) intersect the `innerHTML` writers only at
  `tab_selector.js:84-85`, which copies **existing** DOM (`getElementsByClassName('a-active')`); the param at
  `:46-52` only *selects* an existing node via `getElementById`. `document.write`: zero in JS.
- **H1 open-redirect half — REFUTED.** `redirect.js:14-19` allow-lists `params.action` (5 actions) and
  `url.js:58-67` rebuilds on `window.location.origin` after `normalizePath`; `params.code` lands in the
  **fragment** (`#token=`), which cannot change origin. `root_files/app/index.html:29-36` composes a *relative*
  `/trading.html?…`.
- **H3 traversal — REFUTED.** `url.js:55-56` `normalizePath` strips `[^a-zA-Z0-9-_/]` — `.` is not in the class,
  so `..` cannot survive. `urlForStatic` (`:110-125`) has no normalisation but all 9 call sites pass literals. The
  pjax rewrite `binary_pjax.js:153` is fed by `Language.get()`, whose only URL source is allow-listed against
  `all_languages` (`language.js:51-67`).
- **H4 React→jQuery — REFUTED.** pjax appends app HTML only: `:81` refuses cross-origin links, `:113`
  `complete_url = /^http/i.test(url) ? url : Url.urlFor(url)`, `:192` `append($(content.content).clone())`.

Non-candidate residuals, recorded so nobody re-derives them: `scroll_to_anchor.js` builds
`document.querySelector('[data-anchor="' + id + '"]')` from raw `?anchor=` — **CSS selector injection** whose
ceiling is a wrong element match or a `SyntaxError` (no script, no data ⇒ rejected class); and
`language.js:85-90` returns the Crowdin cookie `jipt_language_code_dsmarttrader` unvalidated into that pjax
RegExp/path, which needs a sibling `*.deriv.com` cookie and cannot be set from the URL.

## Code search indexes the default branch, not the pin

`api.github.com/search/code` is available from the scout sandbox and is the cheap whole-repo inventory — but it
answers for the **default branch**. It listed `innerHTML` in `src/javascript/app/base/page.js` while `page.js`
**at `79303dc`** has zero occurrences. Use counts only to bound the inventory and anchor every claim to a file
fetched by SHA. When a lead turns on an intersection ("which files both read a query param and write HTML"),
compute the intersection and then grep each candidate **in the local pinned copy**, never from the search index.

## Settling a blocked card's source half is a scout job

When a research card blocks on capability with "GitHub 403 from the researcher sandbox", do not open a duplicate
card. The scout can read the pin; settle the leads, write `lead_settlement.md` in the scout case dir, and post the
verdicts as a `kanban_comment` on the blocked card (the host only copies `lead_settlement.md` when `selected` is
non-null, so the comment is the channel that survives). Then return `selected: null` with the card id and the
recommendation to close it zero-findings. A lead closed this way is genuinely settled: a duplicate card would
reproduce the same wall with no hypothesis left to test.
