# Re-carding a blocked live lane, and what the provisioning evidence actually says

Measured 2026-11-26T02 (case `scout-2026-11-26T02`, xiaomi re-card `t_60017cf8`). Use this when a live
research card blocks with 0 probes sent and the question is whether to re-card it or move on.

## Estimating whether a CONTINUATION block exists without reading it

The task body arrives truncated (~5.0-5.5k chars omitted), so an appended block is invisible. The
body's own creation timestamp is the discriminator: `task.created_at` is in `kanban_show`.

- Body created **before** the previous research card ended → no block can name that card's leads.
- Body created **after** the card blocked → a block naming its leads may exist and cannot be read.

2026-11-26T02 tick: body created 02:11:41Z, xiaomi card blocked 02:07:25Z (4 min earlier), so a block
was possible but unreadable. Either way the re-card rule pointed at the same program, so the ambiguity
did not change the action. Say this explicitly in `lead_settlement.md` instead of asserting "no block".

## Provisioning evidence (this is what decides re-card vs move on)

| case | origins | outcome |
|---|---|---|
| research-krisp `t_dfa15f37` | 6 fresh `*.krisp.ai` | `researcher-scope.json` written **2.1 s after** the first capability probe; 59 requests measured |
| research-priceline `t_c1c1f19f` | 1 (`www.priceline.com`) | provisioned; 12 requests measured |
| research-hypr-corp `t_5d85f5df` / research-blend-labs `t_25e0e7a1` | 4 / n | blocked, empty or absent allowlist |
| research-xiaomi `t_62eb6fbc` | **11** | blocked, **no** `researcher-scope.json` at all, 11/11 `destination not in scope` |

Per-card provisioning works for brand-new case dirs with 1-6 origins, so "the case dir was new" is not
an explanation and neither is tick timing (krisp's card was created and dispatched inside the same
minute). The measured outlier is the 11-origin handoff. Working hypothesis: an origin-count or
bare-domain cap in the provisioner — `mi.com`, `miui.com`, `miwifi.com`, `miliao.com`, `duokan.com`
are two-label public domains, while every successful case declared subdomains of one domain.

**Action taken:** re-card the same program with the envelope narrowed to the seven Important-business
hosts ($900~$2000 tier) rather than re-declaring all eleven, and record the narrowing plus the four
hosts deliberately *not* declared in `handoff.json.selected.not_declared_this_run` so the researcher
does not contact them.

## Re-card mechanics that keep the lane alive

- Reuse the **same case dir** (`dir:/var/lib/hermes/bounty-workspace/cases/research-<program>`) so any
  prior `probes/`, `ledger.md` and snapshots carry over; tell the card to preserve the blocked run's
  `findings.md` as `findings_t_<id>.md` before replacing it.
- `parents=[]`. Never parent to the blocked card: a blocked parent never reaches `done`, so the child
  would sit undispatched forever.
- Say "supersedes t_<blocked>" in the first line of the card body.
- Give the blocked run's harness facts verbatim (socket name, CONNECT-vs-absolute asymmetry, the 2.1 s
  scope-file delay) so the second attempt does not re-derive them.
- Bound the retry: state in `lead_settlement.md` that a **second** identical deny means a host
  provisioning dead lane, not a program-quality problem, and the next tick must switch programs.

## A researcher's "add these hosts to the grant" request is a grep, not an order

Measured 2026-11-26T03. `t_60017cf8` closed with an §8 brief asking for `www.mi.com`, `www.miwifi.com`,
`home.miui.com` and two CDN bundle hosts to be added because four of seven granted apexes are bare
redirectors. Before granting any of it, grep the policy bytes for each FQDN:

```
for h in ('www.mi.com','www.miwifi.com','home.miui.com','cdn','*.mi.com','*.xiaomi.com'):
    print(h, pol.count(h))
```

All six returned **0**. The policy names bare apexes only, so the redirector problem is *structural* —
those hosts can never be declared without inventing scope, and the lane is **closed, not deferred**.
Say that in `lead_settlement.md` instead of carrying the request forward a second time; a researcher
will otherwise re-request the same ungrantable hosts every tick.

The productive continuation is whatever policy-named surface was never contacted. Here it was the
**General-business** web row (`miliao.com, duokan.com, c.mi.com, game.mi.com`, $400~$800 critical) that
`t_62eb6fbc` declared but never reached (11/11 CONNECT denied before any grant existed) and `t_60017cf8`
deliberately dropped when it narrowed to seven. Re-card **that** surface in a **fresh** case dir: the old
dir already holds a `researcher-scope.json` for the previous origin set, and a fresh 1-6 origin dir is the
only provisioning shape measured to succeed.

## Do not misread the deny wording

`denied by scope proxy: destination not in scope: <host>` is a per-destination allowlist miss.
`active HTTP testing is not authorized` is the blanket refusal and means the grant is absent outright
(krisp saw the first shape via CONNECT and the second via absolute-form on the same hosts — the two are
not interchangeable evidence). Neither is a target-side 403; zero target requests means zero findings,
and the card must say that rather than "surface clean".
