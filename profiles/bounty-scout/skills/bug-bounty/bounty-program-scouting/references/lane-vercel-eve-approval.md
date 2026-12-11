# Lane record: vercel / eve agent-approval gate (pinned eve@1.9.0)

Carded 2026-12-04T09 tick as `t_02fe382c`, source-only, pin `daecaab77378349733e1585deb88f60e69c4e894`
(tag `eve@1.9.0`, npm `eve@1.9.0`). Check this file before re-carding eve, and before
re-deriving vercel's OSS tier table.

## Vercel policy facts read at that tick (re-verify, then quote)

- Asset table row, verbatim: `| **Open source — Tier 2** | [Eve](https://github.com/vercel/eve),
  [chat](https://github.com/vercel/chat), [ms](https://github.com/vercel/ms),
  [SvelteKit](https://github.com/sveltejs/kit), and all other Vercel-owned projects under
  github.com/vercel or github.com/vercel-labs. ... | Lower OSS rate |` — Eve is the **first named
  asset** of Tier 2, so an eve card is squarely in scope without any discretionary sentence.
- Tier 1 is an explicit list (Next.js, Nuxt, SWR, Svelte, Turborepo, AI SDK, Vercel CLI, workflow,
  flags, Nitro, agent-skills, skills) at the highest OSS rate.
- Cash sentence: `When a report demonstrates a genuine finding with a working exploit chain and a
  well-articulated impact, we take it seriously and compensate accordingly.` No dollar amounts
  appear anywhere in the JSON (0 occurrences of `$`) — record the band, never a max_payout.
- Live testing is **forbidden** for OSS findings: `No production testing for open source findings:
  reproduce open source vulnerabilities locally. Do not run proof-of-concept testing or active
  exploitation against live Vercel services, Vercel-owned production websites or APIs, deployed
  customer environments, CI/CD in Vercel-maintained repositories, or Vercel-owned infrastructure`.
  So a vercel card is source-only by design; omit `in_scope_assets` and use
  `in_scope_assets_note`.
- Report shape: `reproducible on a stable release`, a GitHub permalink per cited line, the affected
  version, and `a zip file containing working proof-of-concept code`.
- Exclusion to respect: `Issues based on demo/reference code included in the open source repo` —
  target `packages/eve/src`, not examples or docs. `@vercel/sandbox` SDK/CLI client code is also
  excluded (its control plane is in scope).

## Eve approval subsystem map (what to read first, in this order)

`packages/eve/src/approval/requester-only.ts` (23 lines, the whole policy),
`approval/definition.ts` (ApprovalRequest.principal doc), `approval/evaluation.ts` (memory scoping),
`tools/approval/policies.ts` (`once`, `auto`, `steered`), `channel/invoke-tool.ts`,
`channel/pending-authorization.ts`, `channel/types.ts` (SessionAuthContext).

## The three seams handed over (settle L1 first)

1. `requester-only.ts:16-22` — `requester === null || sameResponder(...)` → `allowed`. A null
   requester (definition.ts:85-91: "null when that caller was unauthenticated or anonymous")
   makes the requester-only rule allow ANY authenticated responder. Mechanism is a 5-minute
   execution; reachability (who may submit a response to a pending anonymous request) is the
   reportable half.
2. `requester-only.ts:7-14` — `sameResponder` compares authenticator, issuer, principalType,
   principalId and ignores `subject` and `attributes`, so two tenants collide wherever
   principalId is only tenant-unique.
3. `evaluation.ts:47` + `policies.ts:101-107` — `once()` keys memory on `[toolName, "once"]`, so
   consent shown for one input authorizes later calls of that tool with any input.

## Egress expectation

github.com and raw.githubusercontent.com were readable from the **scout** sandbox this tick (tree,
contents, raw at a tag), but the researcher proxy has refused every GitHub host before (card
`t_7d92588e` fell back to the npm artifact). Tell the researcher the fallback up front: match
symbols, not line numbers, and declare the substitution.
