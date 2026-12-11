# Vercel: asset tiers, readable repos, and the app-code exclusion

## AI SDK (`vercel/ai`) — Tier 1, and the only repo here whose `src` survives the handoff

Pinned at `ai@7.0.173` = commit `0e8e0543aeda7d4dd4ce6eade0d5b7d5a43644c1` (2026-11-13), tree
11,913 entries `truncated: false`. `files` includes `src` for `ai`, `@ai-sdk/mcp` and
`@ai-sdk/harness`, so the researcher sandbox can `npm pack` real source and patch it — do not
assume the dist-only rule from `@workflow/*` applies to the whole monorepo; re-check per package.

**Tool approvals (v7).** `docs/03-agents/06-tool-approvals.mdx` is the guarantee source and it
**pre-concedes** the dangerous default: `:295-301` says the client controls the history and that
"without additional protection, a client that crafts a valid-looking approval for a
schema-conforming input can bypass the human-in-the-loop step". So "no secret configured ⇒ forged
approval works" is documented — never report it. `:305-340` is what a finding must break:
verification on replay ("fail-closed": missing/invalid signature rejected before execution), "the
secret is never sent to the client or included in the stream", and "the signature binds the
approval to the exact tool name, tool call ID, and input arguments".

Core implementation is tight at this pin, so do not spend the run re-deriving it:
`tool-approval-signature.ts:27-127` (HMAC-SHA256 over a domain-separated JSON array; the legacy
newline format is accepted only when no id/name field contains `\n`), `canonical-hash.ts:10-46`
(injective over JSON — only `-0`/`0` and `NaN`→`"null"` collide, both unreachable via `JSON.parse`),
`validate-tool-approvals.ts:60-199` (own-property tool lookup, rebuilt `toolMetadata`/`dynamic`,
signature gate `:86-111`, schema revalidation then `isDeepEqualData` against the approved input
`:135-152`, policy re-eval `:171-191`).

Verification of replayed approvals happens in exactly three places at this pin:
`generate-text.ts:819-828`, `stream-text.ts:2296-2305` (secret forwarded to
`execute-tools-from-stream.ts:150`), and `packages/workflow/src/workflow-agent.ts:2274-2302`
(`{environmentVariable}` secret resolved at `:3833-3845`, throws when unset).
`agent/tool-loop-agent.ts:132-152` only delegates. **`@ai-sdk/harness`
(`agent/harness-agent-tool-approval-continuation.ts`) and `@ai-sdk/code-mode`
(`src/approval-continuation.ts`) were outside that census** — that gap, not the core, is the live
question on this repo.

The one core seam worth a timeboxed test: `resolve-tool-approval.ts:129-137` passes **any** status
string through as `{type: <string>}` and `validate-tool-approvals.ts:180` blocks only on exactly
`'denied'`, so an unrecognised status executes. `docs/03-agents/06-policy-tool-approvals.mdx:156-162`
claims the policy layer denies unrecognised decisions; `:58-61` (no match ⇒ `not-applicable` ⇒ allow)
and `:347` (`POLICY_WASM_PATH` unset ⇒ `toolApproval` undefined ⇒ everything allowed) are documented
fail-opens. If the unknown status can only come from app config, policy line 157 ("misconfigured
settings") excludes it — reject rather than file.

Read end-to-end and found sound (do not re-tread without a specific disagreement):
`packages/mcp/src/tool/mcp-event-signature.ts:26-79` + `mcp-event-webhook.ts:81-236` (Standard
Webhooks v1, ±300 s, constant-time verify, bad secret ⇒ 503) and
`packages/harness/src/bridge/bridge-auth.ts:22-89` (Ed25519 challenge-response, fresh challenge per
connection, terminate on failure).

## OSS tiers (policy lines 50-51)

- **Tier 1** ("Highest OSS rate"): next.js, nuxt, swr, **sveltejs/svelte**, turborepo,
  **vercel/ai**, vercel CLI, workflow, flags, nitro.
- **Tier 2** ("Lower OSS rate"): eve, chat, ms, **sveltejs/kit**, and everything else under
  github.com/vercel or github.com/vercel-labs.

SvelteKit is Tier 2. Do not present it as Tier 1 in a report or a card.

## Check the code is actually in the public tree before hypothesising

The `@ai-sdk/harness-*` packages (loopback control API, tool relay, credential brokering) are the
most attractive local authz surface on the shortlist — four advisories Jul-Oct 2026: unauthenticated
loopback control API (1.0.73), tool-relay authz bypass (opencode 1.0.28, acp 1.0.77), session-resume
credential exposure (1.0.133-1.0.137), cline sandbox path traversal (1.0.8).

They are **not in `vercel/ai`**: the tree at `9a6afe78` (7,116 entries, `truncated: false`) has zero
paths containing "harness", and `github.com/vercel/harness`, `/vercel/ai-harness`,
`/vercel/harness-acp` all 404. The advisory references point at
`github.com/vercel/ai/pull/21826`, so they ship from that monorepo but not from the public tree.
Unreadable at any pin = capability wall, not a card. Say so and pick something else.

## Svelte core is saturated — do not re-card a blind XSS guess

13 advisories in four patch rounds (5.46.4, 5.51.5, 5.53.5, 5.55.7): SSR spread attributes,
prototype-chain spread, dynamic `<svelte:element>` tag validation, SSR `<option>`, `textarea
bind:value`, `contenteditable bind:innerText`, hydration-marker comment injection, hydratable promise
serialization, DOM clobbering, `<svelte:element>` ReDoS, HTML attribute escaping.

The obvious residuals die on reading the pin:
- `attributes()` filters attribute names at `packages/svelte/src/internal/server/index.js:156`
  (`INVALID_ATTR_NAME_CHAR_REGEX`: whitespace, `'`, `"`, `>`, `/`, `=`, noncharacter planes) and
  drops event handlers at :163 (`lower.length > 2 && lower.startsWith('on')`).
- The CSP nonce/hash branch `renderer.js:967-978` is driven by app config, not request data.
- `escape_html` (`packages/svelte/src/escaping.js`) is `/[&"<]/g` for attributes and `/[&<]/g` for
  content; unescaped `>` only reaches quoted attributes or RCDATA/raw-text elements where `<`
  escaping already blocks the close tag.

## Line 158 kills every app-author hypothesis

"Issues based on vulnerable application code" is excluded. A bypass that only exists because the app
wrote a path check in `hooks.server.ts` is out however clean the PoC. Ask instead whether the
framework fails a guarantee it *documents* — that is what got Nuxt's route-rule advisory accepted.
Related exclusions: line 159 ("Insufficient Fix"), line 156 (demo/reference code), line 160
(`next dev`/`vercel dev` local attacks), line 194 (patched-version duplicates).

## A pin the researcher can actually read: check `files` in package.json

`@sveltejs/kit` publishes `"files": ["src", ...]`, so `npm pack @sveltejs/kit@3.2.0` gives the
researcher the exact `src/` the scout read over `raw.githubusercontent.com` — GitHub is 403 in the
researcher sandbox while `registry.npmjs.org` is 200. Verify the `files` array at the pin before
promising source access. A package shipping only `dist/` limits the researcher to built output, and
a 400-package tree (nuxt) will not install inside the 0.2 rps proxy budget.

## `vercel/chat` (Tier 2): hardened verifiers, one open credential-routing seam

Pin per package: tag `@chat-adapter/teams@4.45.0` → commit `990411ea2b6b3aeb01ef0bcf44cd2e0ccb320b93`
(resolve via `git/ref/tags/%40chat-adapter%2Fteams%404.45.0` — the `@` and the `/` must be percent-encoded).
Every package publishes `"files": ["dist"]`; `src` comes back from the dist sourcemaps' `sourcesContent`.

**Already closed at 4.45.0 — do not re-derive:** Slack (`webhook/verify.ts:43-81`), GitHub, GitLab
(hashes both sides before `timingSafeEqual`), Twilio, Gmail (jose RS256 + exact service-account email), Discord
Ed25519 and Telegram all fail closed without a valid signature; gchat's `disableSignatureVerification` is a
documented opt-in and its claim checks compare the configured add-on/Pub-Sub identity exactly rather than by
pattern; Teams' parser does no JWT check *and the docs pre-concede it twice* (`teams.mdx:545,550`).
`adapter-shared/src/download.ts` is a real SSRF guard (DNS-pinned `lookup`, complete v4/v6 blocklists, redirects
revalidated, per-hop credential contract at `:68-76`) and the adapters comply (WhatsApp function-form + `hosts`,
Instagram/Messenger host allowlist, Teams `maxRedirects: 0`). Slack card callbacks are server-side single-use
tokens bound to actionId + channel/thread (`chat/src/callback-url.ts`).

**Open seam worth a card:** a Teams thread id is `teams:<b64 conversationId>:<b64 serviceUrl>[:type]`
(`thread-id.ts:37-84`) and `TeamsApp.apiFor()` builds `new ConnectorClient(target, clone({token: () =>
this.getBotToken()}))` from that decoded, unsigned segment (`app.ts:44-57`, `sendTo` at `:81-106`). The docs tell
apps to persist and replay thread ids (`teams.mdx:330-333,391`), which is the argument that an *identifier* must
not route the bot credential. `graphFor(tenantId)` (`app.ts:65-78`) mints a Graph token for the tenant named in
the activity — same trust question. Test it on a loopback HTTPS server and prove the `Authorization` header
reaches a foreign origin; the negative controls are a real `smba.trafficmanager.net` id and `TEAMS_API_URL` set.

**Re-verified at 4.45.0 = `990411ea2b6b3aeb01ef0bcf44cd2e0ccb320b93` (still the newest release, 2026-11-13), and the seam is open** — carded as `t_6eb4f0c7`. The guard is one equality test: `app.ts:44-57` returns the app-wide client only when `!target || hasServiceUrlOverride || target === normalizeServiceUrl(this.api.serviceUrl)`, else `new ConnectorClient(target, this.client.clone({ token: () => this.getBotToken() }))`. The inbound side is worse than "no JWT check": `webhook/parse.ts:113-133` is `JSON.parse` plus `return value as TeamsActivity` — no signature/origin check in the file at all — while `index.ts:346-358` encodes the **raw activity `serviceUrl`** (its own comment says the SDK falls back to the JWT claim only when the body omits one, i.e. the body wins). Report the *identifier→credential routing*, never "no JWT verification" (docs pre-concede it, `teams.mdx:545,550`). `graphFor` (`app.ts:65-78`) has the same shape with `getAppGraphToken(tenantId)` from `thread-id.ts:33-35` activity data. Packages publish `"files": ["dist"]`, so read `src` from the repo (or the `blob?plain=1` route) — npm gives dist only, and `node_modules` must be installed to settle whether the SDK server verifies a JWT before parse runs.

## `vercel/workflow` (Tier 1): dist-only npm, and the queue-auth family is a public issue

`workflow@5.5.0` is Tier 1 (policy line 50 lists `[workflow](https://github.com/vercel/workflow)`).
Its packages publish **`dist` only** (`@workflow/core` `files: ["dist", "docs/**/*", "runtime.js",
"runtime.d.ts"]`; `@workflow/utils` and `@workflow/world` are `files: ["dist"]`). Behavioural PoCs
still work against the tarball — import the package, drive `workflowEntrypoint` with synthetic
`Request`s and a fake `World` — but a fix patch must target scout-transcribed `src/`, and `fix.json`
must say so rather than implying a tree was read.

The delivery-auth model is coherent and **already public**: `world-postgres` declares
`queueAuthMode: 'skip'` (`packages/world-postgres/src/queue.ts:1577`), so the flow route
`POST /.well-known/workflow/v1/flow` accepts any well-formed request over its HTTP loopback, and
`vercel/workflow#5258` (open) states the whole attack chain. Do not card *that*. The check lives in
the HTTP entrypoint only (`packages/core/src/runtime.ts:721-741`) and never runs for a `'skip'` or
an undeclared World (`packages/core/src/runtime/queue-auth.ts:25-45`), which makes the **in-process
`registerHandler` delivery path** the interesting asymmetry. Crypto (`encryption.ts`, `sealed-box.ts`)
is sound — random nonce per message, AAD bound to `projectId|runId`, both X25519 public keys inside
the HKDF `info` — and only `world-vercel` implements `getEncryptionKeyForRun`, so local/postgres
Worlds write no `encr` envelope at all.

## `vercel-labs/skills` v1.9.0: the git-ref seam is CLOSED (measured 2026-11-30, do not re-card)

The earlier note called the repo-controlled `ref` in git's argv the live seam. At tag `v1.9.0`
(tag object `c76538e1c6458597c895a0ec15f0d47d02b4782d` -> commit
`50894c1d98bc45ca1ab127213e59d6525065b5e7`, tree complete, 254 entries) it is closed:

- `src/skills-field.ts:10,41-45` does accept any string `ref` (no dash check), but `src/git.ts:307`
  passes it as the value of `--branch` (`['--depth','1','--branch',ref]`). git 2.47.3 measured:
  `git clone --depth 1 --branch --upload-pack=x <repo> out` -> `warning: Could not find remote branch
  --upload-pack=x to clone` / `fatal: Remote branch --upload-pack=x not found in upstream origin`.
  A leading-dash token is consumed as the branch VALUE, so it never becomes an option. The `gh repo
  clone ... -- --depth=1 --branch <ref>` fallback (`:281-289`) forwards the same pair.
- The only positional ref is `git.fetch(['--depth','1','origin',sha])` (`:76`), reachable only when
  `isCommitSha` (`:31-33`, `/^[0-9a-f]{40}$/i`) holds after a missing-ref failure, so no dash can
  reach it.
- `revParse` already passes `--end-of-options` (`:411`), and `.gitmodules` `update = !<cmd>` is
  ignored by git: measured `git submodule update --init --recursive --depth 1` on a repo carrying
  `update = !touch <path>` created nothing.

Residual only: `initializeSubmodules` (`:252-256`) inherits `GIT_ALLOW_PROTOCOL` with `file:`
(`:11,155`), so a repo can clone a local path as a submodule — but the attacker already controls the
content being installed, so no trust boundary is crossed without a chain the policy's
"unrealistic conditions" / "malicious third-party skills ... infrastructure itself is not
vulnerable" exclusions remove. Not cardable. A future vercel card must use another repo or a pin
newer than v1.9.0.

**The URL position closes too (2026-12-01, same pin, git in the image).** Option injection into
`git clone` is real when a dash token holds the *repository* position: measured
`git clone --depth 1 --upload-pack='/bin/echo PWNED' file:///tmp/src out` executes the command and
fails only on its stdout (`fatal: protocol error: bad line length character: PWNE`). It is still
unreachable here: the single raw-url fallback is `src/source-parser.ts:735-740`
(`return { type: 'git', url: input }`) and `cloneRepo`'s only guard is `src/git.ts:302`
`/^ext::/i.test(url)` — but the github shorthand branch (`source-parser.ts:713-723`, gated only by
`!input.includes(':')`) claims every `a/b` shape first and rewrites it to
`https://github.com/<owner>/<repo>.git`, so `--upload-pack=/bin/sh` (slash-bearing, hence
command-bearing) is turned into a repo name. Slash-free payloads reach the fallback but cannot name
an executable path. Do not re-open this repo for argument injection.

Policy facts re-verified the same tick: `open`, `offers_bounties true`, 368 resolved, and line
"No production testing for open source findings: reproduce open source vulnerabilities locally" —
so this class is source-only by the program's own rule and needs no active-testing grant.
