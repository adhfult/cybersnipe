# Screens that kill a source lane before a research card is wasted

Run these *before* pinning a repo. Each one below cost a real card or a real selection.

## 1. Does the program accept code-review-only reports?
Read the policy for the exact sentence. Some name an OSS repo and then forbid the mode:

- **enjin** (indexer repo IS named, rank 9): "We will not accept any reports revolving around code analysis, issues (including vulnerabilities) with running the indexer locally or general bug reports (no security impact) of the application as the source code is provided out o[f]" — plus "SSRF" is listed out of scope unless shown on production. Source-only = dead.
- **databricks** (mlflow, redash in structured scope): policy redirects both away from the program — "Please report issues with Databricks Managed MLFlow to this program and issues with open source MLFlow via their security page", "Redash ... refer to their security policy to report issues with Redash". Structured scope names them; the policy disowns them.
- **doppler**: the structured source row is `bugsnag/bugsnag-js`, which appears in the policy only as an excluded issue ("BugSnag API Key in Frontend Source Code: This API key is intentionally available publicly"). Scope-data artifact, not a target.

## 2. Does the named repo actually exist and is the toolchain present?
- `worldcoin/treasure-map` (toolsforhumanity's only in-scope source row) returned **HTTP 404** on `api.github.com/repos/...`. A 404 row is unworkable, whatever the rank.
- Toolchains installed in the worker image: python, node, go, ruby. **No php, no java, no rust** (see `fixability.py` AVAILABLE_TOOLCHAINS). That single fact kills: wordpress/Gutenberg (PHP), 8x8/Jitsi (Java), turborepo (Rust), fetlife (Android/iOS).
- No npm registry egress either: a TS repo that needs `npm i` cannot be built or run. Plan for copying the pure functions into `.mjs` and driving them with `node:test`, or pick a repo whose boundary is testable with stdlib only.

## 3. Is the seam already fixed upstream?
Diff the pinned release tag against `main` for the files the lead touches, and read the commit messages. Basecamp/trix is the worked example: v2.1.19 (2026-05-09) was still newest, but `main` carried 197eba9b4f (2026-10-08, "filter serialized attribute overrides") and 2f064d6e24 (2026-10-09, "Forbid style elements"), merged as PR #1370 `card-10155272173-paste-serialization-sinks`, and the adjacent class was already H1 #3581911 (fixed 2026-03-11). A v2.1.19-only finding on that seam is a known internal duplicate, so the lane was settled rather than re-selected.
Also check the *fix burst*: a repo committing six `fix(remove)/fix(discovery)/fix(sync)` commits in one hour (vercel-labs/skills, 2026-11-27) has just been hardened — read those diffs first and aim at what they did not cover, otherwise the report is a duplicate by policy ("where a previously rolled-out patch works on the submitted affected version, the report is a duplicate").

## 4. Grant check is unrunnable from the scout sandbox
`scripts/active_testing_grant.py` is not mounted (ModuleNotFoundError) and the literal `python3 -c "..."` form is refused by the single-query dangerous-command guard. A `.py` file calling `import active_testing_grant` is the only form that even fails informatively. Consequence: no live-host card can be justified from here — record the check as *unrun*, park the live selection in `handoff.json` with the reason, and create a source-only card instead. Do not silently claim `False`.

## 5. Vercel-specific scope facts (re-verified 2026-11-28)
- Tier 1 OSS list includes `vercel/flags`, `vercel/workflow`, `nitrojs/nitro`, `vercel-labs/skills`, `vercel-labs/agent-skills` ("Highest OSS rate"); everything else under vercel/vercel-labs is Tier 2.
- Live contact is forbidden for OSS findings: "Reproduce locally. **Do not** run proof-of-concept testing or active exploitation against live Vercel services ..." and "**No production testing for open source findings**". Source lanes are the only green-lit mode, and `scope.json` must stay `allow_active_testing: false`.
- Exclusions that eat common source hypotheses: "Using untrusted user content without sanitization in places that are not explicitly sanitized by the framework", "Issues based on vulnerable application code", "Issues based on demo/reference code", "Attacks based on malicious upstream input from servers/APIs/MCPs". Skills is the exception: malicious third-party *skill content* is excluded, but "where the skills infrastructure itself is not vulnerable" implies infrastructure flaws are in scope.
