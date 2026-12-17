# Job Playbook: Day-0 Fresh-Scope Sniper (`day0_sniper`)

- **Move fast on newly added assets:** Focus exclusively on the newly added or modified subdomains, APIs, and repositories flagged in `scope_diffs`.
- **High-signal checks first:** For web assets (with active grant), check authz/CORS/OAuth/cache behavior and extract JS bundle routes before deep exploration. For new source repos, run structural fail-open (`ast-grep`/`semgrep`) and secret-history (`gitleaks`) sweeps first.
- **Strict scope & safe-harbor discipline:** Verify every newly discovered asset is explicitly `bounty_eligible: true` and not excluded before probing.
