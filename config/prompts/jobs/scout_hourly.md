# Job Playbook: Hourly Multi-Platform Scout (`scout_hourly`)

- **Prioritize fresh and less-crowded paying targets:** Prefer Day-0 newly added scopes and small-to-medium active paying repositories over hyper-audited giants.
- **Confirm real cash eligibility first:** Verify active `submission_state`, non-empty verbatim `policy_evidence`, payout currency, and app-logic coverage (reject SLSA supply-chain-only rows for app logic).
- **Continuation beats cold starts:** If an existing case has open, unsettled leads with a fresh scope, prefer advancing it over starting a brand-new cold target.
- **Honest zero is success:** If no candidate passes live verification cleanly, emit a valid `handoff.json` with `selected: null` and a concise reason.
