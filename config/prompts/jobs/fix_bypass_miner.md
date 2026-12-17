# Job Playbook: Fix-Bypass & Variant Miner (`fix_bypass_miner`)

- **Start from the exact security diff:** Inspect what the vendor patch constrained, then search for sibling callers, alternate endpoints, alternate encodings (URL/Unicode/path-normalization), and cache-key mismatches that bypass the new guard.
- **Skip dependency noise:** Ignore routine Dependabot/Renovate version bumps unless the project's own wrapper/integration logic changed.
- **Prove or kill in Tier 0:** Confirm within the first 5–8 minutes whether an unguarded sibling path exists and is attacker-reachable; if the guard is centralized in a shared base layer, settle as `falsified` immediately and pivot.
