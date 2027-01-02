# Bug Bounty Research Playbook

This playbook combines the workspace's **7-rule reporting & evidence gate** with core methodology distilled from [bug-bounties.as93.net/learn/](https://bug-bounties.as93.net/learn/).

> Safety reminder: active testing still requires a fresh `<=24h` `scope.json` with an active-testing grant (a revoked/invalid blanket file fails closed). Passive OSINT signals and notes never override fail-closed scope, cash-eligibility, or per-report owner approval gates.

---

## 1. The 7-Rule Reporting & Evidence Gate

Ask and answer all 7 before promoting any candidate to a report. If every answer is **no**, do **not** report it — keep it in `checklist.json` as durable evidence for later.

1. **Real person harmed (proven):** Account/session/private data theft, acting as another user, or deleting their data. Only counts with captured proof — `"an attacker could"` is not proof.
2. **Platform harmed or misused (proven):** Reading non-public data, reaching internal systems/files, executing unauthorized privileged actions, or crash/DoS (when in scope).
3. **Leaked credentials:** Confirm the credential is *not* meant to be shipped to public visitors, and **demonstrate what restricted data or action it actually unlocked** — existence alone is not reportable.
4. **Notes, never deleted:** If a clue only teaches you about the target or helps another test later, save it as `status: "note"` in `checklist.json`. Never submit it alone; never delete it.
5. **Finish the chain first:** If a weakness only matters when combined with another, save it as `status: "half_finding"` with `chain_refs`. Report only after the full chain works end to end.
6. **Downgrade, do not drop:** Real, proven small impact belongs in a report at its honest small level (Low/Medium), not dropped as noise and not inflated.
7. **Rejection != surface finished:** Failing this gate today never closes the attack surface; use the preserved note/half-finding as the opening move for a new angle.

---

## 2. Passive OSINT Classification (Note vs. Reportable)

| Source / Signal | Workspace Status | How to Use Safely |
|---|---|---|
| `wayback` / Internet Archive | Built in ([wayback.py](../src/bounty_hunter/intel/wayback.py)) | Passive endpoint/historical-route discovery (`note` until proven) |
| `crt.sh` CT logs | Built in ([crtsh.py](../src/bounty_hunter/intel/crtsh.py)) | Subdomain discovery — re-check against `scope.json` before any probe |
| `shodan` / `urlscan` / `virustotal` | Optional BYOK ([optional_enrichers.py](../src/bounty_hunter/intel/optional_enrichers.py)) | Passive asset/service context (`note` only) |
| RFC 9116 `security.txt` | Built in ([protocol_scanner.py](../src/bounty_hunter/discovery/protocol_scanner.py), `protocol_scan`) | Scope/grant-gated deterministic probe of `/.well-known/security.txt` and `/security.txt`; summarizes contact schemes, expiry, canonical/policy flags, and languages without raw contacts (never replaces fresh `scope.json`) |
| OpenAPI/Swagger, GraphQL introspection, OIDC/OAuth metadata, security headers/cookies | Built in ([protocol_scanner.py](../src/bounty_hunter/discovery/protocol_scanner.py), `protocol_scan`) | Scope/grant-gated deterministic exposure probes through the grant loopback proxy and safe-harbor headers; GraphQL POST only when scope explicitly permits it. Exposure alone is a note until real impact is proven |
| SSL Labs / Sucuri / DomainTools | External lookup only | Fingerprinting / WHOIS context (`note` only — never report grades/headers alone) |
| Hudson Rock | External lookup only | Informational breach-exposure context only — **never** access, test, or reuse stolen third-party credentials |

---

## 3. High-Yield Bug Classes & Verification Checklist

Prioritize vulnerabilities where automated scanners are blind and real Rule 1/2 impact is clear:

- **IDOR / Broken Access Control (REST & GraphQL):** Check object ownership, tenant boundaries, batch/mutation endpoints, and mass assignment across distinct synthetic test accounts. Prove cross-user read/write/delete — not just a guessable ID format.
- **Authentication, Session & OAuth:** Look for password-reset poisoning, weak/missing `state` or `redirect_uri` validation, token fixation, 2FA/step-up bypass, and session invalidation gaps.
- **XSS Beyond `alert(1)`:** Focus on DOM XSS, mutation XSS (mXSS), sandbox escapes, and postMessage origins; prove concrete session/action impact (not self-XSS or harmless reflection).
- **SSRF Escalation:** Move past blind callbacks to prove internal reachability, protocol confusion, redirect-filter bypass, or cloud/service metadata access (within safe-harbor limits).
- **Race Conditions, TOCTOU & Business Logic:** Test state transitions, single-use tokens, quotas/coupons, approval workflows, and refund/transfer invariants with concurrent or out-of-order requests.
- **AI / LLM Features:** Prompt injection alone is *not* a bug. Report only when chained to real Rule 1/2 impact (unauthorized tool execution, cross-tenant retrieval, SSRF, or sensitive data exfiltration).
- **Supply Chain (OWASP Top 10 2025 #3):** Separate **CI/CD pipeline / dependency confusion / build-injection flaws** from app-logic scope rows; verify the program explicitly pays for supply-chain issues (see SLSA screen).
- **Misconfigurations:** Only report exposed admin panels, storage buckets, or verbose internals when unauthorized access or sensitive data exposure is actually demonstrated.

---

## 4. Severity & Reporting Discipline

- Score honestly using the target platform's taxonomy (**CVSS** on HackerOne/Intigriti/Huntr, **VRT** on Bugcrowd, **tier** on Immunefi).
- Always pair every claim with reproducible steps and non-empty `evidence/` artifacts.
- Document duplicate-search queries across platform disclosed feeds, GHSA, and OSV.dev before advancing.
- If impact is verified but lower than expected, **downgrade** rather than inflating or dropping (Rule 6).
- On rejection or duplicate closure, record the lesson and any adjacent unprobed angle in `checklist.json` (Rule 7).
