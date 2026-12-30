# CyberSnipe threat model

## Scope and assumptions

The primary safety property is that a bounty report remains under human
control. A model response, a payment claim, a green dashboard or a database
row alone cannot establish current permission. The operator confirms the
program rules and the exact material to disclose. Reports require independent
review and a fresh owner decision. Public submission must stay manual.

The supported administrative setting is a private, single-user workstation.
Trust the host OS, clock, operator, installed executable, protected workspace
directory and separately distributed review keys. Treat third-party text,
generated claims, file contents, remote model services and exported artifacts
as untrusted. The standalone maintenance wheel and the local dashboard do not
run agents. The full desktop beta packages the full application and its CLI,
where agents and external adapters can run under the controls below. It ships
no credentials, live targets or external tools; Linux x64 and macOS Intel/Apple
Silicon builds also bundle the pinned Lightpanda 1.0.11 browser runtime
(AGPL-3.0), while Windows x64 and ARM64 builds bundle Chromium Headless Shell
159.0.8154.112 (Chrome for Testing; Windows ARM64 uses the x64 build via
Windows emulation). Full Chromium/Edge and other external browser binaries
remain operator-supplied and are isolated separately.

## Data flow and boundaries

1. The full application reads local policy and stores case state, evidence
   references, program metadata and owner decisions. External data may be
   stale or misleading. Reviewers must check authorization independently.
   The desktop beta bundles the runtime and application code, the pinned
   Lightpanda 1.0.11 browser runtime on Linux x64 and macOS Intel/Apple Silicon
   (AGPL-3.0), and Chromium Headless Shell 159.0.8154.112 on Windows x64 and
   ARM64 (Chrome for Testing; Windows ARM64 uses the x64 build via Windows
   emulation). It does not bundle credentials, full Chromium/Edge or other
   external browser binaries, sandboxes or external tools; sync, intel and
   model calls require operator-supplied network access and credentials.
2. The approval store checks the case, finding, current program, scope and
   decision, recipient and approved material digest under a SQLite write lock. A terminal owner decision cannot be
   consumed again through this API. The operator remains responsible for
   verifying the final report text, recipients and attachments.
3. The maintenance process reads selected workspace files and SQLite
   aggregates. Explicit local commands write private diagnostic history,
   checkpoints, schedules or backups. Keep backups outside the checkout.
4. A password-protected loopback page renders a restricted view. Aggregate
   JSON omits policy flags, audit digests, case data, credentials and billing.
   The CLI has broader local access than the browser.
5. The reviewer verifies a wheel against a signature and an independently
   obtained public key. Test keys prove only that the verification path works.

## Risks and verification

| Risk | Safeguard and evidence | Residual responsibility |
|---|---|---|
| Revoked permission, changed scope or stale program record | Transactional checks require current matching hashes, open status, verified cash eligibility and a timezone-aware verification time within 24 hours. See test_approval_policy.py. | A local timestamp cannot confirm the current external policy. Check the source independently and follow shorter limits. |
| Approval replay or concurrent use | The store checks revocation, expiry, binding and consumption in one transaction. Tests exercise concurrent consumers. | Current snapshots quarantine restored data and retire unused approvals. Arbitrary disk rollbacks still require an external checkpoint. |
| Untrusted model output or accidental disclosure | Keep scheduling paused and dispatch disabled. Keep approval decisions outside model control. | Review the exact text and evidence. Approved files are hashed at review and checked again locally. A separate manual upload could still differ. Review provider data retention before disclosing confidential material. The desktop beta packages model accounts and harness configuration but ships no credentials or live targets. |
| Misleading or modified local records | Private chained snapshots cover approval rows, associated program and case scope fields, local config files and saved plan choices. Test truncation, edits and rollback against an external head. | Snapshot intervals leave gaps. Local administrators can rewrite the workspace. Keep a separate protected copy of each accepted head. |
| Browser or credential disclosure | Local binding, host checks, authentication, no write routes, restrictive content policy and optional Linux Secret Service. See test_local_admin.py and test_assurance.py. | HTTP Basic is unencrypted. No forwarding, shared hosts or public access. Revoke credentials with the local CLI and stop any legacy listeners. |
| Lost data or compromised backup | Verify snapshots and exercise recovery in temporary storage. | Authenticated manifests bind new backups to the workspace identity. Protect that identity separately. A compromised account can forge receipts. Protect, encrypt and expire backup copies according to retention policy. |
| Altered release | Pinned dependencies, reviewed source hashes, reproducible builds, separate signature namespaces and verified installation. | Independently verify publisher identity and expected version. A colocated key cannot establish provenance. |

## Stop conditions

Stop work on an unclear scope, a failed review, a changed checkpoint that
cannot be explained, suspected credential exposure or an unexpected report
recipient. Preserve private evidence, stop relevant local services, invalidate
affected approvals and rotate affected credentials through their issuer.
Record incident ownership, containment and the evidence used to authorize
resumption. Never rely on a passing maintenance check as clearance.
