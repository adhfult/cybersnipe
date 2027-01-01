---
name: credential-validation
description: Safe validation of discovered secrets with minimal read-only checks and strict redaction.
---

# Secret validation

Scope and safety first:
- Only validate secrets found in authorized assets within the program scope.
- Never paste, commit, or store full secrets in notes, memory, chat, or reports. Store only a redacted fingerprint (prefix/last 4, hash, location).
- Use the least invasive read-only check available (provider identity/whoami/read-only metadata) and stop as soon as liveness is confirmed.
- Do not spend funds, modify cloud resources, create persistence, or access unrelated data. If a key grants sensitive access, stop and notify the program privately per policy.

Checklist:
1. Classify the candidate: API key, cloud access key, OAuth token, JWT, private key, webhook URL, database DSN, or signing secret.
2. Record provenance: URL/repository/file, commit or response, discovery timestamp, and scope reference.
3. Validate minimally and read-only using the documented provider endpoint or a harmless request; avoid destructive methods and expensive quotas.
4. Determine actual privilege and reachable resources only as far as needed for impact; do not enumerate unrelated tenants or data.
5. Check whether the secret is already revoked, test-only, or publicly documented; avoid false positives.
6. Record remediation guidance: rotate/revoke, audit access, and remove from source history.

Evidence expectations:
- Redacted secret identifier (e.g., first 4 + last 4 or SHA-256 fingerprint), never the full value.
- Provider response proving liveness/privilege with sensitive fields stripped.
- Discovery location, timestamp, exact method used, and scope reference.
- Impact statement and recommended rotation; coordinate disclosure through the program's private channel.
