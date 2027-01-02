---
name: differential-auth
description: Differential authorization harness runbook for IDOR, BOLA, empty-account, analytics event, cart, order, and list endpoint tips using semantic comparison and safe synthetic data.
---

# Differential authorization testing

Use when a tip claims one identity can read or list data belonging to another identity, or an empty account receives records it cannot own.

Scope and safety first:
- Confirm fresh authorized scope and an owner-approved active-testing grant covering every host/path/method used; fail closed if scope or grant is missing, stale, paused, or non-paying.
- Default to read-only. Mutating methods require explicit grant/scope permission plus `read_only=false` and a reversible tester-owned cleanup plan.
- Use only synthetic objects and owned test accounts. Never enumerate real or sequential IDs; generate bounded variants from the endpoint schema/template.
- Store only identity labels and redacted session references. Never persist raw cookies, bearer tokens, authorization headers, or third-party record bodies.
- Stop at the first proof of third-party data and record `data_minimization.third_party_encountered=true`.

Model:
1. Identities: owner, non-owner, anonymous, empty account. Record labels only and whether anonymous is allowed and whether the object is expected to be public.
2. Baselines: capture compact semantic fingerprints (not raw bodies) for owner, non-owner, anonymous, and empty-account list responses.
3. Variants: object ID swap, missing ID, empty filter, malformed ID, duplicate parameter, array-like value, nested JSON ID, and path-vs-body ID. Generate these mechanically from the template/schema, not copied payload lists.

Comparison and promotion:
- Compare status, record count, owner markers, sensitive field names, error class, pagination totals, and response-size bucket.
- Status code alone never promotes a finding.
- Promote to a candidate only when a non-owner or anonymous identity receives owner-only semantic fields, or the empty account receives records it cannot own, and public/shared/guest/capability-link/sample-record explanations are explicitly ruled out.
- Record fields gained/lost, record-count delta, owner-marker result, and error class in the semantic diff.
- Record a promotion decision: `note`, `half-finding`, `reportable`, `downgraded`, or `killed_false_positive` with reason.

Evidence packet additions:
- Authorization basis: program, scope asset, active grant reference, test account labels.
- Identity matrix, semantic diff, public/shared explanation ruled out, state change/cleanup result, data minimization, duplicate search, and promotion decision.

Stop / abort conditions:
- Scope or grant missing/stale/ambiguous; real third-party data appears; endpoint requires destructive mutation; sustained rate-limit/5xx pressure; cleanup impossible.
