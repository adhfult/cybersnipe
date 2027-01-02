---
id: web-api-business-logic
name: API and business-logic workflow check
category: Web/API,Web/Logic
description: Evaluate multi-step workflows, mass assignment, and state transitions with bounded test data.
---

Goal: find broken state or authorization assumptions across multi-step API workflows using controlled resources.

Constraints:
- Use owned resources and bounded requests; avoid race conditions that can corrupt shared state unless approved.
- Do not perform destructive actions; prefer dry-run or reversible checks.
- Every state change must have an explicit before/after capture and cleanup.
- Respect scope exclusions and method allowances.

Procedure:
1. Enumerate workflow steps, resource ownership, and approval or confirmation gates.
2. Check whether fields accepted by create/update endpoints are limited to safe user-editable fields.
3. Compare state before and after with echo-only responses separated from persisted changes.
4. Test step skipping or replay using only resources you created; verify whether the workflow re-validates preconditions.
5. Record evidence, cleanup, and any limitation that prevents promotion to a finding.
