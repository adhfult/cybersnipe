# A case dir can kill the researcher before its first tool call

Symptom that cost three cards (hyatt: `t_45895a3d` runs 1568/1569, `t_6f9bf3c6` runs 1594/1595):

```
File "/var/lib/hermes/bounty-workspace/cases/<case>/inspect.py", line 5
IndexError: list index out of range
  imported via dataclasses -> import inspect  (in the agent's own python)
```

The researcher's cwd is on `sys.path`. Any `.py` in the case dir whose name matches a stdlib
module (`inspect`, `types`, `json`, `hashlib`, `logging`, `queue`, `copy`, `select`, `string`,
`token`, `dataclasses`) shadows it. The worker then dies **during startup**, so it cannot execute
the card's own cleanup step — the card's STEP 0 is unenforceable against this failure.

## Rules

1. On a research card that crashed at interpreter startup (status `crashed`, run count ≥ 1, zero
   ledger rows), do **not** re-card into the same `workspace_path`. Name a fresh dir
   (`research-<program>-b`). Reuse reproduces the crash: `t_6f9bf3c6` proved it.
2. Tell the researcher to prefix its scripts (`hx_probe.py`) and never create stdlib-named files.
3. Distinguish this from a broken profile: check a sibling lane. If other research cards on the
   same profile completed with real request ledgers (flickr, 47 rows), the profile is fine and
   the dir is the defect.
4. Heredocs and `python3 -c` are blocked in single-query mode for both profiles — cards must say
   "write a file, run it by name", and the grant check must be run from a `.py` file (see
   `scripts/` not being mounted: it raises `ModuleNotFoundError`, which is UNRUNNABLE, not False).
