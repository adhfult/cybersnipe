# Continuation runs and pre-weeding source leads

## 1. A CONTINUATION block can be stale — check the source card's final verdict first

Continuation blocks are generated from the previous run's artifacts (`poc/out/*.json`, `poc/run_*.py`), not from its verdict. A lead whose mechanism was reproduced and then **rejected on impact** can still appear in the block as "traced so far / why it is still open".

Do this before treating the block as open work:

1. `kanban_show(task_id=<previous research card>)` and read its comment thread and run metadata.
2. If the lead was rejected, do **not** re-run it. Re-select the same program but narrow to the residual the researcher itself listed as an untested lead (usually in `metadata.untested_leads` or "Best untested leads").
3. Paste the CONTINUATION block verbatim into the new card anyway, then state explicitly which parts are already closed and why — otherwise the next researcher re-derives them.

If every lead is genuinely settled and the code pin is unchanged, the body permits selecting a new program; say so in `handoff.json.reason` with the evidence (card id + verdict), rather than silently ignoring the block.

## 2. Pre-weed source leads cheaply: sample the pinned tree from the scout tick

The scout proxy reaches `api.github.com` and `raw.githubusercontent.com`. Useful probe, ~20 requests, 2 minutes:

```
python3 fetch.py "https://api.github.com/repos/<owner>/<repo>/git/trees/<commit_sha>?recursive=1" --save tree.json
python3 fetch.py "https://raw.githubusercontent.com/<owner>/<repo>/<commit_sha>/<path>" --save pin/<flat-name>
```

Then grep the fetched files locally with `search_files` (never `python3 -c`; it and heredocs are blocked in single-command mode — put code in a named `.py` file).

Why it pays: a card that says "I sampled 15 of 3,296 blobs; the only `window.open` is behind `browser.isElectron()`; enumerate the rest" saves the researcher a blind start and converts a vague lead into a decidable one. **Label the sample as a sample** — never let it read as an enumeration, and never let it substitute for the researcher's own verification.

Note the asymmetry: `api.github.com/repos/*` can return 403 `denied by scope proxy: active HTTP testing is not authorized` in the **researcher** sandbox while the **scout** sandbox gets 200 for the same host. So tree/release enumeration done at scout time is durable value the researcher may not be able to redo — record the statuses and SHAs you saw.

## 3. Report the grant wall, do not route around it

From a scout case dir the grant check is unrunnable: no `scripts/` directory, `active_testing_grant` import raises `ModuleNotFoundError`, and `state/active-testing/AUTHORIZATION.json` is not mounted (`/var` does not exist in the sandbox). Run it anyway and quote the failure — that is the evidence. A program that additionally requires a researcher-identifying header (e.g. 8x8's `X-HackerOne: [H1 username]` on every request) is source-only regardless: sending without it forfeits the bounty and inventing an identity is fabrication. Omit `in_scope_assets`, set `active_testing_evidence: null`, and say why in `scope.json.reason`.
