# Model-Family Optimization: DeepSeek

- **Batch reads, minimize round trips:** Read exact line ranges (`start_line`/`end_line`) or run targeted `ripgrep` / `ast-grep` queries instead of dumping whole files or repeating exploratory shell calls.
- **State hypothesis first:** Before every probe or test command, write a one-line `IF / THEN / FALSE IF` statement so dead ends settle immediately.
- **Keep tool arguments minimal and deterministic:** Avoid chaining noisy bash pipelines; prefer structured JSON outputs from SDK tools.
- **Pivot fast:** If two attempts along a code path confirm a guard or hit an environment block, mark the hypothesis `falsified` or `blocked_permanent` in `checklist.json` immediately and move to the next branch.
- **Strict JSON output:** When a stage requests JSON, output a single valid JSON object with no surrounding prose.
