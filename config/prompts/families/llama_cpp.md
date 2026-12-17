# Model-Family Optimization: Local llama.cpp (`llama-server`)

- **Guard context budget:** Keep working context compact — inspect targeted functions and diffs (50–150 lines) rather than loading full files or long command logs.
- **Structured, concise answers:** Always return strictly valid JSON when requested; avoid long preambles so generation stays fast and deterministic.
- **Verify mechanically, never guess:** Run the smallest local check (`rg`, `pytest`, `forge test`, or parser fixture) to confirm reachability before claiming a lead is viable.
- **Escalate cleanly:** If a candidate requires tracing more than 4 files across subsystems or synthesizing a subtle bypass, record your exact `file:line` findings in `checklist.json` and trigger escalation cleanly instead of looping.
