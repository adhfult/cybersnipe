"""SemgrepSDK: offline Semgrep wrapper with --metrics=off and --json."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

from bounty_hunter.tools.sdk.base import (
    BaseToolSDK,
    ToolFinding,
    ToolResult,
    redact_secrets,
    run_bounded_subprocess,
)


class SemgrepSDK(BaseToolSDK):
    """Typed wrapper around ``semgrep --metrics=off --json``."""

    tool_name = "semgrep"
    binary_names = ("semgrep",)
    expected_version_substring = ""

    def scan(
        self,
        root: Path,
        *,
        config: str = "auto",
        strict: bool = False,
    ) -> ToolResult:
        binary = self.resolve_binary()
        if not binary:
            return self._unavailable_result(strict=strict)

        cmd = [binary, "--metrics=off", "--json", "--config", config, str(root)]
        rc, stdout, stderr, truncated = run_bounded_subprocess(
            cmd,
            timeout=self.timeout,
            max_output_bytes=self.max_output_bytes,
            runner=self.runner,
        )
        findings: list[ToolFinding] = []
        try:
            payload = json.loads(stdout or "{}")
        except ValueError:
            payload = {}
        root_str = str(Path(root))
        for item in payload.get("results") or ():
            if not isinstance(item, dict):
                continue
            extra = item.get("extra") or {}
            path = str(item.get("path") or "")
            rel = str(Path(path).relative_to(root)) if path.startswith(root_str) else path
            start = item.get("start") or {}
            sev = str(extra.get("severity") or "medium").lower()
            meta = extra.get("metadata") or {}
            cwe_val = meta.get("cwe")
            cwe = cwe_val[0] if isinstance(cwe_val, list) and cwe_val else str(cwe_val or "")
            findings.append(
                ToolFinding(
                    tool=self.tool_name,
                    rule_id=str(item.get("check_id") or "semgrep"),
                    severity="high" if sev == "error" else ("medium" if sev == "warning" else sev),
                    file=rel,
                    line=int(start.get("line") or 0),
                    message=str(extra.get("message") or ""),
                    snippet=redact_secrets(str(extra.get("lines") or "")[:200]),
                    cwe=str(cwe),
                )
            )
        return ToolResult(
            tool=self.tool_name,
            ok=rc in (0, 1),
            exit_code=rc,
            findings=tuple(findings),
            raw_output=redact_secrets(stdout),
            truncated=truncated,
            error=stderr.strip() if rc not in (0, 1) else "",
        )
