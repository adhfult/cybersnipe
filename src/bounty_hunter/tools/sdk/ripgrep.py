"""RipgrepSDK: bounded rg --json search with pure-Python recursive fallback."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Optional

from bounty_hunter.tools.sdk.base import (
    BaseToolSDK,
    ToolFinding,
    ToolResult,
    redact_secrets,
    run_bounded_subprocess,
)

_SKIP_DIRS = frozenset({".git", "node_modules", "vendor", "dist", "build", "__pycache__", ".venv"})
_MAX_FALLBACK_FILE_BYTES = 1_500_000


class RipgrepSDK(BaseToolSDK):
    """Fast code & sibling-caller search via ``rg --json`` or pure-Python fallback."""

    tool_name = "ripgrep"
    binary_names = ("rg",)
    expected_version_substring = "ripgrep"

    def search(
        self,
        root: Path,
        pattern: str,
        *,
        max_matches: int = 100,
        max_filesize: str = "1M",
        fixed_strings: bool = False,
        use_fallback: bool = True,
        strict: bool = False,
    ) -> ToolResult:
        root_path = Path(root)
        binary = self.resolve_binary()
        if binary:
            cmd = [
                binary,
                "--json",
                "--max-count",
                "10",
                "--max-filesize",
                max_filesize,
            ]
            if fixed_strings:
                cmd.append("--fixed-strings")
            cmd.extend(["--", pattern, str(root_path)])
            rc, stdout, stderr, truncated = run_bounded_subprocess(
                cmd,
                timeout=self.timeout,
                max_output_bytes=self.max_output_bytes,
                runner=self.runner,
            )
            if rc in (0, 1):
                findings: list[ToolFinding] = []
                for line in stdout.splitlines():
                    if not line.startswith("{"):
                        continue
                    try:
                        evt = json.loads(line)
                    except ValueError:
                        continue
                    if evt.get("type") != "match":
                        continue
                    data = evt.get("data") or {}
                    fpath = str(((data.get("path") or {}).get("text")) or "")
                    rel = (
                        str(Path(fpath).relative_to(root_path))
                        if fpath.startswith(str(root_path))
                        else fpath
                    )
                    line_no = int(data.get("line_number") or 0)
                    snippet = redact_secrets(str(((data.get("lines") or {}).get("text")) or "").strip()[:200])
                    findings.append(
                        ToolFinding(
                            tool=self.tool_name,
                            rule_id="rg-match",
                            severity="info",
                            file=rel,
                            line=line_no,
                            message=f"match for {pattern!r}",
                            snippet=snippet,
                        )
                    )
                    if len(findings) >= max_matches:
                        break
                return ToolResult(
                    tool=self.tool_name,
                    ok=True,
                    exit_code=rc,
                    findings=tuple(findings),
                    raw_output=redact_secrets(stdout),
                    truncated=truncated,
                    used_fallback=False,
                )
            if not use_fallback:
                return ToolResult(tool=self.tool_name, ok=False, exit_code=rc, error=stderr.strip())

        if not use_fallback:
            return self._unavailable_result(strict=strict)

        rx = re.compile(re.escape(pattern) if fixed_strings else pattern)
        findings = []
        for base, dirs, files in os.walk(root_path):
            dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
            for fname in sorted(files):
                fpath = Path(base) / fname
                try:
                    if fpath.stat().st_size > _MAX_FALLBACK_FILE_BYTES:
                        continue
                    text = fpath.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                for idx, line_txt in enumerate(text.splitlines(), 1):
                    if rx.search(line_txt):
                        findings.append(
                            ToolFinding(
                                tool=self.tool_name,
                                rule_id="rg-fallback-match",
                                severity="info",
                                file=str(fpath.relative_to(root_path)),
                                line=idx,
                                message=f"match for {pattern!r}",
                                snippet=redact_secrets(line_txt.strip()[:200]),
                            )
                        )
                        if len(findings) >= max_matches:
                            return ToolResult(
                                tool=self.tool_name,
                                ok=True,
                                exit_code=0,
                                findings=tuple(findings),
                                used_fallback=True,
                            )
        return ToolResult(
            tool=self.tool_name,
            ok=True,
            exit_code=0,
            findings=tuple(findings),
            used_fallback=True,
        )

    def find_sibling_callers(self, root: Path, symbol: str, *, max_matches: int = 30) -> list[ToolFinding]:
        """Locate call sites referencing *symbol* across *root*."""
        clean = str(symbol or "").strip()
        if not clean:
            return []
        res = self.search(root, rf"\b{re.escape(clean)}\s*\(", max_matches=max_matches)
        return list(res.findings)
