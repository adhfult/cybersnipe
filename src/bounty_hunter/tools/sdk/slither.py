"""SlitherSDK: offline Solidity static analyzer wrapper."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

from bounty_hunter.tools.sdk.base import (
    BaseToolSDK,
    ToolFinding,
    ToolResult,
    run_bounded_subprocess,
)

_SOL_FALLBACK_PATTERNS: tuple[tuple[str, str, str, re.Pattern[str]], ...] = (
    (
        "reentrancy-eth",
        "high",
        "CWE-841",
        re.compile(r"\.call\s*\{[^}]*value\s*:[^}]*\}[\s\S]{0,220}?(?:balances|owed|deposits)\[[^\]]+\]\s*(?:=|[-+]=)"),
    ),
    ("tx-origin", "medium", "CWE-477", re.compile(r"\btx\.origin\b")),
    ("controlled-delegatecall", "high", "CWE-829", re.compile(r"\.delegatecall\(")),
)


class SlitherSDK(BaseToolSDK):
    """Typed wrapper around ``slither <target> --json -``."""

    tool_name = "slither"
    binary_names = ("slither",)
    expected_version_substring = ""

    def analyze(
        self,
        target: Path,
        *,
        enable_fallback: bool = True,
        strict: bool = False,
    ) -> ToolResult:
        root_path = Path(target)
        binary = self.resolve_binary()
        if binary:
            cmd = [binary, str(root_path), "--json", "-"]
            rc, stdout, stderr, truncated = run_bounded_subprocess(
                cmd,
                timeout=self.timeout,
                max_output_bytes=self.max_output_bytes,
                runner=self.runner,
            )
            findings: list[ToolFinding] = []
            try:
                data = json.loads(stdout or "{}")
            except ValueError:
                data = {}
            detectors = ((data.get("results") or {}).get("detectors")) or ()
            for det in detectors:
                if not isinstance(det, dict):
                    continue
                elems = det.get("elements") or ()
                src = (elems[0].get("source_mapping") or {}) if elems and isinstance(elems[0], dict) else {}
                lines = src.get("lines") or ()
                findings.append(
                    ToolFinding(
                        tool=self.tool_name,
                        rule_id=str(det.get("check") or "slither"),
                        severity=str(det.get("impact") or "medium").lower(),
                        file=str(src.get("filename_relative") or src.get("filename_short") or ""),
                        line=int(lines[0]) if lines else 0,
                        message=str(det.get("description") or "").strip()[:300],
                    )
                )
            return ToolResult(
                tool=self.tool_name,
                ok=rc in (0, 255) or bool(detectors),
                exit_code=rc,
                findings=tuple(findings),
                raw_output=stdout,
                truncated=truncated,
                error=stderr.strip() if rc not in (0, 255) and not detectors else "",
            )

        if not enable_fallback:
            return self._unavailable_result(strict=strict)

        findings = []
        for base, dirs, files in os.walk(root_path):
            dirs[:] = sorted(d for d in dirs if d not in {".git", "node_modules", "lib"})
            for fname in sorted(files):
                if not fname.endswith(".sol"):
                    continue
                fpath = Path(base) / fname
                try:
                    text = fpath.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                for rule_id, sev, cwe, rx in _SOL_FALLBACK_PATTERNS:
                    for m in rx.finditer(text):
                        findings.append(
                            ToolFinding(
                                tool=self.tool_name,
                                rule_id=rule_id,
                                severity=sev,
                                file=str(fpath.relative_to(root_path)),
                                line=text.count("\n", 0, m.start()) + 1,
                                message=f"Solidity static pattern {rule_id}",
                                snippet=" ".join(m.group(0).split())[:200],
                                cwe=cwe,
                            )
                        )
        return ToolResult(
            tool=self.tool_name,
            ok=True,
            exit_code=0,
            findings=tuple(findings),
            used_fallback=True,
        )
