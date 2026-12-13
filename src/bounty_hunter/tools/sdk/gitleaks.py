"""Wrapper for gitleaks and trufflehog scanners with mandatory redaction."""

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
_FALLBACK_SECRET_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("github-token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("gitlab-pat", re.compile(r"\bglpat-[A-Za-z0-9\-_]{16,}\b")),
    ("aws-access-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("openai-or-sk-key", re.compile(r"\bsk-[A-Za-z0-9\-_]{20,}\b")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z\-_]{30,}\b")),
    ("slack-token", re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b")),
    ("private-key-block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
)


class SecretScanSDK(BaseToolSDK):
    """Secret scanner over ``gitleaks`` / ``trufflehog`` / redacted Python fallback."""

    tool_name = "secret-scan"
    binary_names = ("gitleaks", "trufflehog")
    expected_version_substring = ""

    def scan(
        self,
        root: Path,
        *,
        use_fallback: bool = True,
        strict: bool = False,
    ) -> ToolResult:
        root_path = Path(root)
        binary = self.resolve_binary()
        if binary:
            bname = Path(binary).name.lower()
            if "trufflehog" in bname:
                cmd = [binary, "filesystem", str(root_path), "--json", "--no-update"]
            else:
                cmd = [
                    binary,
                    "detect",
                    "--source",
                    str(root_path),
                    "--report-format",
                    "json",
                    "--report-path",
                    "-",
                    "--no-git",
                    "--redact",
                ]
            rc, stdout, stderr, truncated = run_bounded_subprocess(
                cmd,
                timeout=self.timeout,
                max_output_bytes=self.max_output_bytes,
                runner=self.runner,
            )
            findings = self._parse_cli_output(bname, stdout, root_path)
            return ToolResult(
                tool=self.tool_name,
                ok=rc in (0, 1),
                exit_code=rc,
                findings=tuple(findings),
                raw_output=redact_secrets(stdout),
                truncated=truncated,
                used_fallback=False,
                error=redact_secrets(stderr.strip()) if rc not in (0, 1) else "",
            )

        if not use_fallback:
            return self._unavailable_result(strict=strict)

        findings = []
        for base, dirs, files in os.walk(root_path):
            dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
            for fname in sorted(files):
                fpath = Path(base) / fname
                try:
                    if fpath.stat().st_size > 1_000_000:
                        continue
                    text = fpath.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                for line_no, line in enumerate(text.splitlines(), 1):
                    for rule_id, rx in _FALLBACK_SECRET_RULES:
                        if rx.search(line):
                            findings.append(
                                ToolFinding(
                                    tool=self.tool_name,
                                    rule_id=rule_id,
                                    severity="high",
                                    file=str(fpath.relative_to(root_path)),
                                    line=line_no,
                                    message=f"potential hardcoded secret ({rule_id})",
                                    snippet=redact_secrets(line.strip()[:200]),
                                    cwe="CWE-798",
                                )
                            )
                            break
        return ToolResult(
            tool=self.tool_name,
            ok=True,
            exit_code=0,
            findings=tuple(findings),
            raw_output=redact_secrets("\n".join(f"{f.file}:{f.line}:{f.rule_id}" for f in findings)),
            used_fallback=True,
        )

    def _parse_cli_output(self, binary_name: str, stdout: str, root: Path) -> list[ToolFinding]:
        findings: list[ToolFinding] = []
        if "trufflehog" in binary_name:
            for line in stdout.splitlines():
                line = line.strip()
                if not line.startswith("{"):
                    continue
                try:
                    obj = json.loads(line)
                except ValueError:
                    continue
                meta = ((obj.get("SourceMetadata") or {}).get("Data") or {}).get("Filesystem") or {}
                fpath = str(meta.get("file") or "")
                rel = str(Path(fpath).relative_to(root)) if fpath.startswith(str(root)) else fpath
                findings.append(
                    ToolFinding(
                        tool=self.tool_name,
                        rule_id=str(obj.get("DetectorName") or "trufflehog"),
                        severity="high",
                        file=rel,
                        line=int(meta.get("line") or 0),
                        message=f"secret detected by {obj.get('DetectorName')}",
                        snippet=redact_secrets(str(obj.get("Raw") or "")[:120]),
                        cwe="CWE-798",
                    )
                )
            return findings

        try:
            rows = json.loads(stdout or "[]")
        except ValueError:
            rows = []
        if not isinstance(rows, list):
            return []
        for item in rows:
            if not isinstance(item, dict):
                continue
            fpath = str(item.get("File") or "")
            rel = str(Path(fpath).relative_to(root)) if fpath.startswith(str(root)) else fpath
            findings.append(
                ToolFinding(
                    tool=self.tool_name,
                    rule_id=str(item.get("RuleID") or "gitleaks"),
                    severity="high",
                    file=rel,
                    line=int(item.get("StartLine") or 0),
                    message=redact_secrets(str(item.get("Description") or "secret detected")),
                    snippet=redact_secrets(str(item.get("Match") or "")[:120]),
                    cwe="CWE-798",
                )
            )
        return findings
