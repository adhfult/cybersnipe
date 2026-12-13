"""FfufSDK: active-grant-only bounded low-RPS GET/HEAD discovery within granted prefix."""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Sequence

from bounty_hunter.tools.sdk.base import (
    ActiveGrantConfig,
    BaseToolSDK,
    ToolFinding,
    ToolResult,
    ToolSafetyError,
    run_bounded_subprocess,
)

_ALLOWED_METHODS = frozenset({"GET", "HEAD"})
_FORBIDDEN_FFUF_FLAGS = (
    "x",
    "d",
    "data",
    "recursion",
    "u",
    "w",
    "rate",
    "t",
    "H",
    "input-cmd",
    "request",
    "request-proto",
    "raw",
)


class FfufSDK(BaseToolSDK):
    """Bounded low-RPS ``ffuf`` wrapper restricted to read-only GET/HEAD inside granted prefixes."""

    tool_name = "ffuf"
    binary_names = ("ffuf",)
    expected_version_substring = ""

    def fuzz(
        self,
        url_template: str,
        *,
        wordlist: Path | Sequence[str],
        grant: ActiveGrantConfig,
        method: str = "GET",
        extra_args: Sequence[str] = (),
        strict: bool = False,
    ) -> ToolResult:
        clean_method = method.strip().upper()
        if clean_method not in _ALLOWED_METHODS:
            raise ToolSafetyError(f"FfufSDK only permits read-only GET/HEAD, got {clean_method!r}")
        check_url = url_template.replace("FUZZ", "probe")
        cfg = self._require_grant(grant, [check_url])
        self._reject_forbidden_flags(extra_args, _FORBIDDEN_FFUF_FLAGS)

        if isinstance(wordlist, (list, tuple)):
            raise ToolSafetyError("FfufSDK requires a concrete wordlist file path on disk")
        wl_path = Path(wordlist)
        if not wl_path.exists():
            raise ToolSafetyError(f"wordlist does not exist: {wl_path}")

        binary = self.resolve_binary()
        if not binary:
            return self._unavailable_result(strict=strict)

        rps = max(1, math.floor(cfg.max_rps))
        cmd = [
            binary,
            "-u",
            url_template,
            "-w",
            str(wl_path),
            "-X",
            clean_method,
            "-x",
            cfg.proxy_url,
            "-rate",
            str(rps),
            "-t",
            "2",
            "-of",
            "json",
            "-o",
            "-",
            "-s",
        ]
        for k, v in cfg.safe_harbor_headers.items():
            cmd.extend(["-H", f"{k}: {v}"])
        cmd.extend(str(a) for a in extra_args)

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
        for row in data.get("results") or ():
            if not isinstance(row, dict):
                continue
            findings.append(
                ToolFinding(
                    tool=self.tool_name,
                    rule_id="ffuf-hit",
                    severity="info",
                    url=str(row.get("url") or ""),
                    message=f"status={row.get('status')} length={row.get('length')}",
                    metadata={"status": row.get("status"), "length": row.get("length")},
                )
            )
        return ToolResult(
            tool=self.tool_name,
            ok=rc == 0,
            exit_code=rc,
            findings=tuple(findings),
            raw_output=stdout,
            truncated=truncated,
            error=stderr.strip() if rc != 0 else "",
        )
