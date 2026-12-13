"""HttpxSDK: active-grant-only HTTP prober strictly routed through scope_proxy."""

from __future__ import annotations

import json
import math
from typing import Sequence

from bounty_hunter.tools.sdk.base import (
    ActiveGrantConfig,
    BaseToolSDK,
    ToolFinding,
    ToolResult,
    run_bounded_subprocess,
)

_FORBIDDEN_HTTPX_FLAGS = (
    "unsafe",
    "raw-http",
    "raw",
    "x",
    "request",
    "http-proxy",
    "proxy",
    "l",
    "list",
    "u",
    "target",
    "rl",
    "rate-limit",
    "threads",
    "t",
    "H",
    "header",
    "headers",
    "methods",
)


class HttpxSDK(BaseToolSDK):
    """ProjectDiscovery ``httpx`` CLI wrapper gated by :class:`ActiveGrantConfig`."""

    tool_name = "httpx"
    binary_names = ("httpx",)
    expected_version_substring = ""

    def probe(
        self,
        urls: Sequence[str],
        *,
        grant: ActiveGrantConfig,
        extra_args: Sequence[str] = (),
        strict: bool = False,
    ) -> ToolResult:
        cfg = self._require_grant(grant, urls)
        self._reject_forbidden_flags(extra_args, _FORBIDDEN_HTTPX_FLAGS)

        binary = self.resolve_binary()
        if not binary:
            return self._unavailable_result(strict=strict)

        rps = max(1, math.floor(cfg.max_rps))
        cmd = [
            binary,
            "-json",
            "-silent",
            "-http-proxy",
            cfg.proxy_url,
            "-rl",
            str(rps),
            "-threads",
            "2",
        ]
        for k, v in cfg.safe_harbor_headers.items():
            cmd.extend(["-H", f"{k}: {v}"])
        for u in urls:
            cmd.extend(["-u", u])
        cmd.extend(str(a) for a in extra_args)

        rc, stdout, stderr, truncated = run_bounded_subprocess(
            cmd,
            timeout=self.timeout,
            max_output_bytes=self.max_output_bytes,
            runner=self.runner,
        )
        findings: list[ToolFinding] = []
        for line in stdout.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                row = json.loads(line)
            except ValueError:
                continue
            findings.append(
                ToolFinding(
                    tool=self.tool_name,
                    rule_id="httpx-probe",
                    severity="info",
                    url=str(row.get("url") or ""),
                    message=f"status={row.get('status_code')} title={row.get('title', '')}",
                    metadata={
                        "status_code": row.get("status_code"),
                        "tech": row.get("tech") or [],
                        "content_length": row.get("content_length"),
                    },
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
