"""KatanaSDK: active-grant-only crawler strictly routed through scope_proxy."""

from __future__ import annotations

import json
import math
import urllib.parse
from typing import Sequence

from bounty_hunter.tools.sdk.base import (
    ActiveGrantConfig,
    BaseToolSDK,
    ToolFinding,
    ToolResult,
    run_bounded_subprocess,
)

_FORBIDDEN_KATANA_FLAGS = (
    "headless",
    "hl",
    "system-chrome",
    "proxy",
    "l",
    "list",
    "u",
    "rl",
    "rate-limit",
    "c",
    "concurrency",
    "scope",
    "cs",
    "crawl-scope",
    "H",
    "header",
    "headers",
)


class KatanaSDK(BaseToolSDK):
    """ProjectDiscovery ``katana`` wrapper gated by :class:`ActiveGrantConfig`."""

    tool_name = "katana"
    binary_names = ("katana",)
    expected_version_substring = ""

    def crawl(
        self,
        seed_url: str,
        *,
        grant: ActiveGrantConfig,
        depth: int = 2,
        extra_args: Sequence[str] = (),
        strict: bool = False,
    ) -> ToolResult:
        cfg = self._require_grant(grant, [seed_url])
        self._reject_forbidden_flags(extra_args, _FORBIDDEN_KATANA_FLAGS)

        binary = self.resolve_binary()
        if not binary:
            return self._unavailable_result(strict=strict)

        rps = max(1, math.floor(cfg.max_rps))
        hosts = sorted(
            {
                urllib.parse.urlparse(orig).netloc.split(":")[0]
                for orig in cfg.granted_origins
            }
        )
        cmd = [
            binary,
            "-u",
            seed_url,
            "-jsonl",
            "-silent",
            "-proxy",
            cfg.proxy_url,
            "-rl",
            str(rps),
            "-depth",
            str(min(max(1, int(depth)), 3)),
            "-concurrency",
            "2",
            "-scope",
            ",".join(hosts),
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
        for line in stdout.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                row = json.loads(line)
            except ValueError:
                continue
            endpoint = str(((row.get("request") or {}).get("endpoint")) or row.get("url") or "")
            if endpoint:
                findings.append(
                    ToolFinding(
                        tool=self.tool_name,
                        rule_id="katana-endpoint",
                        severity="info",
                        url=endpoint,
                        message="discovered endpoint",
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
