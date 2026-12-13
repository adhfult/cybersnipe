"""NucleiSDK: active-grant-only Nuclei wrapper with strict non-destructive safe allowlist."""

from __future__ import annotations

import json
import math
from typing import Sequence

from bounty_hunter.tools.sdk.base import (
    ActiveGrantConfig,
    BaseToolSDK,
    ToolFinding,
    ToolSafetyError,
    ToolResult,
    run_bounded_subprocess,
)

SAFE_TAG_ALLOWLIST = frozenset(
    {
        "misconfig",
        "misconfiguration",
        "exposure",
        "exposures",
        "tech",
        "technologies",
        "headers",
        "cors",
        "takeover",
        "ssl",
        "tls",
        "dns",
        "oauth",
        "cache",
    }
)

SAFE_TEMPLATE_PREFIXES = (
    "http/misconfiguration/",
    "http/exposures/",
    "http/technologies/",
    "http/takeovers/",
    "dns/",
    "ssl/",
)

FORBIDDEN_TAGS = frozenset(
    {
        "dos",
        "fuzz",
        "fuzzing",
        "intrusive",
        "exploit",
        "brute",
        "bruteforce",
        "headless",
        "code",
        "rce",
        "sqli",
        "xss",
    }
)

_FORBIDDEN_NUCLEI_FLAGS = (
    "headless",
    "code",
    "dast",
    "fuzz",
    "automatic-scan",
    "as",
    "interactsh-url",
    "interactsh-server",
    "tags",
    "t",
    "templates",
    "w",
    "workflows",
    "l",
    "list",
    "u",
    "target",
    "proxy",
    "rl",
    "rate-limit",
    "c",
    "concurrency",
    "exclude-tags",
    "etags",
    "include-tags",
    "itags",
    "H",
    "header",
    "headers",
)


class NucleiSDK(BaseToolSDK):
    """ProjectDiscovery ``nuclei`` wrapper enforcing proxy, RPS, and non-destructive allowlist."""

    tool_name = "nuclei"
    binary_names = ("nuclei",)
    expected_version_substring = ""

    def scan(
        self,
        targets: Sequence[str],
        *,
        grant: ActiveGrantConfig,
        tags: Sequence[str] = ("misconfig", "exposures"),
        templates: Sequence[str] = (),
        extra_args: Sequence[str] = (),
        strict: bool = False,
    ) -> ToolResult:
        cfg = self._require_grant(grant, targets)
        self._reject_forbidden_flags(extra_args, _FORBIDDEN_NUCLEI_FLAGS)

        clean_tags = [str(t).strip().lower() for t in tags if str(t).strip()]
        clean_templates = [str(t).strip() for t in templates if str(t).strip()]
        if not clean_tags and not clean_templates:
            raise ToolSafetyError("NucleiSDK requires explicit allowlisted tags or templates")

        for tag in clean_tags:
            if tag in FORBIDDEN_TAGS or tag not in SAFE_TAG_ALLOWLIST:
                raise ToolSafetyError(
                    f"NucleiSDK rejected non-allowlisted or destructive tag {tag!r}; "
                    f"allowed tags: {sorted(SAFE_TAG_ALLOWLIST)}"
                )

        for tmpl in clean_templates:
            low = tmpl.lower().lstrip("./")
            if any(bad in low for bad in ("fuzz", "dos", "exploit", "intrusive", "brute", "headless", "rce")):
                raise ToolSafetyError(f"NucleiSDK rejected destructive template {tmpl!r}")
            if not low.startswith(SAFE_TEMPLATE_PREFIXES):
                raise ToolSafetyError(
                    f"NucleiSDK rejected template {tmpl!r} outside safe prefixes {SAFE_TEMPLATE_PREFIXES}"
                )

        binary = self.resolve_binary()
        if not binary:
            return self._unavailable_result(strict=strict)

        rps = max(1, math.floor(cfg.max_rps))
        cmd = [
            binary,
            "-jsonl",
            "-silent",
            "-no-interactsh",
            "-proxy",
            cfg.proxy_url,
            "-rate-limit",
            str(rps),
            "-concurrency",
            "2",
            "-exclude-tags",
            ",".join(sorted(FORBIDDEN_TAGS)),
        ]
        if clean_tags:
            cmd.extend(["-tags", ",".join(clean_tags)])
        for tmpl in clean_templates:
            cmd.extend(["-t", tmpl])
        for k, v in cfg.safe_harbor_headers.items():
            cmd.extend(["-H", f"{k}: {v}"])
        for target in targets:
            cmd.extend(["-u", target])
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
            info = row.get("info") or {}
            findings.append(
                ToolFinding(
                    tool=self.tool_name,
                    rule_id=str(row.get("template-id") or "nuclei"),
                    severity=str(info.get("severity") or "info").lower(),
                    url=str(row.get("matched-at") or row.get("url") or ""),
                    message=str(info.get("name") or ""),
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
