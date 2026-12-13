"""FoundrySDK: strictly offline/local-fork forge & anvil wrapper (hard-refuses live broadcast)."""

from __future__ import annotations

import urllib.parse
from pathlib import Path
from typing import Optional, Sequence

from bounty_hunter.tools.sdk.base import (
    BaseToolSDK,
    ToolResult,
    ToolSafetyError,
    run_bounded_subprocess,
)

FORBIDDEN_FOUNDRY_TOKENS = frozenset(
    {
        "--broadcast",
        "--verify",
        "--private-key",
        "--mnemonic",
        "--mnemonic-passphrase",
        "--ledger",
        "--trezor",
        "--unlocked",
        "--etherscan-api-key",
        "eth_sendrawtransaction",
    }
)


_URL_FLAGS = frozenset({"--fork-url", "-f", "--rpc-url", "-r"})


def _is_loopback_url(raw_url: str) -> bool:
    parsed = urllib.parse.urlparse(raw_url.strip())
    return parsed.scheme in ("http", "https", "ws", "wss") and (parsed.hostname or "").lower() in (
        "127.0.0.1",
        "localhost",
        "::1",
    )


def _validate_foundry_args(cmd_tokens: Sequence[str]) -> None:
    lowered = [str(t).strip().lower() for t in cmd_tokens]
    if len(lowered) >= 2 and Path(lowered[0]).name == "cast" and lowered[1] == "send":
        raise ToolSafetyError("FoundrySDK hard-refuses 'cast send' live transaction submission")
    for idx, tok in enumerate(lowered):
        head = tok.split("=", 1)[0]
        if tok in FORBIDDEN_FOUNDRY_TOKENS or head in FORBIDDEN_FOUNDRY_TOKENS or "eth_sendrawtransaction" in tok:
            raise ToolSafetyError(f"FoundrySDK hard-refuses forbidden live-tx flag/token {cmd_tokens[idx]!r}")
        if head in _URL_FLAGS:
            url_val = tok.split("=", 1)[1] if "=" in tok else (lowered[idx + 1] if idx + 1 < len(lowered) else "")
            if not _is_loopback_url(url_val):
                raise ToolSafetyError(
                    f"FoundrySDK refuses non-loopback {head} URL {url_val!r}; only local anvil/fork permitted"
                )
        if Path(lowered[0]).name == "anvil" and head == "--host":
            host_val = tok.split("=", 1)[1] if "=" in tok else (lowered[idx + 1] if idx + 1 < len(lowered) else "")
            if host_val not in ("127.0.0.1", "localhost", "::1"):
                raise ToolSafetyError(f"Anvil must bind loopback only, got --host {host_val!r}")


class FoundrySDK(BaseToolSDK):
    """Offline and local-fork Foundry runner (`forge test` / local `anvil` only)."""

    tool_name = "foundry"
    binary_names = ("forge", "anvil")
    expected_version_substring = ""

    def _resolve_named(self, name: str) -> Optional[str]:
        candidates = (
            list(self._explicit_candidates)
            if self._explicit_candidates is not None
            else self._default_candidates()
        )
        for cand in candidates:
            if cand and Path(cand).name == name and self._path_exists(cand):
                return cand
        return None

    def forge_test(
        self,
        project_dir: Path,
        *,
        match_test: str = "",
        fork_url: str = "",
        extra_args: Sequence[str] = (),
        strict: bool = False,
    ) -> ToolResult:
        """Run ``forge test`` strictly offline or against a local loopback fork."""
        cmd_preview = ["forge", "test", *extra_args]
        if fork_url:
            parsed = urllib.parse.urlparse(fork_url.strip())
            if (parsed.hostname or "").lower() not in ("127.0.0.1", "localhost", "::1"):
                raise ToolSafetyError(
                    f"FoundrySDK fork_url must be local loopback anvil/fork, got {fork_url!r}"
                )
            cmd_preview.extend(["--fork-url", fork_url.strip()])
        _validate_foundry_args(cmd_preview)

        binary = self._resolve_named("forge") or self.resolve_binary()
        if not binary:
            return self._unavailable_result(strict=strict)

        cmd = [binary, "test"]
        if match_test:
            cmd.extend(["--match-test", match_test])
        if fork_url:
            cmd.extend(["--fork-url", fork_url.strip()])
        cmd.extend(str(a) for a in extra_args)
        rc, stdout, stderr, truncated = run_bounded_subprocess(
            cmd,
            cwd=Path(project_dir),
            timeout=self.timeout,
            max_output_bytes=self.max_output_bytes,
            runner=self.runner,
        )
        return ToolResult(
            tool=self.tool_name,
            ok=rc == 0,
            exit_code=rc,
            raw_output=stdout,
            truncated=truncated,
            error=stderr.strip() if rc != 0 else "",
        )

    def raw_command(self, argv: Sequence[str], *, cwd: Optional[Path] = None, strict: bool = False) -> ToolResult:
        """Execute an explicit validated local Foundry command (never broadcast/cast send)."""
        if not argv:
            raise ToolSafetyError("empty Foundry command")
        _validate_foundry_args(argv)
        binary_name = Path(argv[0]).name
        if binary_name not in ("forge", "anvil"):
            raise ToolSafetyError(f"FoundrySDK only permits local 'forge' or 'anvil', not {binary_name!r}")
        binary = self._resolve_named(binary_name)
        if not binary:
            return self._unavailable_result(strict=strict)
        rc, stdout, stderr, truncated = run_bounded_subprocess(
            [binary, *[str(a) for a in argv[1:]]],
            cwd=cwd,
            timeout=self.timeout,
            max_output_bytes=self.max_output_bytes,
            runner=self.runner,
        )
        return ToolResult(
            tool=self.tool_name,
            ok=rc == 0,
            exit_code=rc,
            raw_output=stdout,
            truncated=truncated,
            error=stderr.strip() if rc != 0 else "",
        )
