"""Optional rootless Podman/Docker container sandbox with fail-closed network isolation."""

from __future__ import annotations

import shlex
import shutil
import subprocess
import time
from pathlib import Path
from typing import Mapping, Optional, Sequence

from bounty_hunter.sandboxes import bwrap
from bounty_hunter.sandboxes.base import (
    CommandResult,
    ExecutionSandbox,
    PreflightResult,
    SandboxSpec,
)
from bounty_hunter.sandboxes.profiles import (
    _IMMUTABLE_ENV_KEYS,
    SandboxProfile,
    resolve_profile,
    resolve_toolchain_mounts,
)

_SUPPORTED_RUNTIMES = ("podman", "docker")


def _detect_runtime(preferred: str = "auto") -> str:
    if preferred in _SUPPORTED_RUNTIMES:
        found = shutil.which(preferred)
        if not found:
            raise bwrap.SandboxUnavailableError(
                f"container runtime {preferred!r} not found; refusing unsandboxed execution"
            )
        return found
    for cand in _SUPPORTED_RUNTIMES:
        found = shutil.which(cand)
        if found:
            return found
    raise bwrap.SandboxUnavailableError(
        "neither podman nor docker found; refusing unsandboxed execution"
    )


def build_container_argv(
    runtime_bin: str,
    spec: SandboxSpec,
    command_argv: Sequence[str],
    *,
    profile: Optional[SandboxProfile] = None,
) -> list[str]:
    """Build hardened rootless Podman/Docker argv (``--network=none --read-only --cap-drop=ALL``)."""
    if not spec.container_image or not spec.container_image.strip():
        raise bwrap.SandboxPolicyError("container_image is required for ContainerSandbox")
    prof = profile or resolve_profile(spec.profile_name)
    workspace_mode = spec.workspace_mode or prof.workspace_mode
    allow_proxy = prof.allow_proxy if spec.allow_proxy is None else bool(spec.allow_proxy)
    protected = (
        spec.protected_paths
        if spec.protected_paths is not None
        else bwrap.default_protected_paths()
    )

    argv: list[str] = [
        runtime_bin,
        "run",
        "--rm",
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        f"--pids-limit={max(16, int(spec.resource_limits.pids_limit))}",
        f"--memory={max(64, int(spec.resource_limits.memory_mb))}m",
        f"--memory-swap={max(64, int(spec.resource_limits.memory_mb) + int(spec.resource_limits.swap_mb))}m",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,size=256m",
        "--tmpfs",
        "/sandbox/home:rw,nosuid,size=128m",
    ]

    if workspace_mode == "ro_case":
        if spec.case_dir is None or spec.review_dir is None:
            raise bwrap.SandboxPolicyError("ro_case container requires case_dir and review_dir")
        cdir = bwrap.check_bind_source(spec.case_dir, protected)
        rdir = bwrap.check_bind_source(spec.review_dir, protected)
        argv += [
            "-v",
            f"{cdir}:{bwrap.SANDBOX_WORKSPACE}/case:ro",
            "-v",
            f"{rdir}:{bwrap.SANDBOX_WORKSPACE}/review:rw",
            "-w",
            f"{bwrap.SANDBOX_WORKSPACE}/review",
        ]
    elif spec.workspace is not None:
        ws = bwrap.check_bind_source(spec.workspace, protected)
        mode_flag = "ro" if workspace_mode == "ro" else "rw"
        argv += [
            "-v",
            f"{ws}:{bwrap.SANDBOX_WORKSPACE}:{mode_flag}",
            "-w",
            bwrap.SANDBOX_WORKSPACE,
        ]
    else:
        argv += ["--tmpfs", f"{bwrap.SANDBOX_WORKSPACE}:rw,nosuid,size=256m", "-w", bwrap.SANDBOX_WORKSPACE]

    if spec.helpers_dir is not None:
        hdir = bwrap.check_bind_source(spec.helpers_dir, protected)
        argv += ["-v", f"{hdir}:{bwrap.SANDBOX_HELPERS}:ro"]

    tc_mounts = resolve_toolchain_mounts(
        spec.toolchains or prof.toolchains,
        toolchains_root=spec.toolchains_dir,
        arch=spec.arch or None,
        protected_paths=protected,
    )
    for host_src, dst in tc_mounts:
        argv += ["-v", f"{host_src}:{dst}:ro"]

    if allow_proxy and spec.proxy_socket is not None:
        sock = bwrap._BubblewrapMixin._validate_proxy_socket(spec.proxy_socket)
        assert sock is not None
        bwrap.check_bind_source(sock.parent, protected)
        argv += ["-v", f"{sock.parent}:{bwrap.SANDBOX_PROXY_DIR}:rw"]
        for var in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
            argv += ["-e", f"{var}=unix:{bwrap.SANDBOX_PROXY_SOCKET}"]
        argv += ["-e", f"{bwrap.PROXY_SOCKET_ENV}={bwrap.SANDBOX_PROXY_SOCKET}"]
        argv += ["-e", f"BOUNTY_SCOPE_PROXY_SOCKET={bwrap.SANDBOX_PROXY_SOCKET}"]

    argv += [
        "-e",
        "PYTHONSAFEPATH=1",
        "-e",
        f"HOME={bwrap.SANDBOX_WORKSPACE}",
        "-e",
        "TMPDIR=/tmp",
        "-e",
        "LANG=C.UTF-8",
    ]
    _immutable_lower = {key.lower() for key in _IMMUTABLE_ENV_KEYS}
    for k, v in spec.env_overrides.items():
        ks = str(k)
        if ks in _IMMUTABLE_ENV_KEYS or ks.lower() in _immutable_lower:
            continue
        if "\x00" in ks or "\x00" in str(v):
            continue
        argv += ["-e", f"{ks}={v}"]

    argv.append(spec.container_image)
    argv.extend(command_argv)
    return argv


class ContainerSandbox(ExecutionSandbox):
    """Optional rootless Podman/Docker :class:`ExecutionSandbox`."""

    def __init__(
        self,
        spec: SandboxSpec,
        *,
        runtime: str = "auto",
        profiles: Optional[Mapping[str, SandboxProfile]] = None,
    ) -> None:
        self._spec = spec
        self._profile = resolve_profile(spec.profile_name, profiles)
        self._runtime_bin = _detect_runtime(runtime)
        # Validate layout eagerly so policy errors fail at construction time
        build_container_argv(self._runtime_bin, self._spec, ["true"], profile=self._profile)

    @property
    def spec(self) -> SandboxSpec:
        return self._spec

    @property
    def is_isolated(self) -> bool:
        return True

    def preflight(self) -> PreflightResult:
        probe = (
            "if [ \"$(tail -n +2 /proc/net/route 2>/dev/null | wc -l)\" = 0 ]; "
            "then echo PREFLIGHT_OK; else echo VIOLATION route_present; fi"
        )
        argv = build_container_argv(
            self._runtime_bin,
            self._spec,
            ["sh", "-c", probe],
            profile=self._profile,
        )
        try:
            done = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                timeout=20,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise bwrap.SandboxUnavailableError(f"container preflight failed: {exc}") from None
        violations = tuple(ln for ln in done.stdout.splitlines() if ln.startswith("VIOLATION"))
        ok = done.returncode == 0 and "PREFLIGHT_OK" in done.stdout and not violations
        if not ok:
            raise bwrap.SandboxIsolationError(
                f"container preflight failed (rc={done.returncode}): {(done.stderr or done.stdout).strip()[:300]}"
            )
        return PreflightResult(ok=True, netns="container:none", details=done.stdout.strip())

    def execute(
        self,
        command: str,
        *,
        cwd: Optional[str] = None,
        timeout: Optional[int] = None,
        stdin_data: Optional[str] = None,
    ) -> CommandResult:
        eff_timeout = int(timeout if timeout is not None else self._spec.resource_limits.timeout_seconds)
        script = f"cd {shlex.quote(cwd)} || exit 1\n{command}" if cwd else command
        argv = build_container_argv(
            self._runtime_bin,
            self._spec,
            ["sh", "-c", script],
            profile=self._profile,
        )
        t0 = time.monotonic()
        try:
            done = subprocess.run(
                argv,
                input=stdin_data,
                capture_output=True,
                text=True,
                timeout=eff_timeout,
            )
        except subprocess.TimeoutExpired as exc:
            elapsed_ms = (time.monotonic() - t0) * 1000.0
            out = "".join(
                part.decode("utf-8", errors="replace") if isinstance(part, bytes) else part or ""
                for part in (exc.stdout, exc.stderr)
            )
            return CommandResult(returncode=124, output=out, timed_out=True, duration_ms=elapsed_ms)
        except OSError as exc:
            raise bwrap.SandboxIsolationError(f"container execution error: {exc}") from None
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        combined = (done.stdout or "") + (done.stderr or "")
        return CommandResult(returncode=done.returncode, output=combined, duration_ms=elapsed_ms)

    def cleanup(self) -> None:
        return None
