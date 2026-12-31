"""Declarative task-type sandbox profiles, arch-aware toolchains, resource limits, and bwrap wrapper."""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping, Optional, Sequence

import yaml

from bounty_hunter.sandboxes import bwrap
from bounty_hunter.sandboxes.base import (
    CommandResult,
    ExecutionSandbox,
    PreflightResult,
    ResourceLimits,
    SandboxSpec,
)

DEFAULT_PROFILES_YAML = Path(__file__).resolve().parents[3] / "config" / "sandboxes.example.yaml"

_ARCH_ALIASES = {
    "amd64": "x86_64",
    "aarch64": "arm64",
    "armv7l": "armv7",
}

_IMMUTABLE_ENV_KEYS = frozenset(
    {
        "PYTHONSAFEPATH",
        "PATH",
        "USER",
        "HOME",
        "TMPDIR",
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
        bwrap.PROXY_SOCKET_ENV,
        "BOUNTY_SCOPE_PROXY_SOCKET",
    }
)


@dataclass(frozen=True)
class SandboxProfile:
    """Declarative sandbox profile for a specific bounty pipeline role/task type."""

    name: str
    workspace_mode: str = "rw"  # ro | rw | ro_case
    allow_proxy: bool = True
    proxy_role: str = "source_readonly"
    toolchains: tuple[str, ...] = ()
    description: str = ""
    allow_live_chain_tx: bool = False
    extra: Mapping[str, Any] = field(default_factory=dict)


BUILTIN_PROFILES: dict[str, SandboxProfile] = {
    "scout_ro": SandboxProfile(
        name="scout_ro",
        workspace_mode="ro",
        allow_proxy=True,
        proxy_role="directory_readonly",
        description="Public directory & policy screening only; never contacts targets",
    ),
    "source_python": SandboxProfile(
        name="source_python",
        workspace_mode="rw",
        allow_proxy=True,
        proxy_role="source_readonly",
        toolchains=("python",),
    ),
    "source_go": SandboxProfile(
        name="source_go",
        workspace_mode="rw",
        allow_proxy=True,
        proxy_role="source_readonly",
        toolchains=("go",),
    ),
    "source_node": SandboxProfile(
        name="source_node",
        workspace_mode="rw",
        allow_proxy=True,
        proxy_role="source_readonly",
        toolchains=("node",),
    ),
    "source_ruby": SandboxProfile(
        name="source_ruby",
        workspace_mode="rw",
        allow_proxy=True,
        proxy_role="source_readonly",
        toolchains=("ruby",),
    ),
    "source_rust": SandboxProfile(
        name="source_rust",
        workspace_mode="rw",
        allow_proxy=True,
        proxy_role="source_readonly",
        toolchains=("rust",),
    ),
    "source_php": SandboxProfile(
        name="source_php",
        workspace_mode="rw",
        allow_proxy=True,
        proxy_role="source_readonly",
        toolchains=("php",),
    ),
    "web3_foundry": SandboxProfile(
        name="web3_foundry",
        workspace_mode="rw",
        allow_proxy=True,
        proxy_role="source_readonly",
        toolchains=("foundry", "slither"),
        allow_live_chain_tx=False,
    ),
    "browser_lp": SandboxProfile(
        name="browser_lp",
        workspace_mode="rw",
        allow_proxy=True,
        proxy_role="active_or_directory",
        extra={"browser_engine": "lightpanda", "v8_max_heap_mb": 384, "watchdog_ms": 30000},
    ),
    "reviewer_ro": SandboxProfile(
        name="reviewer_ro",
        workspace_mode="ro_case",
        allow_proxy=True,
        proxy_role="verification_readonly",
        description="Independent reproduction & fix verification with read-only case access",
    ),
    "submitter_ro": SandboxProfile(
        name="submitter_ro",
        workspace_mode="ro_case",
        allow_proxy=False,
        proxy_role="none",
        description="Pre-submission packet check & draft staging; never submits autonomously",
    ),
}

_PROFILE_ALIASES = {
    "source_py": "source_python",
    "source_js": "source_node",
    "source_ts": "source_node",
}


def normalize_arch(machine: Optional[str] = None) -> str:
    """Normalize host/target CPU architecture name for portable toolchain resolution."""
    raw = (machine or platform.machine() or "x86_64").strip().lower()
    return _ARCH_ALIASES.get(raw, raw)


def load_profiles(path: Path | str | None = None) -> dict[str, SandboxProfile]:
    """Load declarative sandbox profiles from YAML, merged onto built-in defaults."""
    profiles = dict(BUILTIN_PROFILES)
    target = Path(path) if path is not None else DEFAULT_PROFILES_YAML
    if not target.is_file():
        return profiles

    raw = yaml.safe_load(target.read_text(encoding="utf-8")) or {}
    if not isinstance(raw, Mapping):
        raise bwrap.SandboxPolicyError(f"sandboxes config must be a mapping: {target}")

    raw_profiles = raw.get("profiles") or {}
    if not isinstance(raw_profiles, Mapping):
        raise bwrap.SandboxPolicyError(f"profiles entry must be a mapping: {target}")

    for name, cfg in raw_profiles.items():
        if not isinstance(cfg, Mapping):
            continue
        mode = str(cfg.get("workspace_mode") or "rw").strip()
        if mode not in ("ro", "rw", "ro_case"):
            raise bwrap.SandboxPolicyError(f"invalid workspace_mode {mode!r} in profile {name!r}")
        known_keys = {"workspace_mode", "allow_proxy", "proxy_role", "toolchains", "description", "allow_live_chain_tx"}
        extra = {str(k): v for k, v in cfg.items() if k not in known_keys}
        profiles[str(name)] = SandboxProfile(
            name=str(name),
            workspace_mode=mode,
            allow_proxy=bool(cfg.get("allow_proxy", True)),
            proxy_role=str(cfg.get("proxy_role") or "source_readonly"),
            toolchains=tuple(str(t) for t in (cfg.get("toolchains") or ())),
            description=str(cfg.get("description") or ""),
            allow_live_chain_tx=bool(cfg.get("allow_live_chain_tx", False)),
            extra=extra,
        )
    return profiles


def resolve_profile(name: str, profiles: Optional[Mapping[str, SandboxProfile]] = None) -> SandboxProfile:
    """Resolve a profile name (or alias) to a :class:`SandboxProfile`, failing closed if unknown."""
    pool = profiles if profiles is not None else load_profiles()
    canonical = _PROFILE_ALIASES.get(name, name)
    if canonical not in pool:
        raise bwrap.SandboxPolicyError(f"unknown sandbox profile: {name!r}")
    return pool[canonical]


def resolve_toolchain_mounts(
    toolchains: Sequence[str],
    *,
    toolchains_root: Optional[Path | str] = None,
    arch: Optional[str] = None,
    protected_paths: Optional[Sequence[Path | str]] = None,
) -> list[tuple[Path, str]]:
    """Resolve existing arch-aware ``<root>/<arch>/<lang>`` -> ``/sandbox/toolchains/<arch>/<lang>`` RO mounts."""
    if not toolchains:
        return []
    root = Path(toolchains_root) if toolchains_root is not None else Path(bwrap.DEFAULT_TOOLCHAINS_HOST)
    if not root.is_dir():
        return []
    norm_arch = normalize_arch(arch)
    prot = tuple(Path(p) for p in (protected_paths if protected_paths is not None else bwrap.default_protected_paths()))

    mounts: list[tuple[Path, str]] = []
    seen_targets: set[str] = set()
    for lang in toolchains:
        safe_lang = str(lang).strip().lower()
        if not safe_lang or "/" in safe_lang or "\\" in safe_lang or safe_lang in (".", ".."):
            raise bwrap.SandboxPolicyError(f"invalid toolchain name: {lang!r}")
        arch_dir = root / norm_arch / safe_lang
        flat_dir = root / safe_lang
        host_dir = arch_dir if arch_dir.is_dir() else (flat_dir if flat_dir.is_dir() else None)
        if host_dir is None:
            continue
        validated = bwrap.check_bind_source(host_dir, prot)
        target = f"{bwrap.SANDBOX_TOOLCHAINS}/{norm_arch}/{safe_lang}"
        if target not in seen_targets:
            seen_targets.add(target)
            mounts.append((validated, target))
    return mounts


def _systemd_user_active() -> bool:
    systemctl = shutil.which("systemctl")
    if not systemctl:
        return False
    try:
        res = subprocess.run(
            [systemctl, "--user", "is-active", "--quiet", "default.target"],
            capture_output=True,
            timeout=2,
            stdin=subprocess.DEVNULL,
        )
        return res.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def wrap_resource_limits(
    argv: list[str],
    limits: ResourceLimits,
    *,
    which: Callable[[str], Optional[str]] = shutil.which,
    systemd_active: Optional[bool] = None,
) -> list[str]:
    """Wrap *argv* with ``systemd-run --user --scope`` or ``prlimit`` resource bounds."""
    if limits.use_systemd_scope:
        systemd_bin = which("systemd-run")
        active = _systemd_user_active() if systemd_active is None else systemd_active
        if systemd_bin and active:
            prefix = [
                systemd_bin,
                "--user",
                "--scope",
                "--quiet",
                "-p",
                f"MemoryMax={max(64, int(limits.memory_mb))}M",
                "-p",
                f"MemorySwapMax={max(0, int(limits.swap_mb))}M",
                "-p",
                f"TasksMax={max(16, int(limits.pids_limit))}",
            ]
            if limits.cpu_seconds is not None and limits.cpu_seconds > 0:
                # CPUQuota is a rate. A CPU-time limit in seconds needs RLIMIT_CPU.
                limiter = which("prlimit") if limits.use_prlimit else None
                if not limiter:
                    raise bwrap.SandboxPolicyError("CPU seconds require prlimit")
                argv = [limiter, f"--cpu={int(limits.cpu_seconds)}", "--", *argv]
            return prefix + ["--"] + list(argv)

    if limits.use_prlimit:
        prlimit_bin = which("prlimit")
        if prlimit_bin:
            prefix = [prlimit_bin, f"--nproc={max(16, int(limits.pids_limit))}"]
            if limits.cpu_seconds is not None and limits.cpu_seconds > 0:
                prefix.append(f"--cpu={int(limits.cpu_seconds)}")
            return prefix + ["--"] + list(argv)

    if limits.cpu_seconds is not None and limits.cpu_seconds > 0:
        raise bwrap.SandboxPolicyError("CPU seconds require prlimit")
    return list(argv)


def _rewrite_bwrap_argv(
    base_argv: list[str],
    *,
    workspace_mode: str,
    sandbox_workspace: Path,
    case_dir: Optional[Path],
    review_dir: Optional[Path],
    toolchain_mounts: Sequence[tuple[Path, str]],
    env_overrides: Mapping[str, str],
) -> list[str]:
    """Adapt ``bwrap.build_bwrap_argv`` output for profile mounts, arch toolchains, and safe env."""
    if "--" not in base_argv:
        raise bwrap.SandboxPolicyError("malformed base bwrap argv: missing '--'")
    sep_idx = base_argv.index("--")
    prefix = list(base_argv[:sep_idx])
    tail = list(base_argv[sep_idx:])

    # Rewrite workspace bind according to workspace_mode
    out: list[str] = []
    i = 0
    ws_str = str(sandbox_workspace)
    while i < len(prefix):
        tok = prefix[i]
        if (
            tok == "--bind"
            and i + 2 < len(prefix)
            and prefix[i + 1] == ws_str
            and prefix[i + 2] == bwrap.SANDBOX_WORKSPACE
        ):
            if workspace_mode == "ro":
                out += ["--ro-bind", ws_str, bwrap.SANDBOX_WORKSPACE]
            elif workspace_mode == "ro_case":
                if case_dir is None or review_dir is None:
                    raise bwrap.SandboxPolicyError("ro_case profile requires both case_dir and review_dir")
                out += [
                    "--dir",
                    bwrap.SANDBOX_WORKSPACE,
                    "--ro-bind",
                    str(case_dir),
                    f"{bwrap.SANDBOX_WORKSPACE}/case",
                    "--bind",
                    str(review_dir),
                    f"{bwrap.SANDBOX_WORKSPACE}/review",
                ]
            else:
                out += ["--bind", ws_str, bwrap.SANDBOX_WORKSPACE]
            i += 3
            continue
        out.append(tok)
        i += 1

    # Insert arch-aware toolchain :ro mounts right before --remount-ro /
    if toolchain_mounts:
        tc_args: list[str] = []
        extra_bins: list[str] = []
        for host_src, sandbox_dst in toolchain_mounts:
            tc_args += ["--ro-bind", str(host_src), sandbox_dst]
            if (host_src / "bin").is_dir():
                extra_bins.append(f"{sandbox_dst}/bin")
        try:
            remount_idx = out.index("--remount-ro")
            out = out[:remount_idx] + tc_args + out[remount_idx:]
        except ValueError:
            out.extend(tc_args)

        if extra_bins:
            for idx in range(len(out) - 2):
                if out[idx] == "--setenv" and out[idx + 1] == "PATH":
                    out[idx + 2] = ":".join([out[idx + 2], *extra_bins])
                    break

    # Apply safe non-security env overrides
    for k, v in env_overrides.items():
        if k in _IMMUTABLE_ENV_KEYS:
            continue
        if "\x00" in str(k) or "\x00" in str(v):
            continue
        out += ["--setenv", str(k), str(v)]

    # Always guarantee PYTHONSAFEPATH=1 at the end of env setup
    out += ["--setenv", "PYTHONSAFEPATH", "1"]
    return out + tail


class _ProfiledBubblewrapEnvironment(bwrap.BubblewrapEnvironment):
    """Profile-aware Bubblewrap environment wrapping ``bwrap.py`` without modifying it."""

    def __init__(
        self,
        *,
        workspace_mode: str,
        case_dir: Optional[Path],
        review_dir: Optional[Path],
        toolchain_mounts: Sequence[tuple[Path, str]],
        env_overrides: Mapping[str, str],
        resource_limits: ResourceLimits,
        **kwargs: Any,
    ) -> None:
        self._profile_workspace_mode = workspace_mode
        self._profile_case_dir = case_dir
        self._profile_review_dir = review_dir
        self._profile_toolchain_mounts = tuple(toolchain_mounts)
        self._profile_env_overrides = dict(env_overrides)
        self._profile_limits = resource_limits
        super().__init__(**kwargs)

    def _build_bwrap_argv(
        self,
        bwrap_bin: str,
        workspace: Path,
        home: Path,
        tmp: Path,
        workspace_source: str = "ephemeral",
        proxy_socket: Path | None = None,
        toolchains: Path | None = None,
        helpers_dir: Path | None = None,
    ) -> list[str]:
        base = bwrap.build_bwrap_argv(
            bwrap_bin,
            workspace,
            home,
            tmp,
            workspace_source=workspace_source,
            proxy_socket=proxy_socket,
            toolchains=toolchains,
            helpers_dir=helpers_dir,
        )
        return _rewrite_bwrap_argv(
            base,
            workspace_mode=self._profile_workspace_mode,
            sandbox_workspace=workspace,
            case_dir=self._profile_case_dir,
            review_dir=self._profile_review_dir,
            toolchain_mounts=self._profile_toolchain_mounts,
            env_overrides=self._profile_env_overrides,
        )

    def _assert_intact(self) -> None:
        super()._assert_intact()
        for path in (self._profile_case_dir, self._profile_review_dir):
            if path is not None:
                bwrap.check_bind_source(path, self._protected)
        for host_src, _dst in self._profile_toolchain_mounts:
            bwrap.check_bind_source(host_src, self._protected)

    def _run_bash(
        self,
        cmd_string: str,
        *,
        login: bool = False,
        timeout: int = 120,
        stdin_data: str | None = None,
    ) -> subprocess.Popen:
        self._assert_intact()
        argv = wrap_resource_limits(
            self._argv_prefix() + bwrap._bash_argv(cmd_string, login),
            self._profile_limits,
        )
        env = bwrap._host_env(self._proxy_socket)
        # systemd-run --user itself needs the user-bus location to connect. The
        # child still starts with bwrap --clearenv, so nothing leaks into the
        # sandbox; only the wrapper process receives these two variables.
        if any(os.path.basename(str(arg)) == "systemd-run" for arg in argv):
            for key in ("DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR"):
                value = os.environ.get(key)
                if value and "\x00" not in value:
                    env[key] = value
        try:
            return bwrap._spawn(argv, stdin_data, env=env, start_new_session=True)
        except OSError as exc:
            raise bwrap.SandboxIsolationError(f"bubblewrap failed to start: {exc}") from None


class ProfiledBubblewrapSandbox(ExecutionSandbox):
    """Profile-driven Bubblewrap :class:`ExecutionSandbox`."""

    def __init__(
        self,
        spec: SandboxSpec,
        *,
        profiles: Optional[Mapping[str, SandboxProfile]] = None,
        bwrap_path: Optional[str] = None,
    ) -> None:
        self._spec = spec
        self._profile = resolve_profile(spec.profile_name, profiles)
        workspace_mode = spec.workspace_mode or self._profile.workspace_mode
        if workspace_mode not in ("ro", "rw", "ro_case"):
            raise bwrap.SandboxPolicyError(f"invalid workspace_mode: {workspace_mode!r}")
        self._workspace_mode = workspace_mode

        allow_proxy = self._profile.allow_proxy if spec.allow_proxy is None else bool(spec.allow_proxy)
        effective_proxy = spec.proxy_socket if allow_proxy else None

        protected = (
            spec.protected_paths
            if spec.protected_paths is not None
            else bwrap.default_protected_paths()
        )
        case_dir: Optional[Path] = None
        review_dir: Optional[Path] = None
        if workspace_mode == "ro_case":
            if spec.case_dir is None or spec.review_dir is None:
                raise bwrap.SandboxPolicyError(
                    f"profile {self._profile.name!r} (ro_case) requires case_dir and review_dir"
                )
            case_dir = bwrap.check_bind_source(spec.case_dir, protected)
            review_dir = bwrap.check_bind_source(spec.review_dir, protected)

        toolchains = spec.toolchains or self._profile.toolchains
        tc_mounts = resolve_toolchain_mounts(
            toolchains,
            toolchains_root=spec.toolchains_dir,
            arch=spec.arch or None,
            protected_paths=protected,
        )
        state_root = spec.state_root if spec.state_root is not None else bwrap.default_state_root()

        effective_ws = spec.workspace

        default_cwd = (
            f"{bwrap.SANDBOX_WORKSPACE}/review"
            if workspace_mode == "ro_case"
            else bwrap.SANDBOX_WORKSPACE
        )

        self._env = _ProfiledBubblewrapEnvironment(
            workspace_mode=workspace_mode,
            case_dir=case_dir,
            review_dir=review_dir,
            toolchain_mounts=tc_mounts,
            env_overrides=spec.env_overrides,
            resource_limits=spec.resource_limits,
            bwrap_path=bwrap_path or bwrap.DEFAULT_BWRAP,
            state_root=state_root,
            protected=protected,
            task_id=spec.task_id,
            cwd=default_cwd,
            timeout=spec.resource_limits.timeout_seconds,
            persistent=spec.persistent,
            workspace=effective_ws,
            proxy_socket=effective_proxy,
            helpers_dir=spec.helpers_dir,
        )

    @property
    def spec(self) -> SandboxSpec:
        return self._spec

    @property
    def profile(self) -> SandboxProfile:
        return self._profile

    @property
    def is_isolated(self) -> bool:
        return True

    def preflight(self) -> PreflightResult:
        res = self.execute("readlink /proc/self/ns/net 2>/dev/null; echo SAFE=$PYTHONSAFEPATH")
        lines = [ln.strip() for ln in res.output.splitlines() if ln.strip()]
        netns = lines[0] if lines else ""
        ok = res.returncode == 0 and netns.startswith("net:[") and "SAFE=1" in res.output
        return PreflightResult(
            ok=ok,
            netns=netns,
            details=res.output.strip(),
            violations=() if ok else ("sandbox preflight probe failed",),
        )

    def execute(
        self,
        command: str,
        *,
        cwd: Optional[str] = None,
        timeout: Optional[int] = None,
        stdin_data: Optional[str] = None,
    ) -> CommandResult:
        t0 = time.monotonic()
        res = self._env.execute(command, cwd=cwd, timeout=timeout, stdin_data=stdin_data)
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        return CommandResult(
            returncode=int(res.get("returncode", 1)),
            output=str(res.get("output", "")),
            timed_out=bool(res.get("hermes_timed_out", False)),
            duration_ms=elapsed_ms,
        )

    def cleanup(self) -> None:
        self._env.cleanup()
