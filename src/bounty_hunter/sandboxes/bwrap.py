"""Standalone Bubblewrap terminal sandbox engine with zero Hermes dependencies.

Isolation policy (fail closed):
  * ``--unshare-all`` without ``--share-net``: a fresh network namespace holding only ``lo``, so no
    direct egress at all.
  * No host-root bind. Visible host paths: ``/usr`` read-only, the ``/bin``/``/lib``/``/sbin``
    usr-merge symlinks, and a short ``/etc`` allowlist. Home, profiles, credentials, ``/run``,
    ``/var``, ``/sys`` and the bounty workspace are absent unless explicitly bound.
  * ``--clearenv`` + ``PYTHONSAFEPATH=1``: no host environment variable leaks into the sandbox,
    and Python ignores CWD/unsafe sys.path entries.
  * Optional read-only ``/sandbox/helpers`` and ``/sandbox/toolchains`` binds.
  * ``--disable-userns``, ``--new-session``, ``--die-with-parent``, ``--cap-drop ALL``.
  * Live preflight runs inside the real sandbox before returning the environment and verifies
    distinct network namespace identity, loopback-only interfaces, zero routes, absence of
    protected paths, read-only ``/usr``, disabled nested userns, and clean proxy socket dir.
"""

from __future__ import annotations

import abc
import hashlib
import os
import platform
import re
import shlex
import shutil
import signal
import stat
import subprocess
import threading
import uuid
from pathlib import Path
from typing import Any, Iterable, Optional, Sequence

__all__ = [
    "BubblewrapProvider",
    "BubblewrapEnvironment",
    "StandaloneBaseEnvironment",
    "StandaloneTerminalEnvironmentProvider",
    "SandboxError",
    "SandboxUnavailableError",
    "SandboxPolicyError",
    "SandboxIsolationError",
    "build_bwrap_argv",
    "check_bind_source",
    "default_protected_paths",
    "default_state_root",
    "env_uses_host_filesystem",
    "register",
    "DEFAULT_BWRAP",
    "WORKSPACE_SETTING",
]

DEFAULT_BWRAP = shutil.which("bwrap") or "/usr/bin/bwrap"
BACKEND_NAME = "bwrap_sandbox"

SANDBOX_WORKSPACE = "/workspace"
SANDBOX_HOME = "/sandbox/home"
SANDBOX_TOOLCHAINS = "/sandbox/toolchains"
SANDBOX_HELPERS = "/sandbox/helpers"
DEFAULT_TOOLCHAINS_HOST = os.environ.get(
    "BOUNTY_TOOLCHAINS_DIR",
    str(Path(os.environ.get("BOUNTY_WORKSPACE", str(Path.home() / "bounty-workspace"))) / "toolchains"),
)
DEFAULT_HELPERS_HOST = os.environ.get(
    "BOUNTY_HELPERS_DIR",
    str(Path(os.environ.get("BOUNTY_WORKSPACE", str(Path.home() / "bounty-workspace"))) / "helpers"),
)
RUBY_VERSION_DIR = "3.3.0"
_ARCH_LINUX = f"{platform.machine()}-linux"
RUBY_LIB = ":".join(
    f"{SANDBOX_TOOLCHAINS}/lib/ruby/{d}"
    for d in (
        f"{RUBY_VERSION_DIR}",
        f"{RUBY_VERSION_DIR}/{_ARCH_LINUX}",
        f"site_ruby/{RUBY_VERSION_DIR}",
        "site_ruby",
        "vendor_ruby",
    )
)
RUBY_GEM_HOME = f"{SANDBOX_TOOLCHAINS}/lib/ruby/gems/{RUBY_VERSION_DIR}"
SANDBOX_TMP = "/tmp"
SANDBOX_PATH = f"/usr/local/bin:/usr/bin:/bin:{SANDBOX_TOOLCHAINS}/bin"
SANDBOX_PROXY_DIR = "/run/scope-proxy"
SANDBOX_PROXY_SOCKET = SANDBOX_PROXY_DIR + "/proxy.sock"
PROXY_SOCKET_ENV = "HERMES_SCOPE_PROXY_SOCKET"

WORKSPACE_EPHEMERAL = "ephemeral"
WORKSPACE_BOUND = "bound"
WORKSPACE_SOURCES = (WORKSPACE_EPHEMERAL, WORKSPACE_BOUND)
WORKSPACE_SOURCE_ENV = "HERMES_SANDBOX_WORKSPACE_SOURCE"

WORKSPACE_SETTING = "workspace"
WORKSPACE_ROOT_SETTING = "workspace_root"
PROXY_SOCKET_SETTING = "scope_proxy_socket"
HELPERS_SETTING = "helpers_dir"
KANBAN_WORKSPACE_ENV = "HERMES_KANBAN_WORKSPACE"

ETC_ALLOWLIST = (
    "/etc/ld.so.cache",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/alternatives",
    "/etc/localtime",
    "/etc/ssl/certs",
    "/etc/ssl/cert.pem",
)
USR_MERGE_LINKS = ("/bin", "/lib", "/lib64", "/sbin")

_TASK_ID_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$")
_PREFLIGHT_TIMEOUT_S = 20


class SandboxError(RuntimeError):
    """Base class: the sandbox refused to run. Never fall back to host execution."""


class SandboxUnavailableError(SandboxError):
    """bubblewrap is missing or cannot start."""


class SandboxPolicyError(SandboxError):
    """The requested layout would expose protected host paths."""


class SandboxIsolationError(SandboxError):
    """The running sandbox failed an isolation check, or its state was tampered with."""


# --- policy helpers ---------------------------------------------------------------

_ETC = "/etc"
_DENY_SYSTEM_PATHS = ("/root", f"{_ETC}/shadow", f"{_ETC}/gshadow")
_DENY_PRIVILEGE_PATHS = (f"{_ETC}/sudoers", f"{_ETC}/sudoers.d")
_DENY_REMOTE_ACCESS_DIRS = (f"{_ETC}/ssh",)
_DENY_ALL_SYSTEM_PATHS = _DENY_SYSTEM_PATHS + _DENY_PRIVILEGE_PATHS + _DENY_REMOTE_ACCESS_DIRS


def default_protected_paths() -> tuple[Path, ...]:
    """Host paths that must never be bound into, or contain, a sandbox bind source."""
    home = Path.home()
    paths = [
        home / rel
        for rel in (
            ".hermes",
            ".ssh",
            ".gnupg",
            ".aws",
            ".azure",
            ".config",
            ".docker",
            ".kube",
            ".netrc",
            ".git-credentials",
            ".password-store",
            ".pki",
            ".local/share/keyrings",
            ".codex",
            ".claude",
            ".npmrc",
            ".pypirc",
        )
    ]
    paths += [Path(p) for p in _DENY_ALL_SYSTEM_PATHS]
    hermes_home = os.environ.get("HERMES_HOME")
    if hermes_home:
        paths.append(Path(hermes_home).resolve())
    seen: dict[str, Path] = {}
    for p in paths:
        seen.setdefault(str(p), p)
    return tuple(seen.values())


def default_state_root() -> Path:
    """Where per-task sandbox dirs live by default (outside every protected path)."""
    base = os.environ.get("XDG_STATE_HOME") or str(Path.home() / ".local" / "state")
    return Path(base) / "hermes-bwrap-sandbox"


def _is_within(child: Path, parent: Path) -> bool:
    return child == parent or parent in child.parents


def _chmod_mode(path: Path, mode: int) -> None:
    """Apply POSIX mode bits strictly; mode bits are not enforced on Windows."""
    if os.name != "posix":
        return
    os.chmod(path, mode)


def check_bind_source(path: Path | str, protected: Iterable[Path | str], *, must_exist: bool = True) -> Path:
    """Validate a writable or readable bind source; return its absolute path or raise SandboxPolicyError.

    Rejects relative paths, any symlink in the path, and any overlap with a protected path in
    either direction (inside one, or containing one).
    """
    raw = Path(path)
    if not raw.is_absolute():
        raise SandboxPolicyError(f"bind source must be absolute: {raw}")
    norm = Path(os.path.normpath(raw))
    if Path(os.path.realpath(norm)) != norm:
        raise SandboxPolicyError(f"bind source contains a symlink: {norm}")
    if must_exist:
        try:
            st = os.lstat(norm)
        except FileNotFoundError:
            raise SandboxPolicyError(f"bind source missing: {norm}") from None
        if not stat.S_ISDIR(st.st_mode):
            raise SandboxPolicyError(f"bind source is not a directory: {norm}")
    for prot in protected:
        for candidate in {Path(os.path.normpath(prot)), Path(os.path.realpath(prot))}:
            if _is_within(norm, candidate) or _is_within(candidate, norm):
                raise SandboxPolicyError(f"bind source {norm} overlaps protected path {candidate}")
    return norm


def build_bwrap_argv(
    bwrap: str,
    workspace: Path,
    home: Path,
    tmp: Path,
    workspace_source: str = "ephemeral",
    proxy_socket: Path | None = None,
    toolchains: Path | None = None,
    helpers_dir: Path | None = None,
) -> list[str]:
    """bwrap argv up to and including the ``--`` separator (the command follows)."""
    if workspace_source not in WORKSPACE_SOURCES:
        raise SandboxPolicyError(f"unknown workspace source: {workspace_source!r}")
    argv = [
        str(bwrap),
        "--unshare-all",
        "--unshare-user",
        "--disable-userns",
        "--die-with-parent",
        "--new-session",
        "--cap-drop",
        "ALL",
        "--hostname",
        "sandbox",
        "--ro-bind",
        "/usr",
        "/usr",
    ]
    for link in USR_MERGE_LINKS:
        if os.path.islink(link):
            argv += ["--symlink", os.readlink(link), link]
        elif os.path.isdir(link):
            argv += ["--ro-bind", link, link]
    for entry in ETC_ALLOWLIST:
        argv += ["--ro-bind-try", entry, entry]
    if toolchains is None:
        candidate = Path(DEFAULT_TOOLCHAINS_HOST)
        toolchains = candidate if candidate.is_dir() else None
    if toolchains is not None:
        argv += ["--ro-bind", str(toolchains), SANDBOX_TOOLCHAINS]
    if helpers_dir is None:
        helpers_candidate = Path(DEFAULT_HELPERS_HOST)
        helpers_dir = helpers_candidate if helpers_candidate.is_dir() else None
    if helpers_dir is not None:
        argv += ["--ro-bind", str(helpers_dir), SANDBOX_HELPERS]
    argv += [
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--bind",
        str(workspace),
        SANDBOX_WORKSPACE,
        "--bind",
        str(home),
        SANDBOX_HOME,
        "--bind",
        str(tmp),
        SANDBOX_TMP,
    ]
    if proxy_socket is not None:
        argv += ["--bind", str(Path(proxy_socket).parent), SANDBOX_PROXY_DIR]
    argv += [
        "--remount-ro",
        "/",
        "--chdir",
        SANDBOX_WORKSPACE,
        "--clearenv",
        "--setenv",
        "PATH",
        SANDBOX_PATH,
        "--setenv",
        "HOME",
        SANDBOX_WORKSPACE,
        "--setenv",
        "TMPDIR",
        SANDBOX_TMP,
        "--setenv",
        "USER",
        "sandbox",
        "--setenv",
        "LANG",
        "C.UTF-8",
        "--setenv",
        "TERM",
        "dumb",
        "--setenv",
        "PYTHONSAFEPATH",
        "1",
        "--setenv",
        "GOCACHE",
        SANDBOX_HOME + "/.cache/go-build",
        "--setenv",
        "GOFLAGS",
        "-mod=mod",
        "--setenv",
        "RUBYLIB",
        RUBY_LIB,
        "--setenv",
        "GEM_HOME",
        RUBY_GEM_HOME,
        "--setenv",
        "GEM_PATH",
        RUBY_GEM_HOME,
        "--setenv",
        WORKSPACE_SOURCE_ENV,
        workspace_source,
    ]
    if proxy_socket is not None:
        for var in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
            argv += ["--setenv", var, f"unix:{SANDBOX_PROXY_SOCKET}"]
        argv += ["--setenv", PROXY_SOCKET_ENV, SANDBOX_PROXY_SOCKET]
    argv += ["--"]
    return argv


_PREFLIGHT_SCRIPT = r'''
fail=0
parent_ns=$1; shift
child_ns=$(readlink /proc/self/ns/net 2>/dev/null)
if [ -z "$child_ns" ]; then echo "VIOLATION network namespace identity unreadable"; fail=1
elif [ "$child_ns" = "$parent_ns" ]; then echo "VIOLATION network namespace shared with parent"; fail=1
fi
while IFS= read -r line; do
  name=${line%%:*}; name=${name// /}
  case "$line" in *:*) ;; *) continue;; esac
  case "$name" in "") ;; lo) ;; *) echo "VIOLATION network interface $name"; fail=1;; esac
done < /proc/net/dev
if [ "$(tail -n +2 /proc/net/route 2>/dev/null | wc -l)" != 0 ]; then echo "VIOLATION network route present"; fail=1; fi
if [ "$(tail -n +2 /proc/net/ipv6_route 2>/dev/null | grep -vc ' lo$')" != 0 ]; then echo "VIOLATION network ipv6 route present"; fail=1; fi
for p in "$@"; do
  if [ -e "$p" ] || [ -L "$p" ]; then echo "VIOLATION protected path visible $p"; fail=1; fi
done
if touch /usr/.hermes-bwrap-probe 2>/dev/null; then echo "VIOLATION /usr writable"; fail=1; fi
if command -v unshare >/dev/null && unshare -U true 2>/dev/null; then echo "VIOLATION nested user namespace allowed"; fail=1; fi
if [ -n "$PROXY_SOCKET" ]; then
  if [ ! -S "$PROXY_SOCKET" ]; then echo "VIOLATION scope proxy socket missing $PROXY_SOCKET"; fail=1; fi
  extra=$(ls -A "$(dirname "$PROXY_SOCKET")" 2>/dev/null | grep -vx "$(basename "$PROXY_SOCKET")" | head -3)
  if [ -n "$extra" ]; then echo "VIOLATION scope proxy directory holds other entries: $extra"; fail=1; fi
fi
[ "$fail" = 0 ] && echo PREFLIGHT_OK
'''

_BWRAP_LAYOUT_ERROR_RE = re.compile(
    r"Can't mkdir|Read-only file system|Permission denied|Can't bind mount|Can't create file|"
    r"Can't mount|Invalid argument|No such file or directory",
    re.IGNORECASE,
)

_PROC = "/proc"
_SELF = "self"


def _netns_identity() -> str:
    """Kernel identity of the calling process's network namespace, e.g. ``net:[4026531833]``."""
    return os.readlink(os.path.join(_PROC, _SELF, "ns", "net")).strip()


def _host_env(proxy_socket: Path | None = None) -> dict[str, str]:
    """Environment for the bwrap process itself (bwrap clears it again for the child)."""
    env = {"PATH": SANDBOX_PATH, "LANG": "C.UTF-8"}
    env["PROXY_SOCKET"] = SANDBOX_PROXY_SOCKET if proxy_socket is not None else ""
    return env


def _bash_argv(cmd_string: str, login: bool = False) -> list[str]:
    """``bash [-l] -c <cmd>`` — the argv tail every spawn-per-call backend uses."""
    return ["bash", "-l", "-c", cmd_string] if login else ["bash", "-c", cmd_string]


def _pipe_stdin(proc: subprocess.Popen, data: str) -> None:
    """Feed *data* to *proc* stdin on a daemon thread so a full pipe buffer cannot deadlock."""
    errors: list[BaseException] = []
    proc._hermes_stdin_errors = errors

    def _write() -> None:
        if proc.stdin is None:
            errors.append(RuntimeError("process stdin unavailable"))
            return
        target = getattr(proc.stdin, "buffer", proc.stdin)
        try:
            raw = data.encode("utf-8", "surrogateescape") if isinstance(data, str) else data
            written = target.write(raw)
            if written != len(raw):
                raise RuntimeError(f"short stdin write: {written} of {len(raw)} bytes")
        except (BrokenPipeError, OSError):
            pass
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)
        finally:
            try:
                target.close()
            except Exception:
                pass

    thread = threading.Thread(target=_write, daemon=True)
    proc._hermes_stdin_thread = thread
    thread.start()


def _spawn(argv: list[str], stdin_data: str | None = None, **kwargs: Any) -> subprocess.Popen:
    """Start *argv* with stdout+stderr merged into one pipe and optional stdin data."""
    proc = subprocess.Popen(
        argv,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        stdin=subprocess.PIPE if stdin_data is not None else subprocess.DEVNULL,
        text=True,
        encoding="utf-8",
        errors="replace",
        **kwargs,
    )
    if stdin_data is not None:
        _pipe_stdin(proc, stdin_data)
    return proc


# --- Standalone ABC fallbacks (when Hermes agent/tools are absent) ----------------


def env_uses_host_filesystem(env: object) -> bool:
    """Return True only when *env* declares ``uses_host_filesystem is True``."""
    return getattr(env, "uses_host_filesystem", False) is True


class StandaloneBaseEnvironment(abc.ABC):
    """Minimal ABC and standalone execution loop mirroring Hermes BaseEnvironment."""

    is_local: bool = False
    uses_host_filesystem: bool = False
    _stdin_mode: str = "pipe"

    def __init__(
        self,
        *,
        cwd: str = SANDBOX_WORKSPACE,
        timeout: int = 120,
        env: dict[str, str] | None = None,
        persist_env: bool = True,
    ) -> None:
        self.cwd = cwd
        self.timeout = int(timeout)
        self._persist_env = bool(persist_env)
        self._env_overrides = dict(env or {})
        self._session_token = uuid.uuid4().hex[:12]

    def init_session(self) -> None:
        """Initialize per-environment shell state tracking."""
        return None

    def _before_execute(self) -> None:
        return None

    @abc.abstractmethod
    def _run_bash(
        self,
        cmd_string: str,
        *,
        login: bool = False,
        timeout: int = 120,
        stdin_data: str | None = None,
    ) -> subprocess.Popen:
        raise NotImplementedError

    def _kill_process(self, proc: subprocess.Popen) -> None:
        try:
            proc.kill()
        except OSError:
            pass

    def _wait_for_process(self, proc: subprocess.Popen, *, timeout: int | None = None) -> dict[str, Any]:
        limit = self.timeout if timeout is None else timeout
        chunks: list[str] = []

        def _drain() -> None:
            if proc.stdout is None:
                return
            try:
                while True:
                    chunk = proc.stdout.read(4096)
                    if not chunk:
                        break
                    chunks.append(chunk)
            except (OSError, ValueError):
                pass

        reader = threading.Thread(target=_drain, daemon=True)
        reader.start()
        timed_out = False
        try:
            rc = proc.wait(timeout=limit)
        except subprocess.TimeoutExpired:
            timed_out = True
            self._kill_process(proc)
        finally:
            reader.join(timeout=2.0)
            if proc.stdout is not None:
                try:
                    proc.stdout.close()
                except OSError:
                    pass
        if timed_out:
            return {
                "returncode": 124,
                "output": "".join(chunks),
                "hermes_timed_out": True,
            }
        return {
            "returncode": rc,
            "output": "".join(chunks),
        }

    def execute(
        self,
        command: str,
        *,
        cwd: str | None = None,
        timeout: int | None = None,
        stdin_data: str | None = None,
        login: bool = False,
        **kwargs: Any,
    ) -> dict[str, Any]:
        """Run *command* inside the sandbox with persistent CWD and exported env vars."""
        self._before_execute()
        eff_timeout = self.timeout if timeout is None else int(timeout)
        env_file = f"{SANDBOX_TMP}/.bh_env.{self._session_token}"
        cwd_file = f"{SANDBOX_TMP}/.bh_cwd.{self._session_token}"
        target_cwd = cwd or self.cwd or SANDBOX_WORKSPACE

        if self._persist_env:
            wrapper = (
                f"if [ -f {shlex.quote(env_file)} ]; then . {shlex.quote(env_file)} 2>/dev/null || true; fi\n"
                f"if [ -f {shlex.quote(cwd_file)} ]; then cd \"$(cat {shlex.quote(cwd_file)})\" 2>/dev/null || cd {shlex.quote(target_cwd)}; "
                f"else cd {shlex.quote(target_cwd)} 2>/dev/null || cd {shlex.quote(SANDBOX_WORKSPACE)}; fi\n"
                f"{command}\n"
                f"__bh_rc=$?\n"
                f"pwd > {shlex.quote(cwd_file)} 2>/dev/null || true\n"
                f"export -p | grep -vE '^declare -x (PPID|UID|EUID|BASHOPTS|SHELLOPTS|SHLVL|PWD|OLDPWD|_)(=|$)' > {shlex.quote(env_file)} 2>/dev/null || true\n"
                f"exit $__bh_rc\n"
            )
        else:
            wrapper = f"cd {shlex.quote(target_cwd)} 2>/dev/null || cd {shlex.quote(SANDBOX_WORKSPACE)}\n{command}\n"

        proc = self._run_bash(wrapper, login=login, timeout=eff_timeout, stdin_data=stdin_data)
        result = self._wait_for_process(proc, timeout=eff_timeout)
        host_tmp = getattr(self, "host_tmp", None)
        if self._persist_env and host_tmp is not None:
            host_cwd_file = Path(host_tmp) / f".bh_cwd.{self._session_token}"
            try:
                st = os.lstat(host_cwd_file)
                if not stat.S_ISLNK(st.st_mode) and stat.S_ISREG(st.st_mode) and st.st_size <= 4096:
                    flags = (
                        os.O_RDONLY
                        | getattr(os, "O_NOFOLLOW", 0)
                        | getattr(os, "O_BINARY", 0)
                    )
                    fd = os.open(host_cwd_file, flags)
                    try:
                        raw_cwd = os.read(fd, 4096).decode("utf-8", errors="replace").strip()
                    finally:
                        os.close(fd)
                    if raw_cwd.startswith("/") and "\x00" not in raw_cwd and "\n" not in raw_cwd:
                        self.cwd = raw_cwd
            except OSError:
                pass
        return result

    @abc.abstractmethod
    def cleanup(self) -> None:
        raise NotImplementedError


class StandaloneTerminalEnvironmentProvider(abc.ABC):
    """Minimal ABC mirroring Hermes TerminalEnvironmentProvider."""

    is_remote: bool = True
    is_container: bool = True
    session_isolated_when_nonpersistent: bool = False
    supports_streams: bool = False
    serves_hosted_scopes: bool = False

    @property
    def name(self) -> str:
        return BACKEND_NAME

    @property
    def display_name(self) -> str:
        return "Bubblewrap sandbox"

    @property
    def description(self) -> str:
        return f"Run commands in a {self.display_name} environment."

    @property
    def skip_container_guards(self) -> bool:
        return self.is_container

    @property
    def cache_path_base(self) -> Optional[str]:
        return None

    @property
    def default_cwd(self) -> Optional[str]:
        return None

    @property
    def strip_env_keys(self) -> frozenset[str]:
        return frozenset()

    @property
    def env_description(self) -> str:
        return f"a {self.display_name} environment (likely Linux)"

    @abc.abstractmethod
    def is_available(self) -> bool:
        raise NotImplementedError

    def check_requirements(self, config: dict[str, Any]) -> bool:
        return self.is_available()

    def probe(self) -> tuple[str, str]:
        return ("ready", "") if self.is_available() else ("needs_setup", f"{self.display_name} is not configured.")

    def setup_instructions(self) -> list[str]:
        return []

    @abc.abstractmethod
    def create_environment(
        self,
        *,
        cwd: str,
        timeout: int,
        task_id: str = "default",
        image: Optional[str] = None,
        container_config: Optional[dict[str, Any]] = None,
        **kwargs: Any,
    ) -> Any:
        raise NotImplementedError


# --- Bubblewrap Mixins (shared by standalone classes and Hermes shim) -------------


class _BubblewrapMixin:
    """Bubblewrap environment behavior shared between standalone and Hermes subclasses."""

    is_local = False
    uses_host_filesystem = False
    _stdin_mode = "pipe"

    host_task_dir: Optional[Path] = None
    host_workspace: Optional[Path] = None
    host_home: Optional[Path] = None
    host_tmp: Optional[Path] = None
    host_workspace_source: Optional[Path] = None
    host_helpers_dir: Optional[Path] = None
    workspace_source: str = WORKSPACE_EPHEMERAL
    _persistent = False
    _cleaned = False
    _owned_task_dir = False
    _tmp_registered = False

    def __init__(
        self,
        *,
        bwrap_path: str,
        state_root: Path,
        protected: Sequence[Path],
        task_id: str,
        cwd: str,
        timeout: int,
        persistent: bool = False,
        workspace: Path | str | None = None,
        proxy_socket: Path | str | None = None,
        helpers_dir: Path | str | None = None,
    ) -> None:
        self._bwrap = str(bwrap_path)
        self._proxy_socket = self._validate_proxy_socket(proxy_socket)
        self._protected = tuple(Path(p) for p in protected)
        self._persistent = bool(persistent)
        self.task_id = task_id
        dir_name = _safe_dir_name(task_id)
        if dir_name is None:
            raise SandboxPolicyError(f"invalid task_id for sandbox directory: {task_id!r}")

        bound_workspace: Optional[Path] = None
        if workspace is not None:
            bound_workspace = check_bind_source(workspace, self._protected)
            self.workspace_source = WORKSPACE_BOUND
            self.host_workspace_source = bound_workspace
        else:
            self.workspace_source = WORKSPACE_EPHEMERAL
            self.host_workspace_source = None

        if helpers_dir is not None:
            self.host_helpers_dir = check_bind_source(helpers_dir, self._protected)
        else:
            self.host_helpers_dir = None

        state_root = check_bind_source(state_root, self._protected, must_exist=False)
        created: list[Path] = []
        task_dir: Optional[Path] = None
        reuse_state_dir = self.workspace_source == WORKSPACE_BOUND
        try:
            created += _mkdir_private(state_root)
            check_bind_source(state_root, self._protected)
            task_dir = state_root / dir_name
            if reuse_state_dir:
                self._reuse_task_dir(task_dir)
            else:
                _allocate_task_dir(task_dir, dir_name)
            self._state_root = state_root
            self.host_task_dir = check_bind_source(task_dir, self._protected)
            self._owned_task_dir = not reuse_state_dir
            self.host_workspace = self.host_task_dir / "workspace"
            self.host_home = self.host_task_dir / "home"
            self.host_tmp = self.host_task_dir / "tmp"
            with _LIVE_LOCK:
                for d in (self.host_workspace, self.host_home, self.host_tmp):
                    created += _mkdir_private(d)
                _register_tmp(self.host_tmp)
                _claim_tmp(self.host_tmp)
                self._tmp_registered = True
            self._assert_intact()
            self._preflight()
        except BaseException:
            with _LIVE_LOCK:
                self._drop_tmp_claim()
                if self._owned_task_dir and task_dir is not None:
                    created.insert(0, task_dir)
                if self.host_tmp is None or not _live_environments_for(self.host_tmp):
                    _remove_created(created)
            self.host_task_dir = None
            self._owned_task_dir = False
            raise

        super().__init__(cwd=_sandbox_cwd(cwd), timeout=timeout, env=None, persist_env=True)
        self.init_session()

    @property
    def workspace_notice(self) -> str:
        """Human-readable statement of where /workspace came from; empty when it is the real one."""
        if self.workspace_source == WORKSPACE_BOUND:
            return ""
        return (
            "/workspace is an EPHEMERAL per-task directory, not your workspace: it starts empty "
            "and is deleted with this task. Files created before this environment existed are "
            "not here. Bind a real directory explicitly to work on real files."
        )

    @property
    def _sandbox_workspace_dir(self) -> Path:
        return self.host_workspace_source or self.host_workspace  # type: ignore[return-value]

    def _build_bwrap_argv(self, *args: Any, **kwargs: Any) -> list[str]:
        return build_bwrap_argv(*args, **kwargs)

    def _argv_prefix(self) -> list[str]:
        kwargs: dict[str, Any] = {}
        if self.host_helpers_dir is not None:
            kwargs["helpers_dir"] = self.host_helpers_dir
        argv = self._build_bwrap_argv(
            self._bwrap,
            self._sandbox_workspace_dir,
            self.host_home,
            self.host_tmp,
            self.workspace_source,
            self._proxy_socket,
            **kwargs,
        )
        bind_options = {
            "--bind",
            "--bind-try",
            "--ro-bind",
            "--ro-bind-try",
            "--dev-bind",
            "--dev-bind-try",
        }
        for index, arg in enumerate(argv):
            if arg not in bind_options:
                continue
            if index + 2 >= len(argv):
                raise SandboxIsolationError("incomplete bubblewrap bind; refusing to run")
            source = Path(argv[index + 1])
            if not source.is_absolute():
                raise SandboxIsolationError("relative bubblewrap bind source; refusing to run")
            for protected in self._protected:
                for src in (Path(os.path.normpath(source)), Path(os.path.realpath(source))):
                    for denied in (Path(os.path.normpath(protected)), Path(os.path.realpath(protected))):
                        if _is_within(src, denied) or _is_within(denied, src):
                            raise SandboxIsolationError("bubblewrap bind overlaps a protected path; refusing to run")
        return argv

    @staticmethod
    def _validate_proxy_socket(value: Path | str | None) -> Optional[Path]:
        if value is None:
            return None
        path = Path(value)
        if not path.is_absolute() or ".." in path.parts:
            raise SandboxPolicyError(f"proxy socket must be an absolute path: {value!r}")
        try:
            st = os.lstat(path)
        except OSError as exc:
            raise SandboxPolicyError(f"proxy socket missing: {path}: {exc}") from None
        if not stat.S_ISSOCK(st.st_mode):
            raise SandboxPolicyError(f"proxy socket is not a socket: {path}")
        if os.name == "posix" and st.st_uid != os.getuid():
            raise SandboxPolicyError(f"proxy socket is not owned by us: {path}")
        try:
            siblings = [e for e in os.listdir(path.parent) if e != path.name]
        except OSError as exc:
            raise SandboxPolicyError(f"cannot inspect proxy socket directory: {exc}") from None
        if siblings:
            raise SandboxPolicyError(
                f"proxy socket directory must hold only the socket, found: {', '.join(sorted(siblings)[:5])}"
            )
        return path

    def _reuse_task_dir(self, task_dir: Path) -> None:
        try:
            os.mkdir(task_dir, 0o700)
            return
        except FileExistsError:
            pass
        except OSError as exc:
            raise SandboxPolicyError(f"cannot create task directory {task_dir}: {exc}") from None
        st = os.lstat(task_dir)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise SandboxPolicyError(f"task directory is not a real directory: {task_dir}")
        if os.name == "posix" and st.st_uid != os.getuid():
            raise SandboxPolicyError(f"task directory is not owned by us: {task_dir}")
        if stat.S_IMODE(st.st_mode) != 0o700:
            _chmod_mode(task_dir, 0o700)

    def _assert_intact(self) -> None:
        if self._cleaned or self.host_task_dir is None:
            raise SandboxIsolationError("sandbox environment was cleaned up")
        if not (os.path.isfile(self._bwrap) and os.access(self._bwrap, os.X_OK)):
            raise SandboxIsolationError(f"bubblewrap missing at {self._bwrap}; refusing to run")
        if self._proxy_socket is not None:
            try:
                self._validate_proxy_socket(self._proxy_socket)
            except SandboxPolicyError as exc:
                raise SandboxIsolationError(str(exc)) from None
        uid = os.getuid() if os.name == "posix" else None
        try:
            if self.host_tmp is not None:
                self.host_tmp.mkdir(parents=True, exist_ok=True)
                _chmod_mode(self.host_tmp, 0o700)
        except OSError:
            pass
        for d in (self._state_root, self.host_task_dir, self.host_workspace, self.host_home, self.host_tmp):
            try:
                st = os.lstat(d)  # type: ignore[arg-type]
            except OSError as exc:
                raise SandboxIsolationError(f"sandbox directory unusable: {d}: {exc}") from None
            if not stat.S_ISDIR(st.st_mode) or (uid is not None and st.st_uid != uid):
                raise SandboxIsolationError(f"sandbox directory replaced or not owned by us: {d}")
            try:
                check_bind_source(d, self._protected)  # type: ignore[arg-type]
            except SandboxPolicyError as exc:
                raise SandboxIsolationError(str(exc)) from None
        if self.workspace_source == WORKSPACE_BOUND:
            try:
                check_bind_source(self.host_workspace_source, self._protected)  # type: ignore[arg-type]
            except SandboxPolicyError as exc:
                raise SandboxIsolationError(str(exc)) from None
        if self.host_helpers_dir is not None:
            try:
                check_bind_source(self.host_helpers_dir, self._protected)
            except SandboxPolicyError as exc:
                raise SandboxIsolationError(str(exc)) from None

    def _preflight(self) -> None:
        checks = [str(p) for p in self._protected]
        checks += [str(Path.home()), str(self._state_root)]
        parent_ns = _netns_identity()
        env = _host_env(self._proxy_socket)
        argv = self._argv_prefix() + ["bash", "-c", _PREFLIGHT_SCRIPT, "preflight", parent_ns, *checks]
        try:
            done = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                timeout=_PREFLIGHT_TIMEOUT_S,
                env=env,
                stdin=subprocess.DEVNULL,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise SandboxUnavailableError(f"bubblewrap failed to start: {type(exc).__name__}: {exc}") from None
        violations = [line for line in done.stdout.splitlines() if line.startswith("VIOLATION")]
        if violations:
            raise SandboxIsolationError("sandbox preflight failed: " + "; ".join(violations))
        if done.returncode != 0 or "PREFLIGHT_OK" not in done.stdout:
            detail = (done.stderr or done.stdout).strip()[-400:]
            if _BWRAP_LAYOUT_ERROR_RE.search(detail):
                exposed = [p for p in checks if p in detail] or checks
                raise SandboxIsolationError(
                    "sandbox preflight could not run: isolation unverified, refusing to run "
                    f"(rc={done.returncode}); protected path(s) not verified absent: "
                    f"{', '.join(exposed)}: {detail}"
                )
            raise SandboxUnavailableError(f"sandbox preflight did not complete (rc={done.returncode}): {detail}")

    def _before_execute(self) -> None:
        self._assert_intact()

    def _run_bash(
        self,
        cmd_string: str,
        *,
        login: bool = False,
        timeout: int = 120,
        stdin_data: str | None = None,
    ) -> subprocess.Popen:
        self._assert_intact()
        argv = self._argv_prefix() + _bash_argv(cmd_string, login)
        try:
            return _spawn(
                argv,
                stdin_data,
                env=_host_env(self._proxy_socket),
                start_new_session=(os.name == "posix"),
            )
        except OSError as exc:
            raise SandboxIsolationError(f"bubblewrap failed to start: {exc}") from None

    def _wait_for_process(self, proc: subprocess.Popen, *args: Any, **kwargs: Any) -> dict[str, Any]:
        result = super()._wait_for_process(proc, *args, **kwargs)  # type: ignore[misc]
        if result.get("hermes_timed_out") or result.get("hermes_interrupted"):
            if proc.stdout is not None:
                proc.stdout.close()
        return result

    def _kill_process(self, proc: subprocess.Popen) -> None:
        killpg = getattr(os, "killpg", None)
        killed = False
        if killpg is not None:
            try:
                killpg(proc.pid, getattr(signal, "SIGKILL", signal.SIGTERM))
                killed = True
            except (ProcessLookupError, PermissionError, OSError):
                pass
        if not killed:
            try:
                proc.kill()
            except (ProcessLookupError, PermissionError, OSError):
                pass
        try:
            proc.wait(timeout=5)
        except Exception:
            pass

    def _drop_tmp_claim(self) -> None:
        if self._tmp_registered and self.host_tmp is not None:
            _unregister_tmp(self.host_tmp)
            if not _live_environments_for(self.host_tmp):
                _release_tmp(self.host_tmp)
            self._tmp_registered = False

    def cleanup(self) -> None:
        with _LIVE_LOCK:
            if self._cleaned or self.host_task_dir is None:
                return
            self._cleaned = True
            task_dir = self.host_task_dir
            if task_dir.parent != self._state_root or task_dir.is_symlink():
                if self._tmp_registered:
                    _unregister_tmp(self.host_tmp)
                    self._tmp_registered = False
                return
            try:
                if self._persistent or not self._owned_task_dir:
                    self._remove_tmp_if_unused()
                else:
                    shutil.rmtree(task_dir, ignore_errors=True)
            finally:
                self._drop_tmp_claim()

    def _remove_tmp_if_unused(self) -> None:
        if self.host_tmp is None:
            return
        try:
            if _live_environments_for(self.host_tmp) > 1 or not self.host_tmp.is_dir():
                return
            others = _live_holders(self.host_tmp, exclude=os.getpid())
            if others:
                return
            shutil.rmtree(self.host_tmp, ignore_errors=True)
        except OSError:
            pass


class BubblewrapEnvironment(_BubblewrapMixin, StandaloneBaseEnvironment):
    """Standalone Bubblewrap terminal environment with zero Hermes dependencies."""


def _sandbox_cwd(cwd: Any) -> str:
    """Only in-sandbox paths are meaningful; host-looking paths fall back to /workspace."""
    if cwd == "~":
        return SANDBOX_HOME
    if isinstance(cwd, str) and cwd.startswith("/"):
        norm = os.path.normpath(cwd)
        for root in (SANDBOX_WORKSPACE, SANDBOX_HOME):
            if norm == root or norm.startswith(root + "/"):
                return norm
        if norm == SANDBOX_TMP or (norm.startswith(SANDBOX_TMP + "/") and not os.path.lexists(norm)):
            return norm
    return SANDBOX_WORKSPACE


_LIVE_TMP: dict[str, int] = {}
_LIVE_LOCK = threading.RLock()


def _register_tmp(tmp: Path) -> None:
    with _LIVE_LOCK:
        _LIVE_TMP[str(tmp)] = _LIVE_TMP.get(str(tmp), 0) + 1


def _unregister_tmp(tmp: Path) -> None:
    with _LIVE_LOCK:
        key = str(tmp)
        remaining = _LIVE_TMP.get(key, 0) - 1
        if remaining > 0:
            _LIVE_TMP[key] = remaining
        else:
            _LIVE_TMP.pop(key, None)


def _live_environments_for(tmp: Path) -> int:
    with _LIVE_LOCK:
        return _LIVE_TMP.get(str(tmp), 0)


def _live_holders(tmp: Path, exclude: int | None = None) -> list[int]:
    live: list[int] = []
    try:
        entries = list(Path(tmp).glob(".in-use.*"))
    except OSError:
        return live
    for entry in entries:
        try:
            pid = int(entry.name.rsplit(".", 1)[1])
        except (IndexError, ValueError):
            continue
        if pid == exclude:
            continue
        if _pid_alive(pid):
            live.append(pid)
        else:
            try:
                entry.unlink()
            except OSError:
                pass
    return live


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "posix":
        try:
            os.kill(pid, 0)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        except OSError:
            return False
    if os.name == "nt":
        try:
            import ctypes

            windll = getattr(ctypes, "windll", None)
            if windll is None:
                return False
            handle = windll.kernel32.OpenProcess(0x1000, False, int(pid))
            if not handle:
                return False
            try:
                code = ctypes.c_ulong()
                if not windll.kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                    return False
                return code.value == 259  # STILL_ACTIVE
            finally:
                windll.kernel32.CloseHandle(handle)
        except (AttributeError, OSError, ValueError):
            return False
    return False


def _claim_tmp(tmp: Path) -> None:
    try:
        Path(tmp).mkdir(parents=True, exist_ok=True)
        (Path(tmp) / f".in-use.{os.getpid()}").write_text("", encoding="utf-8")
    except OSError:
        pass


def _release_tmp(tmp: Path) -> None:
    try:
        (Path(tmp) / f".in-use.{os.getpid()}").unlink()
    except OSError:
        pass


def _mkdir_private(path: Path) -> list[Path]:
    missing = []
    p = path
    while not os.path.lexists(p):
        missing.append(p)
        p = p.parent
    made: list[Path] = []
    for d in reversed(missing):
        try:
            os.mkdir(d, 0o700)
        except FileExistsError:
            continue
        made.append(d)
    if os.path.islink(path) or not os.path.isdir(path):
        raise SandboxPolicyError(f"not a real directory: {path}")
    return made


def _allocate_task_dir(task_dir: Path, task_id: str) -> None:
    try:
        os.mkdir(task_dir, 0o700)
    except FileExistsError:
        raise SandboxPolicyError(
            f"task directory already exists for task_id {task_id!r}: {task_dir}; refusing to "
            "reuse, replace or remove it (persistent task state is never silently resumed)"
        ) from None
    except OSError as exc:
        raise SandboxPolicyError(f"cannot create task directory for task_id {task_id!r}: {exc}") from None
    st = os.lstat(task_dir)
    if not stat.S_ISDIR(st.st_mode) or os.path.islink(task_dir):
        raise SandboxPolicyError(f"task directory is not a real directory: {task_dir}")
    if stat.S_IMODE(st.st_mode) != 0o700:
        _chmod_mode(task_dir, 0o700)


def _remove_created(created: Iterable[Path]) -> None:
    for path in reversed(list(created)):
        try:
            if os.path.islink(path) or not os.path.isdir(path):
                continue
            os.rmdir(path)
        except OSError:
            pass


_UNSAFE_ID_CHARS = ("/", "\\", "\x00", "\n", "\r")


def _safe_dir_name(task_id: str) -> Optional[str]:
    if not isinstance(task_id, str) or not task_id:
        return None
    if any(ch in task_id for ch in _UNSAFE_ID_CHARS) or task_id in (".", ".."):
        return None
    if _TASK_ID_RE.fullmatch(task_id):
        return task_id
    if ":" not in task_id:
        return None
    digest = hashlib.sha256(task_id.encode("utf-8", "surrogateescape")).hexdigest()[:16]
    budget = 64 - len(digest) - 1
    stem = re.sub(r"[^A-Za-z0-9._-]+", "-", task_id).strip("-.")[:budget] or "task"
    candidate = f"{stem}-{digest}"
    if not _TASK_ID_RE.fullmatch(candidate) or stem.startswith((".", "-")):
        return None
    return candidate


class _BubblewrapProviderMixin:
    """Bubblewrap provider behavior shared between standalone and Hermes subclasses."""

    is_remote = True
    is_container = True
    supports_streams = False
    session_isolated_when_nonpersistent = True

    registered_mode: bool = False
    _environment_cls: type[Any] = BubblewrapEnvironment

    def __init__(
        self,
        *,
        state_root: Path | str | None = None,
        protected_paths: Iterable[Path | str] | None = None,
        bwrap_path: str | None = None,
        workspace: Path | str | None = None,
        workspace_root: Path | str | None = None,
        scope_proxy_socket: Path | str | None = None,
        helpers_dir: Path | str | None = None,
    ) -> None:
        self.bwrap_path = str(bwrap_path or DEFAULT_BWRAP)
        self.state_root = Path(state_root) if state_root is not None else default_state_root()
        self.protected_paths = tuple(
            Path(p) for p in (protected_paths if protected_paths is not None else default_protected_paths())
        )
        self.workspace = Path(workspace) if workspace is not None else None
        self.workspace_root = Path(workspace_root) if workspace_root is not None else None
        self.scope_proxy_socket = Path(scope_proxy_socket) if scope_proxy_socket is not None else None
        self.helpers_dir = Path(helpers_dir) if helpers_dir is not None else None

    @classmethod
    def registered(cls, ctx: Any) -> Any:
        configured = ctx.get_config(WORKSPACE_SETTING, None)
        workspace: Optional[Path] = None
        if isinstance(configured, str) and configured.strip():
            workspace = Path(configured.strip()).expanduser()
        root = ctx.get_config(WORKSPACE_ROOT_SETTING, None)
        workspace_root: Optional[Path] = None
        if isinstance(root, str) and root.strip():
            workspace_root = Path(root.strip()).expanduser()
        proxy = ctx.get_config(PROXY_SOCKET_SETTING, None)
        proxy_socket: Optional[Path] = None
        if isinstance(proxy, str) and proxy.strip():
            proxy_socket = Path(proxy.strip()).expanduser()
        helpers = ctx.get_config(HELPERS_SETTING, None)
        helpers_dir: Optional[Path] = None
        if isinstance(helpers, str) and helpers.strip():
            helpers_dir = Path(helpers.strip()).expanduser()
        provider = cls(
            workspace=workspace,
            workspace_root=workspace_root,
            scope_proxy_socket=proxy_socket,
            helpers_dir=helpers_dir,
        )
        provider.registered_mode = True
        return provider

    def _missing_workspace_reason(self) -> str:
        return (
            f"the {BACKEND_NAME} backend is registered as a Hermes plugin and requires an "
            f"explicit workspace: set plugins.entries.bwrap-sandbox.settings.{WORKSPACE_SETTING} "
            f"to an existing host directory, or {WORKSPACE_ROOT_SETTING} to the root under which "
            "each dispatched worker's own case directory is bound. Hermes does not forward "
            "host_cwd to plugin backends, so without one of these the only workspace available "
            "would be an empty per-task directory; refusing instead of silently creating one."
        )

    def _bindable_workspace(self, cwd: str, task_id: str | None = None) -> Optional[Path]:
        if self.workspace_root is None or not isinstance(cwd, str) or not cwd.startswith("/"):
            return None
        root = Path(os.path.normpath(self.workspace_root))
        card_ws = os.environ.get(KANBAN_WORKSPACE_ENV)
        if isinstance(card_ws, str) and card_ws.strip():
            candidate = Path(os.path.normpath(card_ws.strip()))
            if _is_within(candidate, root) and candidate != root and os.path.isdir(candidate):
                try:
                    check_bind_source(candidate, self.protected_paths)
                except SandboxPolicyError:
                    return None
                return candidate
        raw = Path(os.path.normpath(cwd))
        try:
            if raw == root or raw == Path(SANDBOX_WORKSPACE):
                name = _safe_dir_name(task_id or "")
                if name is None:
                    return None
                raw = root / name
                if not os.path.lexists(raw):
                    os.mkdir(raw, 0o700)
            if not _is_within(raw, root) or raw == root:
                return None
            if os.path.realpath(raw) != str(raw):
                return None
            if not os.path.isdir(raw):
                return None
            check_bind_source(raw, self.protected_paths)
        except (SandboxPolicyError, OSError):
            return None
        return raw

    @property
    def name(self) -> str:
        return BACKEND_NAME

    @property
    def display_name(self) -> str:
        return "Bubblewrap sandbox"

    @property
    def skip_container_guards(self) -> bool:
        return False

    @property
    def default_cwd(self) -> Optional[str]:
        return SANDBOX_WORKSPACE

    @property
    def env_description(self) -> str:
        return "a Bubblewrap sandbox (Linux, no network, only /workspace writable)"

    def is_available(self) -> bool:
        return os.path.isfile(self.bwrap_path) and os.access(self.bwrap_path, os.X_OK)

    def check_requirements(self, config: dict[str, Any]) -> bool:
        if not self.is_available():
            return False
        if self.registered_mode and self.workspace is None and self.workspace_root is None:
            return False
        try:
            probe_argv = [
                self.bwrap_path,
                "--unshare-all",
                "--unshare-user",
                "--disable-userns",
                "--ro-bind",
                "/usr",
                "/usr",
            ]
            for link in USR_MERGE_LINKS:
                if os.path.islink(link):
                    probe_argv += ["--symlink", os.readlink(link), link]
                elif os.path.isdir(link):
                    probe_argv += ["--ro-bind", link, link]
            probe_argv += ["--", "/usr/bin/true"]
            done = subprocess.run(
                probe_argv,
                capture_output=True,
                timeout=10,
                env=_host_env(),
                stdin=subprocess.DEVNULL,
            )
            return done.returncode == 0
        except (OSError, subprocess.SubprocessError):
            return False

    def probe(self) -> tuple[str, str]:
        if not self.is_available():
            return ("unavailable", f"bubblewrap not found at {self.bwrap_path}")
        if self.registered_mode and self.workspace is None and self.workspace_root is None:
            return ("needs_setup", self._missing_workspace_reason())
        if self.registered_mode and self.workspace is None:
            return ("ready", f"no network; each worker's case dir under {self.workspace_root} bound at /workspace")
        return ("ready", "no network; /workspace only")

    def setup_instructions(self) -> list[str]:
        lines = [
            "Install bubblewrap (apt install bubblewrap) and allow unprivileged user namespaces.",
            f"Per-task directories live under {self.state_root}; commands have no network access.",
        ]
        if self.registered_mode:
            lines.append(
                f"Required: set plugins.entries.bwrap-sandbox.settings.{WORKSPACE_SETTING} to "
                f"the existing host directory to bind at /workspace, or "
                f"{WORKSPACE_ROOT_SETTING} to the root under which each dispatched worker's "
                "own case directory is bound. Without one of them this backend refuses to "
                "create an environment (Hermes does not forward host_cwd to plugin backends)."
            )
        else:
            lines.append(
                "Set a workspace explicitly to work on real files: without one, /workspace is an "
                "empty per-task directory that is deleted with the task (the environment "
                "reports HERMES_SANDBOX_WORKSPACE_SOURCE=ephemeral)."
            )
        return lines

    def create_environment(
        self,
        *,
        cwd: str,
        timeout: int,
        task_id: str = "default",
        image: Optional[str] = None,
        container_config: Optional[dict[str, Any]] = None,
        workspace: Path | str | None = None,
        helpers_dir: Path | str | None = None,
        **kwargs: Any,
    ) -> Any:
        if not self.is_available():
            raise SandboxUnavailableError(
                f"bubblewrap not found at {self.bwrap_path}; refusing to run unsandboxed"
            )
        cc = container_config or {}
        target = workspace if workspace is not None else self.workspace
        if target is None and self.registered_mode:
            target = self._bindable_workspace(cwd, task_id)
        if self.registered_mode and target is None:
            raise SandboxPolicyError(self._missing_workspace_reason())
        proxy_socket = _per_case_proxy_socket(target) or self.scope_proxy_socket
        effective_helpers = helpers_dir if helpers_dir is not None else self.helpers_dir
        env_kwargs: dict[str, Any] = {
            "bwrap_path": self.bwrap_path,
            "state_root": self.state_root,
            "protected": self.protected_paths,
            "task_id": task_id,
            "cwd": cwd,
            "timeout": timeout,
            "persistent": bool(cc.get("container_persistent", False)),
            "workspace": target,
            "proxy_socket": proxy_socket,
        }
        if effective_helpers is not None:
            env_kwargs["helpers_dir"] = effective_helpers
        return self._environment_cls(**env_kwargs)


class BubblewrapProvider(_BubblewrapProviderMixin, StandaloneTerminalEnvironmentProvider):
    """Standalone Bubblewrap provider with zero Hermes dependencies."""


def _per_case_proxy_socket(workspace: Path | str | None) -> Optional[Path]:
    if workspace is None:
        return None
    try:
        case_dir = Path(workspace)
        name = case_dir.name
        if not name.startswith("research-"):
            return None
        state = case_dir.parent.parent / "state" / "researcher-proxies"
        run = state / "run"
        safe = "".join(ch if ch.isalnum() or ch in "-_" else "-" for ch in name)
        directory = run / safe
        if len(str(directory / "proxy.sock")) > 96:
            digest = hashlib.sha1(safe.encode("utf-8")).hexdigest()[:10]
            keep = 96 - len(str(run)) - len("proxy.sock") - len(digest) - 3
            directory = run / f"{safe[:max(8, keep)]}-{digest}"
        sock = directory / "proxy.sock"
        return sock if stat.S_ISSOCK(os.lstat(sock).st_mode) else None
    except (OSError, ValueError):
        return None


def register(ctx: Any) -> None:
    """Plugin entry point registering the fail-closed Bubblewrap provider."""
    ctx.register_terminal_environment_provider(BubblewrapProvider.registered(ctx))
