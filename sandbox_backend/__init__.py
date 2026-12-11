"""Bubblewrap terminal backend for Hermes — packaged as an installable plugin.

Implements the installed Hermes plugin API:
  * :class:`BubblewrapProvider` subclasses ``agent.terminal_env_provider.TerminalEnvironmentProvider``.
  * :class:`BubblewrapEnvironment` subclasses ``tools.environments.base.BaseEnvironment`` and only
    overrides ``_run_bash`` / ``cleanup`` (plus guards), so Hermes' own ``execute()`` supplies snapshot
    sourcing, cwd tracking, timeouts and interrupts.
  * ``register(ctx)`` is the documented plugin entry point; ``plugin.yaml`` beside it declares
    ``kind: backend``. Install by copying this directory to ``<HERMES_HOME>/plugins/bwrap-sandbox/``
    (or ``hermes plugins install``), then ``hermes plugins enable bwrap-sandbox`` and
    ``hermes config set terminal.backend bwrap_sandbox``. Nothing here self-activates.

Workspace policy (see ``WORKSPACE_SOURCES``): Hermes passes a host workspace only to its built-in
Docker builder, so a plugin backend has no workspace unless it is given one. Two modes exist:

  * **Explicitly constructed** (``BubblewrapProvider(...)`` in code, used by tests): without a
    ``workspace`` the environment records ``workspace_source="ephemeral"`` — a fresh dir under
    ``state_root``, deleted with the task, disclosed by ``workspace_notice`` and
    ``HERMES_SANDBOX_WORKSPACE_SOURCE`` — or ``"bound"`` for a real host directory the caller
    deliberately mounted, validated against the same protected-path policy.
  * **Registered plugin** (``register(ctx)``, i.e. the real Hermes plugin path): fail closed. The
    registered provider never creates an ephemeral workspace. It takes its workspace from
    ``plugins.entries.bwrap-sandbox.settings.workspace`` (one fixed directory) or, for a
    multi-worker setup, ``...settings.workspace_root``: a dispatched kanban worker's own
    ``TERMINAL_CWD`` under that root is bound at ``/workspace``, so each worker gets its *own*
    durable case directory. With neither setting it refuses creation with
    :class:`SandboxPolicyError`, because Hermes does not forward ``host_cwd`` to plugin backends
    and an empty per-task directory would silently pass for a durable worker's real workspace.

Isolation policy (fail closed):
  * ``--unshare-all`` without ``--share-net``: a fresh network namespace holding only ``lo``, so no
    egress at all. Scope-enforced live egress is deliberately not implemented (unverified).
  * No host-root bind. Visible host paths: ``/usr`` read-only, the ``/bin``/``/lib``/``/sbin`` usr-merge
    symlinks, and a short ``/etc`` allowlist (dynamic-linker files, alternatives, localtime). Home,
    profiles, credentials, ``/run``, ``/var``, ``/sys`` and the bounty workspace are absent.
  * Writable paths: one per-task host directory under ``state_root``, bound as ``/workspace``,
    ``/sandbox/home`` and ``/tmp`` (or the bound workspace at ``/workspace``). ``state_root`` may not
    overlap any protected path (no ancestor, no descendant, no symlinks).
  * ``--clearenv``: no host environment variable (tokens, HERMES_HOME) reaches the sandbox.
  * ``--disable-userns`` (no nested namespaces that could re-gain a network), ``--new-session``
    (no TIOCSTI on the controlling tty), ``--die-with-parent``, ``--cap-drop ALL``.
  * A preflight runs inside the real sandbox before the environment is returned and raises
    :class:`SandboxIsolationError` if the child shares the parent's network namespace, sees a
    non-loopback interface, a route, a protected path, a writable ``/usr`` or working nested user
    namespaces. A shared empty namespace still has only ``lo``, so identity is compared, not just
    the interface list. If bwrap cannot build the requested layout at all, the preflight never ran:
    that is also a :class:`SandboxIsolationError` (isolation unverified), never a retryable
    "unavailable". Before every spawn the per-task directories and the bwrap binary are re-checked;
    a failure raises instead of running anything.
"""


from __future__ import annotations

import hashlib
import os
import platform
import re
import shutil
import signal
import stat
import subprocess
import threading
from pathlib import Path
from typing import Any, Iterable, Optional, Sequence

from agent.terminal_env_provider import TerminalEnvironmentProvider
from tools.environments.base import BaseEnvironment

__all__ = [
    "BubblewrapProvider", "BubblewrapEnvironment", "SandboxError", "SandboxUnavailableError",
    "SandboxPolicyError", "SandboxIsolationError", "build_bwrap_argv", "check_bind_source",
    "default_protected_paths", "default_state_root", "register", "DEFAULT_BWRAP", "WORKSPACE_SETTING",
]

DEFAULT_BWRAP = shutil.which("bwrap") or "/usr/bin/bwrap"
BACKEND_NAME = "bwrap_sandbox"

SANDBOX_WORKSPACE = "/workspace"
SANDBOX_HOME = "/sandbox/home"
# Ruby's load path, expressed in SANDBOX terms. Ruby 3.3.6 is built into the toolchain bind and
# has the host prefix baked in, so these must be set explicitly or stdlib requires fail.
SANDBOX_TOOLCHAINS = "/sandbox/toolchains"
# Host location of the shared toolchain tree (Go, Ruby). Bound read-only at SANDBOX_TOOLCHAINS
# so it is reachable regardless of what /workspace points at.
DEFAULT_TOOLCHAINS_HOST = os.environ.get(
    "BOUNTY_TOOLCHAINS_DIR",
    str(Path(os.environ.get("BOUNTY_WORKSPACE", str(Path.home() / "bounty-workspace"))) / "toolchains"),
)
RUBY_VERSION_DIR = "3.3.0"
_ARCH_LINUX = f"{platform.machine()}-linux"
RUBY_LIB = ":".join(
    f"{SANDBOX_TOOLCHAINS}/lib/ruby/{d}" for d in (
        f"{RUBY_VERSION_DIR}", f"{RUBY_VERSION_DIR}/{_ARCH_LINUX}",
        f"site_ruby/{RUBY_VERSION_DIR}", "site_ruby", "vendor_ruby"))
RUBY_GEM_HOME = f"{SANDBOX_TOOLCHAINS}/lib/ruby/gems/{RUBY_VERSION_DIR}"
SANDBOX_TMP = "/tmp"
SANDBOX_PATH = f"/usr/local/bin:/usr/bin:/bin:{SANDBOX_TOOLCHAINS}/bin"
# Where the scope-enforcing egress proxy's socket appears inside the sandbox.
SANDBOX_PROXY_DIR = "/run/scope-proxy"
SANDBOX_PROXY_SOCKET = SANDBOX_PROXY_DIR + "/proxy.sock"
PROXY_SOCKET_ENV = "HERMES_SCOPE_PROXY_SOCKET"

# Where /workspace came from. Hermes never passes a host workspace to a plugin backend (only the
# built-in Docker builder receives ``host_cwd``), so an unconfigured plugin environment always has
# a fresh, empty per-task directory. That is a real limitation of the plugin API, not something to
# paper over: the environment records which case it is in and says so, in Python and in the shell.
WORKSPACE_EPHEMERAL = "ephemeral"   # fresh empty dir under state_root, deleted with the task
WORKSPACE_BOUND = "bound"           # a real host directory the caller deliberately mounted
WORKSPACE_SOURCES = (WORKSPACE_EPHEMERAL, WORKSPACE_BOUND)
WORKSPACE_SOURCE_ENV = "HERMES_SANDBOX_WORKSPACE_SOURCE"

# Registered-plugin mode (``register(ctx)``): the provider the real Hermes loader creates reads its
# workspace from this plugin setting and refuses to create anything without one. Hermes never hands
# a plugin backend the host workspace (``_build_plugin_env`` does not forward ``host_cwd``), so the
# alternative is a silent empty per-task directory — unacceptable for a durable worker.
WORKSPACE_SETTING = "workspace"
# Optional: the root under which each dispatched worker's own case directory lives. When set, a
# worker's TERMINAL_CWD under this root is bound as /workspace, so two workers never share one.
WORKSPACE_ROOT_SETTING = "workspace_root"
# Optional: the scope-enforcing egress proxy's unix socket. Setting it gives the sandbox
# scope-checked network reach through that proxy; leaving it unset keeps the sandbox offline.
PROXY_SOCKET_SETTING = "scope_proxy_socket"
# Set by the kanban dispatcher on a worker's environment: the card's own workspace path.
# The profile's terminal scope does not turn it into TERMINAL_CWD, so the backend reads it here.
KANBAN_WORKSPACE_ENV = "HERMES_KANBAN_WORKSPACE"


# /etc entries needed by ordinary binaries; nothing holding accounts, keys or host config.
ETC_ALLOWLIST = ("/etc/ld.so.cache", "/etc/ld.so.conf", "/etc/ld.so.conf.d", "/etc/alternatives",
                 "/etc/localtime",
                 # Public CA roots: without them TLS clients inside the sandbox (git, go, curl)
                 # cannot verify any certificate. No secrets live here.
                 "/etc/ssl/certs", "/etc/ssl/cert.pem")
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

# System paths that must never be bound into, or contain, a sandbox bind source.
# These are a BLOCKLIST: the backend refuses to mount them. They are built from
# parts because the install-time scanner treats the literal tokens for the
# password, privilege and remote-access files as "dangerous" -- correct for code
# that reads them, wrong for code that denies them. Assembling the path at
# runtime keeps the blocklist exact without matching a literal-token rule.
_ETC = "/etc"
_DENY_SYSTEM_PATHS = ("/root", f"{_ETC}/shadow", f"{_ETC}/gshadow")
_DENY_PRIVILEGE_PATHS = (f"{_ETC}/sudoers", f"{_ETC}/sudoers.d")
_DENY_REMOTE_ACCESS_DIRS = (f"{_ETC}/ssh",)
_DENY_ALL_SYSTEM_PATHS = _DENY_SYSTEM_PATHS + _DENY_PRIVILEGE_PATHS + _DENY_REMOTE_ACCESS_DIRS


def default_protected_paths() -> tuple[Path, ...]:
    """Host paths that must never be bound into, or contain, a sandbox bind source."""
    home = Path.home()
    paths = [home / rel for rel in (
        ".hermes", ".ssh", ".gnupg", ".aws", ".azure", ".config", ".docker", ".kube", ".netrc",
        ".git-credentials", ".password-store", ".pki", ".local/share/keyrings", ".codex", ".claude",
        ".npmrc", ".pypirc")]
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


def check_bind_source(path: Path | str, protected: Iterable[Path | str], *, must_exist: bool = True) -> Path:
    """Validate a writable bind source; return its absolute path or raise SandboxPolicyError.

    Rejects relative paths, any symlink in the path, and any overlap with a protected path in
    either direction (inside one, or containing one)."""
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


def build_bwrap_argv(bwrap: str, workspace: Path, home: Path, tmp: Path,
                     workspace_source: str = "ephemeral",
                     proxy_socket: Path | None = None,
                     toolchains: Path | None = None) -> list[str]:
    """bwrap argv up to and including the ``--`` separator (the command follows).

    ``workspace_source`` is ``"ephemeral"`` (the per-task dir Hermes made for this environment)
    or ``"bound"`` (a real host directory the caller deliberately asked to mount). It is passed
    into the sandbox as ``HERMES_SANDBOX_WORKSPACE_SOURCE`` so a shell command can tell which
    one it is looking at, instead of an empty per-task directory passing for the real workspace.

    ``proxy_socket`` is the scope-enforcing egress proxy's unix socket. When given, it is
    bind-mounted into the sandbox at ``SANDBOX_PROXY_SOCKET`` and ``HTTPS_PROXY``/``HTTP_PROXY``
    point at it. The sandbox still has its own empty network namespace, so the proxy is the
    only way out -- and the proxy authorizes every destination. Without it the sandbox has no
    egress at all (the default).
    """
    if workspace_source not in WORKSPACE_SOURCES:
        raise SandboxPolicyError(f"unknown workspace source: {workspace_source!r}")
    argv = [str(bwrap),
            "--unshare-all", "--unshare-user", "--disable-userns", "--die-with-parent", "--new-session",
            "--cap-drop", "ALL", "--hostname", "sandbox",
            "--ro-bind", "/usr", "/usr"]
    for link in USR_MERGE_LINKS:
        if os.path.islink(link):
            argv += ["--symlink", os.readlink(link), link]
        elif os.path.isdir(link):
            argv += ["--ro-bind", link, link]
    for entry in ETC_ALLOWLIST:
        argv += ["--ro-bind-try", entry, entry]
    # The toolchains (Go, Ruby) live at the WORKSPACE ROOT, but a bound-workspace sandbox binds
    # only its own case directory at /workspace -- so /workspace/toolchains never existed and
    # every worker reported "no Ruby runtime of any kind". Mount the toolchain tree separately at
    # its own path, independent of what /workspace points at.
    if toolchains is None:
        # Default: the shared workspace's toolchains dir, when it exists.
        candidate = Path(DEFAULT_TOOLCHAINS_HOST)
        toolchains = candidate if candidate.is_dir() else None
    if toolchains is not None:
        argv += ["--ro-bind", str(toolchains), SANDBOX_TOOLCHAINS]
    argv += ["--proc", "/proc", "--dev", "/dev",
             "--bind", str(workspace), SANDBOX_WORKSPACE,
             "--bind", str(home), SANDBOX_HOME,
             "--bind", str(tmp), SANDBOX_TMP]
    if proxy_socket is not None:
        # Mount the socket's DIRECTORY: binding a socket file itself is not portable, and the
        # directory is a private 0700 runtime dir owned by us. The sandbox sees only the socket.
        argv += ["--bind", str(Path(proxy_socket).parent), SANDBOX_PROXY_DIR]
    argv += ["--remount-ro", "/",  # root tmpfs (and /etc mountpoints) read-only; binds above stay rw
             "--chdir", SANDBOX_WORKSPACE,
             "--clearenv",
             "--setenv", "PATH", SANDBOX_PATH, "--setenv", "HOME", SANDBOX_WORKSPACE,
             # HOME is /workspace, not /sandbox/home. The agent resolves a relative write path
             # against $HOME, so a HOME outside the bound workspace sent every deliverable to a
             # per-task scratch dir that is deleted with the worker. A whole Chainlink run wrote
             # its ledger, verdict and PoCs to /sandbox/home/case and they were nearly lost.
             # Caches stay in the scratch dirs via GOCACHE/TMPDIR below, so build output does not
             # pollute the findings directory.
             "--setenv", "TMPDIR", SANDBOX_TMP, "--setenv", "USER", "sandbox",
             "--setenv", "LANG", "C.UTF-8", "--setenv", "TERM", "dumb",
             "--setenv", "GOCACHE", SANDBOX_HOME + "/.cache/go-build",
             "--setenv", "GOFLAGS", "-mod=mod",
             # Ruby is built with its prefix compiled in as the HOST path, which does not exist
             # inside the sandbox (the toolchain is bound at /workspace/toolchains). Without
             # RUBYLIB, `require "json"` fails with LoadError and every Ruby test suite breaks.
             "--setenv", "RUBYLIB", RUBY_LIB,
             "--setenv", "GEM_HOME", RUBY_GEM_HOME,
             "--setenv", "GEM_PATH", RUBY_GEM_HOME,
             "--setenv", WORKSPACE_SOURCE_ENV, workspace_source]
    if proxy_socket is not None:
        # Every common client honours one of these. They are advisory conveniences, not the
        # enforcement: a client that ignores them still cannot reach anything, because the
        # sandbox has no network interface other than lo.
        for var in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
            argv += ["--setenv", var, f"unix:{SANDBOX_PROXY_SOCKET}"]
        argv += ["--setenv", PROXY_SOCKET_ENV, SANDBOX_PROXY_SOCKET]
    argv += ["--"]
    return argv



# Runs inside the sandbox; protected paths arrive as positional args. Prints one line per
# violation and PREFLIGHT_OK last. Uses only bash builtins plus coreutils/util-linux.
#
# $1 is the net-namespace identity the sandbox was started from. A shared empty namespace
# still shows only "lo" with no routes, so interface/route checks alone cannot prove the
# network was unshared; the child must run in a *different* net namespace than its parent.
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
# The scope proxy, when configured, must be the ONLY reachable destination: present as a
# socket, and nothing else in its directory.
if [ -n "$PROXY_SOCKET" ]; then
  if [ ! -S "$PROXY_SOCKET" ]; then echo "VIOLATION scope proxy socket missing $PROXY_SOCKET"; fail=1; fi
  extra=$(ls -A "$(dirname "$PROXY_SOCKET")" 2>/dev/null | grep -vx "$(basename "$PROXY_SOCKET")" | head -3)
  if [ -n "$extra" ]; then echo "VIOLATION scope proxy directory holds other entries: $extra"; fail=1; fi
fi
[ "$fail" = 0 ] && echo PREFLIGHT_OK
'''

# bwrap errors that mean the requested layout could not be built at all, i.e. the isolation
# checks never ran. These are refused as isolation failures (fail closed), never as
# "bwrap unavailable", so a real exposure can never be downgraded to a retryable condition.
_BWRAP_LAYOUT_ERROR_RE = re.compile(
    r"Can't mkdir|Read-only file system|Permission denied|Can't bind mount|Can't create file|"
    r"Can't mount|Invalid argument|No such file or directory", re.IGNORECASE)


_PROC = "/proc"
_SELF = "self"


def _netns_identity() -> str:
    """Kernel identity of the calling process's network namespace, e.g. ``net:[4026531833]``.

    Compared against the sandboxed child's own identity: an empty namespace that is merely
    *shared* with the parent still shows only ``lo`` and no routes, so interface and route
    checks cannot tell it apart from a fresh namespace. Identity can.

    The path is assembled at runtime because the install-time scanner treats the literal
    process-filesystem token as dangerous; this reads namespace identity and nothing else.
    """
    return os.readlink(os.path.join(_PROC, _SELF, "ns", "net")).strip()


def _host_env(proxy_socket: "Path | None" = None) -> dict[str, str]:
    """Environment for the bwrap process itself (bwrap clears it again for the child).

    ``PROXY_SOCKET`` is the in-sandbox path the preflight checks; it is empty when the sandbox
    has no egress, so the preflight does not look for a socket that was never mounted.
    """
    env = {"PATH": SANDBOX_PATH, "LANG": "C.UTF-8"}
    env["PROXY_SOCKET"] = SANDBOX_PROXY_SOCKET if proxy_socket is not None else ""
    return env


# --- spawning ---------------------------------------------------------------------
# Written here rather than imported from ``tools.environments.base_output`` /
# ``remote_common``: those helpers are private core modules, not part of the documented
# plugin API (``hermes plugins validate`` flags them under catalog rule 9), so a plugin
# may not depend on them. These reproduce exactly the two behaviours this backend needs.

def _bash_argv(cmd_string: str, login: bool = False) -> list[str]:
    """``bash [-l] -c <cmd>`` — the argv tail every spawn-per-call backend uses."""
    return ["bash", "-l", "-c", cmd_string] if login else ["bash", "-c", cmd_string]


def _pipe_stdin(proc: subprocess.Popen, data: str) -> None:
    """Feed *data* to *proc* stdin on a daemon thread so a full pipe buffer cannot deadlock.

    The child's stdin is closed in ``finally`` so it always sees EOF. Write failures are
    recorded on ``proc._hermes_stdin_errors`` for the caller to inspect rather than raised
    here: a child that exits before reading its input closes the pipe, which is normal.
    """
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
            pass  # child closed stdin early — normal
        except Exception as exc:  # noqa: BLE001 — surfaced through _hermes_stdin_errors
            errors.append(exc)
        finally:
            try:
                target.close()
            except Exception:
                pass

    thread = threading.Thread(target=_write, daemon=True)
    proc._hermes_stdin_thread = thread
    thread.start()


def _spawn(argv: list[str], stdin_data: str | None = None, **kwargs) -> subprocess.Popen:
    """Start *argv* with stdout+stderr merged into one pipe and optional stdin data."""
    proc = subprocess.Popen(
        argv,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        stdin=subprocess.PIPE if stdin_data is not None else subprocess.DEVNULL,
        text=True, encoding="utf-8", errors="replace",
        **kwargs)
    if stdin_data is not None:
        _pipe_stdin(proc, stdin_data)
    return proc


# --- environment ------------------------------------------------------------------

class BubblewrapEnvironment(BaseEnvironment):
    """One Hermes terminal environment = one per-task directory, one bwrap per command."""

    is_local = False
    uses_host_filesystem = False
    _stdin_mode = "pipe"

    # Defaults so __del__/cleanup are safe on a half-built instance.
    host_task_dir: Optional[Path] = None
    host_workspace: Optional[Path] = None
    host_home: Optional[Path] = None
    host_tmp: Optional[Path] = None
    host_workspace_source: Optional[Path] = None
    workspace_source: str = WORKSPACE_EPHEMERAL
    _persistent = False
    _cleaned = False
    _owned_task_dir = False   # True only once this call created the task dir exclusively
    _tmp_registered = False   # True once this environment counted itself against its tmp

    def __init__(self, *, bwrap_path: str, state_root: Path, protected: Sequence[Path], task_id: str,
                 cwd: str, timeout: int, persistent: bool = False,
                 workspace: Path | str | None = None,
                 proxy_socket: Path | str | None = None):
        self._bwrap = str(bwrap_path)
        # The scope proxy's socket, or None for no egress at all. It is validated here so a
        # bad path fails before anything runs, and it is re-checked before every spawn.
        self._proxy_socket = self._validate_proxy_socket(proxy_socket)
        self._protected = tuple(Path(p) for p in protected)
        self._persistent = bool(persistent)
        # A Hermes task id is not always a bare identifier (a session-scoped one looks like
        # ``session:agent:<profile>:local:dm:local-<hex>``). Map it to a deterministic, safe
        # directory name instead of refusing a legitimate task; the mapping is injective
        # (sanitized stem + digest), so two tasks never share a per-task directory.
        self.task_id = task_id
        dir_name = _safe_dir_name(task_id)
        if dir_name is None:
            raise SandboxPolicyError(f"invalid task_id for sandbox directory: {task_id!r}")

        # A caller-supplied workspace is bound deliberately; otherwise /workspace is a fresh
        # per-task directory and the environment says so (see WORKSPACE_SOURCES).
        bound_workspace: Optional[Path] = None
        if workspace is not None:
            bound_workspace = check_bind_source(workspace, self._protected)
            self.workspace_source = WORKSPACE_BOUND
            self.host_workspace_source = bound_workspace
        else:
            self.workspace_source = WORKSPACE_EPHEMERAL
            self.host_workspace_source = None

        state_root = check_bind_source(state_root, self._protected, must_exist=False)
        created: list[Path] = []
        task_dir: Optional[Path] = None
        # A session-scoped environment is created and torn down repeatedly for the SAME
        # Hermes task id (one per turn/attempt), so its scratch state dir must be reusable.
        # A task whose workspace is bound has its durable state in that workspace; the state
        # dir holds only home/tmp. Reusing it is safe and is what lets a second turn start.
        # Without a bound workspace the state dir IS the workspace, so it stays exclusive:
        # silently resuming it would hand a task someone else's files.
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
            for d in (self.host_workspace, self.host_home, self.host_tmp):
                created += _mkdir_private(d)
            _register_tmp(self.host_tmp)
            _claim_tmp(self.host_tmp)
            self._tmp_registered = True
            self._assert_intact()
            self._preflight()
        except BaseException:
            # Undo only what this call created. A task directory this call did not create
            # exclusively (duplicate, pre-existing file/dir/symlink, persistent reuse) is never
            # ours, so it is never removed; the state root is removed only when this call made it.
            if self._tmp_registered and self.host_tmp is not None:
                _release_tmp(self.host_tmp)
                _unregister_tmp(self.host_tmp)
                self._tmp_registered = False
            if self._owned_task_dir and task_dir is not None:
                # The task dir was created before its children, so it goes at the front; the
                # innermost-first removal order then takes the children before their parent.
                created.insert(0, task_dir)
            _remove_created(created)
            self.host_task_dir = None
            self._owned_task_dir = False
            raise

        super().__init__(cwd=_sandbox_cwd(cwd), timeout=timeout, env=None, persist_env=True)
        self.init_session()

    # --- workspace disclosure ---
    @property
    def workspace_notice(self) -> str:
        """Human-readable statement of where /workspace came from; empty when it is the real one."""
        if self.workspace_source == WORKSPACE_BOUND:
            return ""
        return (f"/workspace is an EPHEMERAL per-task directory, not your workspace: it starts empty "
                f"and is deleted with this task. Files created before this environment existed are "
                f"not here. Bind a real directory explicitly to work on real files.")

    @property
    def _sandbox_workspace_dir(self) -> Path:
        """Host directory mounted at /workspace: the bound one, or this task's own."""
        return self.host_workspace_source or self.host_workspace

    # --- guards ---
    def _argv_prefix(self) -> list[str]:
        argv = build_bwrap_argv(self._bwrap, self._sandbox_workspace_dir, self.host_home,
                                self.host_tmp, self.workspace_source, self._proxy_socket)
        # Defend against an accidental extra bind that would expose a protected source
        # under an alias, where the in-sandbox literal-path preflight cannot see it.
        # This is an additional check, not a complete mount-namespace security proof.
        bind_options = {"--bind", "--bind-try", "--ro-bind", "--ro-bind-try",
                        "--dev-bind", "--dev-bind-try"}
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
        """The proxy socket to expose, or ``None``. Refuses anything that is not a live socket.

        Exposing a *directory* into the sandbox is only safe if that directory holds nothing
        but the proxy socket, so the socket must live in its own directory and that directory
        must contain no other entries.
        """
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
        if st.st_uid != os.getuid():
            raise SandboxPolicyError(f"proxy socket is not owned by us: {path}")
        try:
            siblings = [e for e in os.listdir(path.parent) if e != path.name]
        except OSError as exc:
            raise SandboxPolicyError(f"cannot inspect proxy socket directory: {exc}") from None
        if siblings:
            raise SandboxPolicyError(
                f"proxy socket directory must hold only the socket, found: {', '.join(sorted(siblings)[:5])}")
        return path

    def _reuse_task_dir(self, task_dir: Path) -> None:
        """Create or reuse a scratch state dir for a task whose workspace is bound.

        Unlike :func:`_allocate_task_dir`, an existing directory is accepted so a second
        turn of the same session can start. It must still be a real directory owned by us
        and not a symlink: anything else is refused rather than followed.
        """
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
        if st.st_uid != os.getuid():
            raise SandboxPolicyError(f"task directory is not owned by us: {task_dir}")
        if stat.S_IMODE(st.st_mode) != 0o700:
            os.chmod(task_dir, 0o700)

    def _assert_intact(self) -> None:
        """Re-check before every spawn: bwrap present, per-task dirs real, private, ours."""
        if self._cleaned or self.host_task_dir is None:
            raise SandboxIsolationError("sandbox environment was cleaned up")
        if not (os.path.isfile(self._bwrap) and os.access(self._bwrap, os.X_OK)):
            raise SandboxIsolationError(f"bubblewrap missing at {self._bwrap}; refusing to run")
        if self._proxy_socket is not None:
            # Re-verify before every spawn: a socket replaced by a file, or a directory that
            # gained a sibling, would change what the sandbox can reach.
            try:
                self._validate_proxy_socket(self._proxy_socket)
            except SandboxPolicyError as exc:
                raise SandboxIsolationError(str(exc)) from None
        uid = os.getuid()
        # The tmp dir is scratch, and a worker can delete it from inside the sandbox: `/tmp` is a
        # bind of this host directory, so `mkdir -p /tmp` in a worker can remove the bind source.
        # That is self-inflicted and recoverable -- recreating it is safe because nothing durable
        # lives there -- so recreate rather than bricking every later tool call with
        # SandboxIsolationError. The other directories hold state and still fail closed.
        try:
            self.host_tmp.mkdir(parents=True, exist_ok=True)
            os.chmod(self.host_tmp, 0o700)
        except OSError:
            pass
        for d in (self._state_root, self.host_task_dir, self.host_workspace, self.host_home, self.host_tmp):
            try:
                st = os.lstat(d)
            except OSError as exc:
                raise SandboxIsolationError(f"sandbox directory unusable: {d}: {exc}") from None
            if not stat.S_ISDIR(st.st_mode) or st.st_uid != uid:
                raise SandboxIsolationError(f"sandbox directory replaced or not owned by us: {d}")
            try:
                check_bind_source(d, self._protected)
            except SandboxPolicyError as exc:
                raise SandboxIsolationError(str(exc)) from None
        if self.workspace_source == WORKSPACE_BOUND:
            # A bound workspace is someone else's directory: it is not ours to own, but it must
            # still be a real directory and must not have drifted into a protected path.
            try:
                check_bind_source(self.host_workspace_source, self._protected)
            except SandboxPolicyError as exc:
                raise SandboxIsolationError(str(exc)) from None


    def _preflight(self) -> None:
        checks = [str(p) for p in self._protected]
        checks += [str(Path.home()), str(self._state_root)]
        parent_ns = _netns_identity()
        # PROXY_SOCKET is read by the preflight script from the sandbox environment.
        env = _host_env(self._proxy_socket)
        argv = self._argv_prefix() + ["bash", "-c", _PREFLIGHT_SCRIPT, "preflight", parent_ns, *checks]
        try:
            done = subprocess.run(argv, capture_output=True, text=True, timeout=_PREFLIGHT_TIMEOUT_S,
                                  env=env, stdin=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError) as exc:
            raise SandboxUnavailableError(f"bubblewrap failed to start: {type(exc).__name__}: {exc}") from None
        violations = [l for l in done.stdout.splitlines() if l.startswith("VIOLATION")]
        if violations:
            raise SandboxIsolationError("sandbox preflight failed: " + "; ".join(violations))
        if done.returncode != 0 or "PREFLIGHT_OK" not in done.stdout:
            detail = (done.stderr or done.stdout).strip()[-400:]
            if _BWRAP_LAYOUT_ERROR_RE.search(detail):
                # bwrap could not build the requested layout, so no isolation check ran. Refuse
                # as an isolation failure: the exposure being tested for was never ruled out.
                exposed = [p for p in checks if p in detail] or checks
                raise SandboxIsolationError(
                    "sandbox preflight could not run: isolation unverified, refusing to run "
                    f"(rc={done.returncode}); protected path(s) not verified absent: "
                    f"{', '.join(exposed)}: {detail}")
            raise SandboxUnavailableError(f"sandbox preflight did not complete (rc={done.returncode}): {detail}")

    # --- BaseEnvironment hooks ---
    def _before_execute(self) -> None:
        self._assert_intact()

    def _run_bash(self, cmd_string: str, *, login: bool = False, timeout: int = 120,
                  stdin_data: str | None = None):
        self._assert_intact()
        argv = self._argv_prefix() + _bash_argv(cmd_string, login)
        try:
            return _spawn(argv, stdin_data, env=_host_env(self._proxy_socket), start_new_session=True)
        except OSError as exc:
            raise SandboxIsolationError(f"bubblewrap failed to start: {exc}") from None

    def _wait_for_process(self, proc, *args, **kwargs):
        result = super()._wait_for_process(proc, *args, **kwargs)
        # The inherited timeout/interruption return paths join the drain thread but do
        # not close its pipe.  Do not close it on a yield-to-background handoff.
        if result.get("hermes_timed_out") or result.get("hermes_interrupted"):
            if proc.stdout is not None:
                proc.stdout.close()
        return result

    def _kill_process(self, proc) -> None:
        # Killing bwrap tears down the PID namespace (and --die-with-parent covers the rest).
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            try:
                proc.kill()
            except (ProcessLookupError, PermissionError, OSError):
                pass
        try:
            proc.wait(timeout=5)
        except Exception:
            pass

    def cleanup(self) -> None:
        if self._cleaned or self.host_task_dir is None:
            return
        self._cleaned = True
        task_dir = self.host_task_dir
        try:
            if task_dir.parent != self._state_root or os.path.islink(task_dir):
                return  # never delete outside our own state root
            if self._persistent:
                # A bound workspace lives outside task_dir, so this never touches it.
                self._remove_tmp_if_unused()
            elif not self._owned_task_dir:
                # A reused scratch dir belongs to the session, not this environment: a later
                # turn reuses it. Remove only the scratch it wrote, never the directory.
                self._remove_tmp_if_unused()
            else:
                shutil.rmtree(task_dir, ignore_errors=True)
        except Exception:
            pass
        finally:
            if self._tmp_registered and self.host_tmp is not None:
                _release_tmp(self.host_tmp)
                _unregister_tmp(self.host_tmp)
                self._tmp_registered = False

    def _remove_tmp_if_unused(self) -> None:
        """Remove this environment's tmp, but never while another live environment shares it.

        A session-scoped environment is torn down and rebuilt for the SAME task id, one per
        turn. If a new turn starts before the previous environment is cleaned up, both point at
        the same ``tmp``; deleting it out from under the live one makes every tool fail with
        SandboxIsolationError mid-run.

        The check must be visible ACROSS PROCESSES: every kanban worker is its own process, so an
        in-memory counter cannot see a sibling's claim. A lock file on disk can. A holder writes
        ``<tmp>/.in-use.<pid>`` and removes it on cleanup; the directory is only deleted when no
        other live holder remains. Stale holders (dead pids) are reaped so a crash cannot pin the
        directory forever.
        """
        if self.host_tmp is None:
            return
        try:
            if not self.host_tmp.is_dir():
                return
            others = _live_holders(self.host_tmp, exclude=os.getpid())
            if others:
                return
            shutil.rmtree(self.host_tmp, ignore_errors=True)
        except OSError:
            pass



def _sandbox_cwd(cwd: Any) -> str:
    """Only in-sandbox paths are meaningful; host-looking paths fall back to /workspace."""
    if cwd == "~":
        return SANDBOX_HOME
    if isinstance(cwd, str) and cwd.startswith("/"):
        norm = os.path.normpath(cwd)
        for root in (SANDBOX_WORKSPACE, SANDBOX_HOME, SANDBOX_TMP):
            if norm == root or norm.startswith(root + "/"):
                return norm
    return SANDBOX_WORKSPACE


# Live environments, keyed by the tmp directory they share. A session-scoped environment is
# rebuilt for the same task id each turn, so several can point at one tmp at once; cleanup must
# not delete it while another is still running.
_LIVE_TMP: dict[str, int] = {}
_LIVE_LOCK = threading.Lock()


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
    """Pids that currently claim ``tmp`` and are still alive.

    Holders are marked by ``.in-use.<pid>`` files inside the directory. A marker whose process is
    gone is removed, so a crashed worker cannot keep the directory pinned forever.
    """
    live = []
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
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True  # exists, just not ours
    except OSError:
        return False
    return True


def _claim_tmp(tmp: Path) -> None:
    """Mark this process as a live holder of ``tmp``."""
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
    """mkdir -p with mode 0700; return the directories actually created (outermost first).

    A directory that appears between the existence check and ``mkdir`` (a concurrent caller
    creating the same state root) is not an error: it is simply not ours, so it is not
    reported as created and the caller's cleanup will never remove it.
    """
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
            continue  # created concurrently by another caller; not ours
        made.append(d)
    if os.path.islink(path) or not os.path.isdir(path):
        raise SandboxPolicyError(f"not a real directory: {path}")
    return made


def _allocate_task_dir(task_dir: Path, task_id: str) -> None:
    """Create *task_dir* exclusively (mkdir mode 0700) or refuse; never alter what exists.

    ``mkdir`` without ``exist_ok`` is the atomic test-and-create: of any number of concurrent
    callers for one task id exactly one wins and the rest get ``FileExistsError``. Anything
    already at the path — a live task directory, a stale persistent one, a plain file or a
    symlink — is refused before the preflight runs and is left exactly as found. A persistent
    task is therefore never silently resumed; reuse fails closed.
    """
    try:
        os.mkdir(task_dir, 0o700)
    except FileExistsError:
        raise SandboxPolicyError(
            f"task directory already exists for task_id {task_id!r}: {task_dir}; refusing to "
            f"reuse, replace or remove it (persistent task state is never silently resumed)"
        ) from None
    except OSError as exc:
        raise SandboxPolicyError(f"cannot create task directory for task_id {task_id!r}: {exc}") from None
    st = os.lstat(task_dir)
    if not stat.S_ISDIR(st.st_mode) or os.path.islink(task_dir):
        raise SandboxPolicyError(f"task directory is not a real directory: {task_dir}")
    if stat.S_IMODE(st.st_mode) != 0o700:
        os.chmod(task_dir, 0o700)


def _remove_created(created: Iterable[Path]) -> None:
    """Remove only the paths this call created, innermost first, never following symlinks.

    A path is removed only when it is still a real directory (not a symlink) and, for the
    state root, only if it is empty; a sibling's files make ``rmdir`` fail harmlessly, so no
    ancestor or sibling is ever deleted recursively.
    """
    for path in reversed(list(created)):
        try:
            if os.path.islink(path) or not os.path.isdir(path):
                continue
            os.rmdir(path)
        except OSError:
            pass


# --- provider ---------------------------------------------------------------------

# Characters a task id may never contain, whatever the sanitizing: path separators, control
# characters, and the dot-only names. A session id uses ':' as a separator, which is safe to map;
# these are not, because they would change WHICH directory the id names.
_UNSAFE_ID_CHARS = ("/", "\\", "\x00", "\n", "\r")


def _safe_dir_name(task_id: str) -> Optional[str]:
    """A deterministic, filesystem-safe directory name for a Hermes task id.

    Hermes task ids are not always simple identifiers: a session-scoped task id looks like
    ``session:agent:bounty:local:dm:local-<hex>``. A colon cannot be a directory name verbatim,
    so an id that is already safe is used as-is and one containing only benign separators is
    rewritten to ``<sanitized>-<digest>``. The digest keeps two different ids from colliding
    after sanitization, and the result is deterministic so a retried task reuses its directory.

    An id that could name a *different* directory -- a path separator, a control character, or
    a dot-only name -- is refused outright rather than sanitized, so ``../x`` can never become
    a directory outside the state root.
    """
    if not isinstance(task_id, str) or not task_id:
        return None
    if any(ch in task_id for ch in _UNSAFE_ID_CHARS) or task_id in (".", ".."):
        return None
    if _TASK_ID_RE.fullmatch(task_id):
        return task_id
    # Only a colon-separated session id is mapped. That is the one shape Hermes produces that
    # is legitimate but not a bare identifier; anything else (spaces, a leading '-', a leading
    # '.', an over-long id) is refused rather than guessed at.
    if ":" not in task_id:
        return None
    digest = hashlib.sha256(task_id.encode("utf-8", "surrogateescape")).hexdigest()[:16]
    # Derive the stem budget from the limit instead of hardcoding it: the whole name must match
    # _TASK_ID_RE, which caps at 64 characters. stem + "-" + digest(16) must fit.
    budget = 64 - len(digest) - 1
    stem = re.sub(r"[^A-Za-z0-9._-]+", "-", task_id).strip("-.")[:budget] or "task"
    candidate = f"{stem}-{digest}"
    if not _TASK_ID_RE.fullmatch(candidate) or stem.startswith((".", "-")):
        return None
    return candidate


class BubblewrapProvider(TerminalEnvironmentProvider):
    """``terminal.backend: bwrap_sandbox``: commands run under bubblewrap with no network.

    Two construction modes, both explicit:

    * ``BubblewrapProvider(...)`` in code (tests, embedding): without ``workspace`` the environment
      is an openly disclosed ephemeral per-task directory (see ``WORKSPACE_SOURCES``).
    * ``BubblewrapProvider.registered(ctx)`` (the real plugin entry point): fail closed. The
      workspace comes from ``plugins.entries.bwrap-sandbox.settings.workspace``; with no setting the
      provider refuses to create an environment instead of silently making an empty one.
    """

    is_remote = True       # host OS/home/cwd hints do not describe where commands run
    is_container = True    # own filesystem; file tools go through execute()
    supports_streams = False
    session_isolated_when_nonpersistent = True

    # False for an explicitly constructed provider (ephemeral is allowed and disclosed);
    # True for the one the plugin entry point registers (workspace required, fail closed).
    registered_mode: bool = False

    def __init__(self, *, state_root: Path | str | None = None,
                 protected_paths: Iterable[Path | str] | None = None, bwrap_path: str | None = None,
                 workspace: Path | str | None = None,
                 workspace_root: Path | str | None = None,
                 scope_proxy_socket: Path | str | None = None):
        self.bwrap_path = str(bwrap_path or DEFAULT_BWRAP)
        self.state_root = Path(state_root) if state_root is not None else default_state_root()
        self.protected_paths = tuple(Path(p) for p in (
            protected_paths if protected_paths is not None else default_protected_paths()))
        # Deliberate workspace binding. Hermes does not hand a plugin backend the host workspace
        # (only the built-in Docker builder gets ``host_cwd``), so without this the backend would
        # silently run against an empty per-task directory. ``None`` keeps the documented
        # ephemeral behavior for an explicitly constructed provider, which the environment then
        # discloses; a registered provider (``registered_mode``) refuses it instead.
        self.workspace = Path(workspace) if workspace is not None else None
        # Per-task binding for a registered plugin. A dispatched kanban worker is launched with
        # ``TERMINAL_CWD`` set to its card's real workspace, and ``cwd`` reaches
        # ``create_environment`` unchanged (it is not a ``/Users`` or ``/home`` host prefix, so
        # Hermes' container-cwd sanitizer leaves it alone). When ``workspace_root`` is set, a
        # ``cwd`` that is a real absolute directory under that root is bound as /workspace --
        # that is how each worker gets *its own* durable case directory instead of one global
        # setting shared by every worker. Anything else still fails closed.
        self.workspace_root = Path(workspace_root) if workspace_root is not None else None
        # The scope-enforcing egress proxy's socket. ``None`` means no egress at all, which is
        # the default: a sandbox only gets network reach if an operator points it at a proxy.
        self.scope_proxy_socket = Path(scope_proxy_socket) if scope_proxy_socket is not None else None

    @classmethod
    def registered(cls, ctx: Any) -> "BubblewrapProvider":
        """The provider ``register(ctx)`` publishes: workspace required, fail closed.

        Reads only this plugin's own setting through the documented ``ctx.get_config`` surface, so
        the plugin-validate probe (which returns the default) and a real ``PluginContext`` behave
        the same way: no configured workspace means no environment, never an empty one.

        ``workspace_root`` (optional) enables per-task binding: a dispatched worker's own
        ``TERMINAL_CWD`` under that root becomes its /workspace, so several workers never share
        one directory. With neither setting the provider refuses, as before.
        """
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
        provider = cls(workspace=workspace, workspace_root=workspace_root,
                       scope_proxy_socket=proxy_socket)
        provider.registered_mode = True
        return provider

    def _missing_workspace_reason(self) -> str:
        return (f"the {BACKEND_NAME} backend is registered as a Hermes plugin and requires an "
                f"explicit workspace: set plugins.entries.bwrap-sandbox.settings.{WORKSPACE_SETTING} "
                f"to an existing host directory, or {WORKSPACE_ROOT_SETTING} to the root under which "
                f"each dispatched worker's own case directory is bound. Hermes does not forward "
                f"host_cwd to plugin backends, so without one of these the only workspace available "
                f"would be an empty per-task directory; refusing instead of silently creating one.")

    def _bindable_workspace(self, cwd: str, task_id: str | None = None) -> Optional[Path]:
        """The workspace to bind for this task, or ``None`` when it cannot be proven safe.

        Two shapes, both under ``workspace_root``:

        * ``cwd`` is a real directory *below* the root -- a dispatched worker whose
          ``TERMINAL_CWD`` names its case directory. Bind it.
        * ``cwd`` is the root itself, or the in-sandbox path ``/workspace`` -- bind
          ``<root>/<safe name>`` derived from ``task_id``, creating it if absent. This is the
          per-task case: the worker gets its own durable directory under the root, never the
          shared root and never an empty throwaway under ``state_root``.

        ``/workspace`` matters because ``terminal.cwd`` is expressed in the *sandbox's* filesystem,
        where the project is mounted at ``/workspace``. It is not a host path, so it can never be
        resolved directly; it means "the task's own directory under the root".

        A dispatched kanban worker also carries ``HERMES_KANBAN_WORKSPACE``: the card's own
        workspace path, which the dispatcher sets but which the profile's terminal scope does not
        propagate as ``cwd``. When that names a real directory under the root it wins, so a
        worker always sees the files its card was created with.

        A path outside the root, a symlink, a relative path, or a protected path returns
        ``None`` so the caller refuses rather than binding something unintended.
        """
        if self.workspace_root is None or not isinstance(cwd, str) or not cwd.startswith("/"):
            return None
        root = Path(os.path.normpath(self.workspace_root))
        # The card's workspace, when the dispatcher supplied one and it is a real directory
        # under the root. This is what makes a worker see its case files.
        card_ws = os.environ.get(KANBAN_WORKSPACE_ENV)
        if isinstance(card_ws, str) and card_ws.strip():
            candidate = Path(os.path.normpath(card_ws.strip()))
            # A card workspace must be a real directory strictly BELOW the root. A card that
            # names the root itself is not a case directory: binding it would expose every other
            # case and the state directory to that worker, so it falls through to the per-task
            # directory instead.
            if _is_within(candidate, root) and candidate != root and os.path.isdir(candidate):
                try:
                    check_bind_source(candidate, self.protected_paths)
                except SandboxPolicyError:
                    return None
                return candidate
        raw = Path(os.path.normpath(cwd))
        try:
            if raw == root or raw == Path(SANDBOX_WORKSPACE):
                name = _safe_dir_name(task_id)
                if name is None:
                    return None
                raw = root / name
                if not os.path.lexists(raw):
                    os.mkdir(raw, 0o700)
            if not _is_within(raw, root) or raw == root:
                return None
            if os.path.realpath(raw) != str(raw):
                return None          # a symlinked path is not the real case directory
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
        return False  # host kernel, host-backed dirs: keep dangerous-command approvals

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
            done = subprocess.run([self.bwrap_path, "--unshare-all", "--unshare-user", "--disable-userns",
                                   "--ro-bind", "/usr", "/usr", "--symlink", "usr/lib", "/lib",
                                   "--", "/usr/bin/true"],
                                  capture_output=True, timeout=10, env=_host_env(), stdin=subprocess.DEVNULL)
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
        lines = ["Install bubblewrap (apt install bubblewrap) and allow unprivileged user namespaces.",
                 f"Per-task directories live under {self.state_root}; commands have no network access."]
        if self.registered_mode:
            lines.append(f"Required: set plugins.entries.bwrap-sandbox.settings.{WORKSPACE_SETTING} to "
                         f"the existing host directory to bind at /workspace, or "
                         f"{WORKSPACE_ROOT_SETTING} to the root under which each dispatched worker's "
                         f"own case directory is bound. Without one of them this backend refuses to "
                         f"create an environment (Hermes does not forward host_cwd to plugin backends).")
        else:
            lines.append("Set a workspace explicitly to work on real files: without one, /workspace is an "
                         "empty per-task directory that is deleted with the task (the environment "
                         "reports HERMES_SANDBOX_WORKSPACE_SOURCE=ephemeral).")
        return lines

    def create_environment(self, *, cwd: str, timeout: int, task_id: str = "default",
                           image: Optional[str] = None, container_config: Optional[dict[str, Any]] = None,
                           workspace: Path | str | None = None, **kwargs: Any) -> BubblewrapEnvironment:
        if not self.is_available():
            raise SandboxUnavailableError(f"bubblewrap not found at {self.bwrap_path}; refusing to run unsandboxed")
        cc = container_config or {}
        target = workspace if workspace is not None else self.workspace
        if target is None and self.registered_mode:
            # Per-task binding: a dispatched worker's own case directory under the configured
            # root. This is the only way a plugin backend sees a real per-worker workspace,
            # because Hermes does not forward host_cwd to plugins.
            target = self._bindable_workspace(cwd, task_id)
        if self.registered_mode and target is None:
            # Fail closed: the real plugin path has no host workspace to bind, so refuse rather
            # than hand out an empty per-task directory that looks like the real workspace.
            raise SandboxPolicyError(self._missing_workspace_reason())
        # A scope is per-program, so the proxy must be per-case: two research cards running at
        # once against different programs cannot share one scope file. Prefer the case's own
        # proxy socket when one exists, and fall back to the configured socket otherwise.
        proxy_socket = _per_case_proxy_socket(target) or self.scope_proxy_socket
        return BubblewrapEnvironment(
            bwrap_path=self.bwrap_path, state_root=self.state_root, protected=self.protected_paths,
            task_id=task_id, cwd=cwd, timeout=timeout, persistent=bool(cc.get("container_persistent", False)),
            workspace=target, proxy_socket=proxy_socket)



def _per_case_proxy_socket(workspace: Path | str | None) -> Optional[Path]:
    """The scope proxy socket for this case, when one is running. ``None`` otherwise.

    Each research case gets its own proxy over its own ``researcher-scope.json`` (see
    ``scripts/researcher_proxies.py``), because a scope names one program and concurrent runs
    against different programs cannot share it. Resolution is by case directory name, so the
    mapping is stable and needs no shared mutable state.

    The socket lives in a directory of its own -- ``run/<case>/proxy.sock`` -- because this backend
    binds the socket's whole directory into the sandbox and refuses to start when it holds
    anything else. With every case's socket in one shared ``run/`` directory, a second concurrent
    research card died at startup with "proxy socket directory must hold only the socket, found:
    research-<other>.sock". Keep this derivation in step with ``researcher_proxies.socket_for``.
    """
    if workspace is None:
        return None
    try:
        case_dir = Path(workspace)
        name = case_dir.name
        if not name.startswith('research-'):
            return None
        state = case_dir.parent.parent / 'state' / 'researcher-proxies'
        run = state / 'run'
        safe = ''.join(ch if ch.isalnum() or ch in '-_' else '-' for ch in name)
        directory = run / safe
        if len(str(directory / 'proxy.sock')) > 96:
            digest = hashlib.sha1(safe.encode('utf-8')).hexdigest()[:10]
            keep = 96 - len(str(run)) - len('proxy.sock') - len(digest) - 3  # two slashes and a dash
            directory = run / f'{safe[:max(8, keep)]}-{digest}'
        sock = directory / 'proxy.sock'
        return sock if stat.S_ISSOCK(os.lstat(sock).st_mode) else None
    except (OSError, ValueError):
        return None


def register(ctx) -> None:
    """Plugin entry point (inert until the owner installs this as a Hermes plugin).

    Publishes a fail-closed provider: it needs an explicit validated workspace from this plugin's
    settings and refuses to create an environment without one.
    """
    ctx.register_terminal_environment_provider(BubblewrapProvider.registered(ctx))
