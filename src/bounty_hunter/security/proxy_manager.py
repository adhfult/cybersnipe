"""Deterministic per-case proxy and CDP socket lifecycle management.

Enforces:
- Exclusive single-socket-per-directory invariant (cleaning stray entries and verifying exclusivity)
- <= 96-byte AF_UNIX SHA-1 path shortening for BOTH ``/run/scope-proxy`` and ``/run/cdp`` sockets
- Dynamic multi-platform ``directory_hosts`` passed into Scout/Researcher proxies (never hardcoded)
- Health checks (PID + exclusive dir + live AF_UNIX connect), stopping, and stale reaping
"""

from __future__ import annotations

import hashlib
import os
import signal
import socket
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Sequence

PROXY_SOCKET_NAME = "proxy.sock"
CDP_SOCKET_NAME = "cdp.sock"
MAX_UNIX_SOCKET_PATH = 96
DEFAULT_SCOPE_NAME = "researcher-scope.json"


def _default_workspace() -> Path:
    return Path(os.environ.get("BOUNTY_WORKSPACE", str(Path.home() / "bounty-workspace")))


def _default_state(workspace: Path | None = None) -> Path:
    ws = workspace or _default_workspace()
    return ws / "state" / "researcher-proxies"


def state_for(case_dir: Path | str) -> Path:
    """Resolve the proxy state directory belonging to ``case_dir``'s workspace."""
    cdir = Path(case_dir)
    if cdir.parent.name == "cases":
        return cdir.parent.parent / "state" / "researcher-proxies"
    return _default_state()


def _safe_name(case_name: str) -> str:
    return "".join(ch if ch.isalnum() or ch in "-_" else "-" for ch in case_name)


def _shortened_socket_dir(run_dir: Path, safe: str, socket_name: str) -> Path:
    """Return a deterministic directory path ensuring ``dir / socket_name`` <= 96 bytes."""
    candidate = run_dir / safe
    if len(str(candidate / socket_name).encode("utf-8")) <= MAX_UNIX_SOCKET_PATH:
        return candidate
    digest = hashlib.sha1(safe.encode("utf-8")).hexdigest()[:10]
    run_bytes = len(str(run_dir).encode("utf-8"))
    sock_bytes = len(socket_name.encode("utf-8"))
    # Format: <run_dir>/<prefix>-<digest>/<socket_name> => 3 separators ('/', '-', '/')
    keep = MAX_UNIX_SOCKET_PATH - run_bytes - sock_bytes - len(digest) - 3
    if keep >= 1:
        # Encode-safe truncation for ASCII `safe`
        short_dir = run_dir / f"{safe[:keep]}-{digest}"
    else:
        short_dir = run_dir / digest
    if len(str(short_dir / socket_name).encode("utf-8")) > MAX_UNIX_SOCKET_PATH:
        # Extreme fallback if run_dir itself is near 80+ bytes
        short_dir = run_dir / digest[: max(4, MAX_UNIX_SOCKET_PATH - run_bytes - sock_bytes - 2)]
    return short_dir


def socket_dir_for(
    case_name: str,
    state_dir: Path | None = None,
    *,
    kind: str = "scope-proxy",
) -> Path:
    """Directory holding strictly ONE socket for ``case_name`` (``scope-proxy`` or ``cdp``)."""
    state = Path(state_dir) if state_dir is not None else _default_state()
    safe = _safe_name(case_name)
    if kind == "cdp":
        return _shortened_socket_dir(state / "run" / "cdp", safe, CDP_SOCKET_NAME)
    return _shortened_socket_dir(state / "run", safe, PROXY_SOCKET_NAME)


def socket_for(case_name: str, state_dir: Path | None = None) -> Path:
    """Deterministic ``proxy.sock`` path (<= 96 bytes) for ``case_name``."""
    return socket_dir_for(case_name, state_dir, kind="scope-proxy") / PROXY_SOCKET_NAME


def cdp_socket_for(case_name: str, state_dir: Path | None = None) -> Path:
    """Deterministic ``cdp.sock`` path (<= 96 bytes) for ``case_name``."""
    return socket_dir_for(case_name, state_dir, kind="cdp") / CDP_SOCKET_NAME


def pidfile_for(case_name: str, state_dir: Path | None = None) -> Path:
    state = Path(state_dir) if state_dir is not None else _default_state()
    return state / f"{_safe_name(case_name)}.pid"


def audit_for(case_name: str, state_dir: Path | None = None) -> Path:
    state = Path(state_dir) if state_dir is not None else _default_state()
    return state / f"{_safe_name(case_name)}-audit.jsonl"


def _is_socket(path: Path) -> bool:
    try:
        return stat.S_ISSOCK(os.lstat(path).st_mode)
    except OSError:
        return False


def _alive(pid: int) -> bool:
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
        except (OSError, ValueError):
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


def _signal_process(pid: int, *, force: bool = False) -> None:
    if pid <= 0:
        return
    sig = getattr(signal, "SIGKILL", signal.SIGTERM) if force else signal.SIGTERM
    try:
        os.kill(pid, sig)
    except (AttributeError, OSError, ValueError):
        pass


def _clear_socket_dir(sock: Path) -> None:
    """Remove any stray entries so ``sock.parent`` holds nothing but ``sock``."""
    try:
        entries = list(sock.parent.iterdir())
    except OSError:
        return
    for entry in entries:
        if entry.name == sock.name:
            continue
        try:
            if entry.is_dir() and not entry.is_symlink():
                for child in entry.rglob("*"):
                    if child.is_file() or child.is_symlink():
                        child.unlink()
                entry.rmdir()
            else:
                entry.unlink()
        except OSError:
            pass


def verify_exclusive_socket_dir(sock: Path) -> bool:
    """True iff ``sock.parent`` is a real dir containing ONLY the socket ``sock``."""
    parent = sock.parent
    if parent.is_symlink() or not parent.is_dir():
        return False
    if sock.is_symlink() or not _is_socket(sock):
        return False
    try:
        entries = [p.name for p in parent.iterdir()]
    except OSError:
        return False
    return entries == [sock.name]


_SPAWNED_PROCS: dict[str, subprocess.Popen[bytes]] = {}


def _src_root() -> Path:
    return Path(__file__).resolve().parents[2]


def ensure_proxy(
    case_dir: Path | str,
    *,
    scope_path: Path | str | None = None,
    state_dir: Path | None = None,
    directory_hosts: Sequence[str] | None = None,
    directory_paths: Sequence[str] | None = None,
    registry: bool = True,
    spawn: bool = True,
    python_exe: str | None = None,
    wait_timeout: float = 5.0,
) -> tuple[bool, str]:
    """Ensure a per-case scope proxy is serving ``case_dir``. Returns ``(ok, message)``."""
    cdir = Path(case_dir)
    scope = Path(scope_path) if scope_path is not None else (cdir / DEFAULT_SCOPE_NAME)
    if not scope.is_file():
        return False, f"{cdir.name}: missing scope file {scope.name}"

    state = Path(state_dir) if state_dir is not None else state_for(cdir)
    sock = socket_for(cdir.name, state)
    pidfile = pidfile_for(cdir.name, state)
    sock.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(sock.parent, 0o700)
    except OSError:
        pass
    _clear_socket_dir(sock)

    if pidfile.is_file():
        try:
            pid = int(pidfile.read_text(encoding="utf-8").strip())
        except (OSError, ValueError):
            pid = 0
        if pid and _alive(pid) and verify_exclusive_socket_dir(sock):
            return True, f"{cdir.name}: already serving (pid {pid})"
        if pid and _alive(pid):
            _signal_process(pid)
            time.sleep(0.2)
        try:
            pidfile.unlink()
        except OSError:
            pass
    if sock.exists() or sock.is_symlink():
        try:
            sock.unlink()
        except OSError:
            pass

    if not spawn:
        return False, f"{cdir.name}: not running (spawn disabled)"

    exe = python_exe or os.environ.get("BOUNTY_PYTHON", sys.executable)
    argv = [
        exe,
        "-m",
        "bounty_hunter.security.scope_proxy",
        str(scope),
        "--socket",
        str(sock),
        "--audit",
        str(audit_for(cdir.name, state)),
    ]
    for host in directory_hosts or ():
        argv.extend(["--directory-host", host])
    for prefix in directory_paths or ("/",):
        argv.extend(["--directory-path", prefix])
    if registry:
        argv.append("--registry")

    env = os.environ.copy()
    src_str = str(_src_root())
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{src_str}{os.pathsep}{existing_pp}" if existing_pp else src_str

    err_path = state / f"{_safe_name(cdir.name)}.stderr.log"
    cwd = cdir.parent.parent if cdir.parent.name == "cases" else cdir
    popen_kwargs: dict[str, object] = {}
    if os.name == "posix":
        popen_kwargs["start_new_session"] = True
    try:
        with err_path.open("wb") as err_fh:
            proc = subprocess.Popen(
                argv,
                cwd=str(cwd),
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=err_fh,
                **popen_kwargs,
            )
    except OSError as exc:
        return False, f"{cdir.name}: spawn failed: {exc}"

    _SPAWNED_PROCS[str(pidfile)] = proc
    deadline = time.monotonic() + wait_timeout
    while time.monotonic() < deadline:
        if _is_socket(sock):
            break
        if proc.poll() is not None:
            _SPAWNED_PROCS.pop(str(pidfile), None)
            try:
                err = err_path.read_text(encoding="utf-8", errors="replace")[-300:]
            except OSError:
                err = ""
            return False, f"{cdir.name}: proxy exited: {err}"
        time.sleep(0.05)

    if not _is_socket(sock):
        try:
            proc.terminate()
            proc.wait(timeout=1.0)
        except (OSError, subprocess.SubprocessError):
            pass
        _SPAWNED_PROCS.pop(str(pidfile), None)
        return False, f"{cdir.name}: proxy did not bind {sock}"

    pidfile.write_text(str(proc.pid), encoding="utf-8")
    return True, f"{cdir.name}: serving on {sock} (pid {proc.pid})"


def ensure_scout_proxy(
    case_dir: Path | str,
    *,
    directory_hosts: Sequence[str],
    scope_path: Path | str | None = None,
    state_dir: Path | None = None,
    directory_paths: Sequence[str] | None = None,
    spawn: bool = True,
    python_exe: str | None = None,
    wait_timeout: float = 5.0,
) -> tuple[bool, str]:
    """Start a read-only Scout proxy using dynamic ``directory_hosts`` from enabled platforms."""
    hosts = [h.strip().lower() for h in directory_hosts if isinstance(h, str) and h.strip()]
    if not hosts:
        return False, f"{Path(case_dir).name}: directory_hosts must be non-empty for scout proxy"
    cdir = Path(case_dir)
    if scope_path is None:
        candidate = cdir / "scope.json"
        scope_path = candidate if candidate.is_file() else (cdir / DEFAULT_SCOPE_NAME)
    return ensure_proxy(
        cdir,
        scope_path=scope_path,
        state_dir=state_dir,
        directory_hosts=hosts,
        directory_paths=directory_paths or ("/",),
        registry=False,
        spawn=spawn,
        python_exe=python_exe,
        wait_timeout=wait_timeout,
    )


def health_check(
    case_dir: Path | str,
    *,
    state_dir: Path | None = None,
    timeout: float = 1.0,
) -> tuple[bool, str]:
    """Verify live PID, exclusive socket dir, and accepting AF_UNIX socket."""
    cdir = Path(case_dir)
    state = Path(state_dir) if state_dir is not None else state_for(cdir)
    sock = socket_for(cdir.name, state)
    pidfile = pidfile_for(cdir.name, state)
    if not pidfile.is_file():
        return False, f"{cdir.name}: missing pidfile"
    try:
        pid = int(pidfile.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return False, f"{cdir.name}: invalid pidfile"
    if not _alive(pid):
        return False, f"{cdir.name}: proxy pid {pid} is not alive"
    if not verify_exclusive_socket_dir(sock):
        return False, f"{cdir.name}: socket dir is not exclusive or socket missing at {sock}"
    if not hasattr(socket, "AF_UNIX"):
        return False, f"{cdir.name}: AF_UNIX sockets are not supported on this platform"
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    except (AttributeError, OSError) as exc:
        return False, f"{cdir.name}: cannot open AF_UNIX socket: {exc}"
    s.settimeout(timeout)
    try:
        s.connect(str(sock))
    except OSError as exc:
        return False, f"{cdir.name}: socket connect failed: {exc}"
    finally:
        s.close()
    return True, f"{cdir.name}: healthy (pid {pid})"


def stop_proxy(
    case_dir: Path | str,
    *,
    state_dir: Path | None = None,
    timeout: float = 3.0,
) -> tuple[bool, str]:
    """Stop the per-case proxy and remove its pidfile, socket, and empty socket dir."""
    cdir = Path(case_dir)
    state = Path(state_dir) if state_dir is not None else state_for(cdir)
    sock = socket_for(cdir.name, state)
    pidfile = pidfile_for(cdir.name, state)
    pid = 0
    if pidfile.is_file():
        try:
            pid = int(pidfile.read_text(encoding="utf-8").strip())
        except (OSError, ValueError):
            pid = 0
    if pid and _alive(pid):
        _signal_process(pid)
        proc = _SPAWNED_PROCS.pop(str(pidfile), None)
        if proc is not None:
            try:
                proc.wait(timeout=timeout)
            except subprocess.SubprocessError:
                pass
        deadline = time.monotonic() + timeout
        while _alive(pid) and time.monotonic() < deadline:
            time.sleep(0.05)
        if _alive(pid):
            _signal_process(pid, force=True)
            if proc is not None:
                try:
                    proc.wait(timeout=1.0)
                except subprocess.SubprocessError:
                    pass
    else:
        proc = _SPAWNED_PROCS.pop(str(pidfile), None)
        if proc is not None:
            try:
                proc.wait(timeout=0.5)
            except subprocess.SubprocessError:
                pass
    for p in (pidfile, sock):
        try:
            p.unlink()
        except OSError:
            pass
    try:
        sock.parent.rmdir()
    except OSError:
        pass
    return True, f"{cdir.name}: stopped"


def reap_stale_proxies(
    keep: set[str] | None = None,
    *,
    workspace: Path | None = None,
    state_dir: Path | None = None,
) -> list[str]:
    """Stop and clean up proxies not in ``keep`` or whose recorded PID is dead."""
    state = Path(state_dir) if state_dir is not None else _default_state(workspace)
    if not state.is_dir():
        return []
    keep_set = keep or set()
    reaped: list[str] = []
    for pidfile in state.glob("*.pid"):
        name = pidfile.stem
        try:
            pid = int(pidfile.read_text(encoding="utf-8").strip())
        except (OSError, ValueError):
            pid = 0
        if name in keep_set and pid and _alive(pid):
            continue
        if pid and _alive(pid):
            _signal_process(pid)
        proc = _SPAWNED_PROCS.pop(str(pidfile), None)
        if proc is not None:
            try:
                proc.wait(timeout=1.0)
            except subprocess.SubprocessError:
                pass
        reaped.append(name)
        sock = socket_for(name, state)
        for p in (pidfile, sock):
            try:
                p.unlink()
            except OSError:
                pass
        try:
            sock.parent.rmdir()
        except OSError:
            pass
    return reaped
