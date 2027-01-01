"""Autonomous campaign and discovery engine for CyberSnipe.

This module is intentionally fail-closed: live dispatch requires both an explicit
config gate (``pipeline.dispatch_enabled``) and the private marker file
``state/scout_dispatch.enabled``. Discovery is offline-safe when ``fixtures_dir``
is supplied and never submits reports; public submission always requires owner
approval.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import stat
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Optional
from urllib.parse import urlsplit

from bounty_hunter.core.config import inspect_loaded, is_legacy_sample_routing
from bounty_hunter.core.config_io import load_yaml_file
from bounty_hunter.core.diagnostics import dispatch_marker, dispatch_policy
from bounty_hunter.core.models import (
    ProgramDetail,
    ProgramSummary,
    ScopeAsset,
    TaskStatus,
    utc_now,
)
from bounty_hunter.core.policy import limits
from bounty_hunter.core.settings import load_workspace_config
from bounty_hunter.core.state_machine import StateMachine
from bounty_hunter.core.store import Store
from bounty_hunter.runtime import (
    _build_dispatcher,
    _build_registry,
    _build_task_runner,
    _load_program_details_from_store,
    _locked_store,
)

STATE_FILE = "state/campaign.json"
LOG_FILE = "state/campaign.log"
STOP_FILE = "state/campaign.stop"
CAMPAIGN_JOB = "autonomous_campaign"

_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_STATE_DEFAULTS: dict[str, Any] = {
    "running": False,
    "stale_running": False,
    "pid": None,
    "cycle": 0,
    "started_at": None,
    "updated_at": None,
    "last_cycle": None,
    "last_status": None,
    "last_error": None,
    "stop_requested": False,
    "active_cycle": None,
    "active_phase": None,
    "active_started_at": None,
}

CYCLE_PHASES: tuple[str, ...] = (
    "scope_sync",
    "discovery",
    "qualify_enqueue",
    "drain",
    "finalize",
)

# Task statuses that mean work is queued or in-flight for a case. A case
# whose tasks are all terminal and which has no finding packet is stale and
# must not block future leads on the same target.
_OPEN_TASK_STATUSES: frozenset[str] = frozenset(
    {
        TaskStatus.PENDING.value,
        TaskStatus.QUEUED.value,
        TaskStatus.PROVISIONING.value,
        TaskStatus.READY.value,
        TaskStatus.RUNNING.value,
        TaskStatus.VALIDATING.value,
        TaskStatus.TRIAGE.value,
        TaskStatus.NEEDS_PIVOT.value,
    }
)


class CampaignBlocked(RuntimeError):
    """Raised when the campaign cannot run because the dispatch gate is closed."""


# ---------------------------------------------------------------------------
# Paths and private filesystem helpers
# ---------------------------------------------------------------------------

def _workspace_root(ws) -> Path:
    return Path(ws).expanduser()


def campaign_state_path(ws) -> Path:
    return _workspace_root(ws) / STATE_FILE


def campaign_log_path(ws) -> Path:
    return _workspace_root(ws) / LOG_FILE


def campaign_stop_path(ws) -> Path:
    return _workspace_root(ws) / STOP_FILE


def _is_posix_os() -> bool:
    return getattr(os, "name", "") == "posix"


def _lstat(path: Path):
    try:
        return os.lstat(path)
    except FileNotFoundError:
        return None


def _same_open_file(info, opened) -> bool:
    """Confirm an opened descriptor still matches the inspected path."""
    if not stat.S_ISREG(opened.st_mode):
        return False
    if _is_posix_os():
        try:
            return bool(os.path.samestat(info, opened))
        except (AttributeError, OSError, ValueError):
            return False
    # Windows-like filesystems can report st_nlink 0 or synthetic/zero
    # st_dev/st_ino values and unreliable samestat results. Compare whatever
    # stable identity fields are available, falling back to the file size.
    dev_left = getattr(info, "st_dev", None)
    dev_right = getattr(opened, "st_dev", None)
    if dev_left not in (None, 0) and dev_right not in (None, 0) and dev_left != dev_right:
        return False
    ino_left = getattr(info, "st_ino", None)
    ino_right = getattr(opened, "st_ino", None)
    if ino_left not in (None, 0) and ino_right not in (None, 0):
        return ino_left == ino_right
    size_left = getattr(info, "st_size", None)
    size_right = getattr(opened, "st_size", None)
    if size_left is not None and size_right is not None:
        return size_left == size_right
    return True


def _apply_fd_mode(fd: int, mode: int) -> None:
    """Apply POSIX mode bits to an open descriptor, tolerating Windows gaps."""
    fchmod = getattr(os, "fchmod", None)
    if not callable(fchmod):
        if _is_posix_os():
            raise OSError("unable to secure file permissions: fchmod unavailable")
        return
    try:
        fchmod(fd, mode)
    except (OSError, NotImplementedError):
        # Windows only maps a read-only bit, not POSIX mode bits; POSIX stays strict.
        if _is_posix_os():
            raise


def _ensure_private_dir(path: Path, mode: int = 0o700) -> Path:
    path = Path(path)
    info = _lstat(path)
    if info is None:
        try:
            os.mkdir(path, mode)
        except FileExistsError:
            pass
        except OSError as exc:
            raise ValueError("unable to create private directory") from exc
        info = _lstat(path)
    if info is None:
        raise ValueError("unable to inspect private directory")
    if stat.S_ISLNK(info.st_mode):
        raise ValueError("private directory must not be a symlink")
    if not stat.S_ISDIR(info.st_mode):
        raise ValueError("private path must be a directory")
    try:
        os.chmod(path, mode)
    except (OSError, NotImplementedError, AttributeError) as exc:
        if _is_posix_os():
            raise ValueError("unable to secure private directory permissions") from exc
    return path


def _read_regular_bytes(path: Path, limit: int = 1024 * 1024) -> bytes:
    path = Path(path)
    try:
        info = os.lstat(path)
    except OSError as exc:
        raise ValueError("unable to inspect file") from exc
    if stat.S_ISLNK(info.st_mode):
        raise ValueError("refusing symlink file")
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("refusing non-regular file")
    if info.st_size > limit:
        raise ValueError("file is too large")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
    )
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise ValueError("unable to read file") from exc
    try:
        opened = os.fstat(fd)
        if not _same_open_file(info, opened):
            raise ValueError("file changed while opening")
        with os.fdopen(fd, "rb") as stream:
            fd = None
            data = stream.read(limit + 1)
    except OSError as exc:
        raise ValueError("unable to read file") from exc
    finally:
        if fd is not None:
            os.close(fd)
    if len(data) > limit:
        raise ValueError("file is too large")
    return data


def _atomic_write_private(path: Path, data: bytes, mode: int = 0o600) -> None:
    """Write a private regular file atomically, refusing symlink destinations."""
    path = Path(path)
    info = _lstat(path)
    if info is not None:
        if stat.S_ISLNK(info.st_mode):
            raise ValueError("refusing symlink destination")
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("refusing non-regular destination")
    parent_info = _lstat(path.parent)
    if parent_info is not None and stat.S_ISLNK(parent_info.st_mode):
        raise ValueError("refusing symlink directory")
    token = os.urandom(8).hex()
    temp = path.with_name(f".{path.name}.tmp-{token}")
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_BINARY", 0)
    )
    fd = None
    try:
        fd = os.open(temp, flags, mode)
        _apply_fd_mode(fd, mode)
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError("short write")
            view = view[written:]
        os.close(fd)
        fd = None
        latest = _lstat(path)
        if latest is not None:
            if stat.S_ISLNK(latest.st_mode):
                raise ValueError("refusing symlink destination")
            if not stat.S_ISREG(latest.st_mode):
                raise ValueError("refusing non-regular destination")
        os.replace(temp, path)
    except Exception:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(temp)
        except OSError:
            pass
        raise


def _write_json_private(path: Path, data: Any, mode: int = 0o600) -> None:
    _ensure_private_dir(Path(path).parent, 0o700)
    payload = (json.dumps(data, indent=2, sort_keys=False, default=str) + "\n").encode("utf-8")
    _atomic_write_private(path, payload, mode)


def _remove_regular_file(path: Path) -> None:
    info = _lstat(path)
    if info is None:
        return
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise ValueError("refusing invalid marker file")
    os.unlink(path)


# ---------------------------------------------------------------------------
# Sanitization and environment helpers
# ---------------------------------------------------------------------------

def _sanitize_text(value: Any, limit: int = 300) -> str:
    text = str(value if value is not None else "")
    text = text.replace("\r", " ").replace("\n", " ").replace("\x00", " ")
    text = re.sub(r"\s+", " ", text).strip()
    text = re.sub(
        r"(?i)\b(api[_-]?key|access[_-]?token|refresh[_-]?token|token|secret|password|authorization)\b\s*[:=]\s*\S+",
        r"\1=<redacted>",
        text,
    )
    text = re.sub(r"\bsk-[A-Za-z0-9_-]{8,}\b", "<redacted>", text)
    text = re.sub(r"(?i)\bbearer\s+[A-Za-z0-9._~+/-]{8,}=*", "Bearer <redacted>", text)
    return text[: max(0, int(limit))]


def _parse_env_text(text: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].lstrip()
        if "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        if not _KEY_RE.fullmatch(key):
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            quote = value[0]
            inner = value[1:-1]
            if quote == '"':
                inner = inner.replace('\\"', '"').replace("\\\\", "\\")
            else:
                inner = inner.replace("\\'", "'")
            value = inner
        result[key] = value
    return result


def _read_workspace_env(root: Path) -> dict[str, str]:
    path = root / ".env"
    info = _lstat(path)
    if info is None:
        return {}
    if stat.S_ISLNK(info.st_mode):
        raise ValueError(".env must not be a symlink")
    if not stat.S_ISREG(info.st_mode):
        raise ValueError(".env must be a regular file")
    raw = _read_regular_bytes(path, 1024 * 1024)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("invalid .env encoding") from exc
    return _parse_env_text(text)


def _combined_env(root: Path) -> tuple[dict[str, str], Optional[str]]:
    try:
        combined = dict(_read_workspace_env(root))
    except ValueError:
        return dict(os.environ), "unable to read workspace .env"
    # Existing environment variables take precedence over workspace .env values.
    combined.update(os.environ)
    return combined, None


def _load_workspace_env_lazy(root: Path) -> None:
    try:
        from bounty_hunter.core import env as env_module  # type: ignore[attr-defined]
    except Exception:
        return
    loader = getattr(env_module, "load_workspace_env", None)
    if not callable(loader):
        return
    try:
        loader(root)
    except Exception:
        return


# ---------------------------------------------------------------------------
# Campaign state and stop marker
# ---------------------------------------------------------------------------

def _merge_state_defaults(data: Optional[Mapping[str, Any]]) -> dict[str, Any]:
    state = dict(_STATE_DEFAULTS)
    if isinstance(data, Mapping):
        state.update({str(k): v for k, v in data.items()})
    state["running"] = bool(state.get("running", False))
    try:
        state["cycle"] = max(0, int(state.get("cycle", 0) or 0))
    except (TypeError, ValueError, OverflowError):
        state["cycle"] = 0
    pid = state.get("pid")
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        state["pid"] = None
    return state


def _read_campaign_state(root: Path) -> tuple[dict[str, Any], Optional[str]]:
    path = campaign_state_path(root)
    info = _lstat(path)
    if info is None:
        return _merge_state_defaults(None), None
    try:
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise ValueError("campaign state must be a regular file")
        raw = _read_regular_bytes(path, 256 * 1024)
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("campaign state must be an object")
        return _merge_state_defaults(data), None
    except Exception:
        return _merge_state_defaults(None), "campaign state invalid"


def _pid_alive(pid: Any) -> bool:
    """Cross-platform process liveness check safe to use on Windows.

    ``os.kill(pid, 0)`` terminates processes on Windows, so Windows uses the
    Win32 process API instead.
    """
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return False
    if os.name == "posix":
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        except (OSError, ValueError):
            return False
        try:
            raw = Path(f"/proc/{pid}/stat").read_bytes()
            if raw:
                tail = raw.rsplit(b")", 1)[-1].lstrip()
                if tail[:1] == b"Z":
                    return False
        except OSError:
            pass
        return True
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


def _campaign_running_live(state: Mapping[str, Any]) -> bool:
    """Return True only when the state says running and its PID still exists.

    Legacy state files without a PID stay conservative (treated as running) so
    older workspaces are not misreported; all current writers record a PID.
    """
    if not bool(state.get("running", False)):
        return False
    pid = state.get("pid")
    if pid is None:
        return True
    return _pid_alive(pid)


def _reconcile_running_view(state: dict[str, Any]) -> dict[str, Any]:
    """Reconcile an in-memory state snapshot when the recorded PID is dead."""
    if bool(state.get("running", False)) and not _campaign_running_live(state):
        reconciled = dict(state)
        reconciled["running"] = False
        reconciled["stale_running"] = True
        reconciled["active_cycle"] = None
        reconciled["active_phase"] = None
        reconciled["active_started_at"] = None
        return reconciled
    return state


def reconcile_campaign_state(ws, *, force_pid: Optional[int] = None) -> dict[str, Any]:
    """Persistently clear a stale ``running=true`` state.

    A state is stale when its recorded PID is gone, or when ``force_pid`` is
    supplied (the caller's own PID) and the state was written by that process
    even though its campaign worker has already exited.
    """
    root = _workspace_root(ws)
    state, error = _read_campaign_state(root)
    if error:
        return _reconcile_running_view(state)
    recorded_pid = state.get("pid")
    forced = (
        force_pid is not None
        and isinstance(recorded_pid, int)
        and not isinstance(recorded_pid, bool)
        and recorded_pid == force_pid
    )
    if bool(state.get("running", False)) and (not _campaign_running_live(state) or forced):
        stale_pid = state.get("pid")
        now_iso = utc_now().isoformat()
        state.update(
            {
                "running": False,
                "stale_running": True,
                "updated_at": now_iso,
                "active_cycle": None,
                "active_phase": None,
                "active_started_at": None,
            }
        )
        try:
            _write_campaign_state(root, state)
        except Exception:
            pass
        try:
            _append_campaign_log(
                root,
                f"[{now_iso}] cleared stale campaign running state pid={stale_pid}",
            )
        except Exception:
            pass
        return state
    return _reconcile_running_view(state)


def _stop_requested(root: Path) -> bool:
    path = campaign_stop_path(root)
    try:
        return os.path.lexists(path)
    except OSError:
        return False


def _stop_now(root: Path, stop_event=None) -> bool:
    """Return True when the stop marker exists or *stop_event* is set."""
    if stop_event is not None:
        try:
            if stop_event.is_set():
                return True
        except Exception:
            pass
    return _stop_requested(root)


def _remove_stop_marker(root: Path) -> None:
    state_dir = root / "state"
    info = _lstat(state_dir)
    if info is not None:
        if stat.S_ISLNK(info.st_mode):
            raise ValueError("state directory must not be a symlink")
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError("state path must be a directory")
    _remove_regular_file(campaign_stop_path(root))


def _heartbeat_age(state: Mapping[str, Any], now: Optional[datetime] = None) -> Optional[float]:
    raw = state.get("updated_at")
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        text = raw.strip()
        parsed = datetime.fromisoformat(text[:-1] + "+00:00" if text.endswith("Z") else text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    cur = now or utc_now()
    if cur.tzinfo is None:
        cur = cur.replace(tzinfo=timezone.utc)
    return round(max(0.0, (cur - parsed).total_seconds()), 3)


def load_campaign_state(ws) -> dict[str, Any]:
    """Read campaign state safely without raising; never creates files."""
    root = _workspace_root(ws)
    state, error = _read_campaign_state(root)
    if error:
        state["error"] = error
    state = _reconcile_running_view(state)
    stop_marker = _stop_requested(root)
    state["stop_requested"] = bool(state.get("stop_requested")) or stop_marker
    state["stop_marker"] = stop_marker
    return state


def _livestream_redaction_enabled(root: Path) -> bool:
    env = os.environ.get("BOUNTY_REDACTED_LIVESTREAM", "").strip().lower()
    if env in ("1", "true", "yes", "on"):
        return True
    config_dir = root / "config"
    for name in ("pipeline.yaml", "pipeline.json"):
        path = config_dir / name
        try:
            info = os.lstat(path)
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
                continue
            data = load_yaml_file(path)
            if not isinstance(data, Mapping):
                continue
            section = data.get("autonomy")
            if isinstance(section, Mapping) and section.get("redacted_livestream") is True:
                return True
        except Exception:  # noqa: BLE001
            continue
    return False


_CAMPAIGN_LIVESTREAM_CHANNELS: dict[str, Any] = {}
_CAMPAIGN_LIVESTREAM_LOCK = threading.Lock()


def _campaign_livestream_channel(root: Path):
    """Return a sticky per-workspace livestream channel (one-way activation)."""
    from bounty_hunter.core.livestream import LivestreamChannel

    key = str(Path(root).resolve())
    with _CAMPAIGN_LIVESTREAM_LOCK:
        channel = _CAMPAIGN_LIVESTREAM_CHANNELS.get(key)
        if channel is None:
            channel = LivestreamChannel(workspace=Path(root), strict=True)
            _CAMPAIGN_LIVESTREAM_CHANNELS[key] = channel
        if _livestream_redaction_enabled(Path(root)) and not channel.active:
            channel.activate()
        return channel


def _append_campaign_log(root: Path, message: Any) -> None:
    line = _sanitize_text(message, 300)
    if not line:
        return
    try:
        channel = _campaign_livestream_channel(Path(root))
        line = channel.render(line)
    except Exception:  # noqa: BLE001 — never emit raw text if redaction fails
        line = "[REDACTED: livestream redaction failed]"
    _ensure_private_dir(root / "state", 0o700)
    path = campaign_log_path(root)
    info = _lstat(path)
    if info is not None:
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise ValueError("campaign log must be a regular file")
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_APPEND
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_BINARY", 0)
    )
    fd = os.open(path, flags, 0o600)
    try:
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode):
            raise ValueError("campaign log must be a regular file")
        _apply_fd_mode(fd, 0o600)
        os.write(fd, (line + "\n").encode("utf-8"))
    finally:
        os.close(fd)


def _write_cycle_progress_state(
    root: Path,
    *,
    cycle: int,
    phase: str,
    started_at: datetime,
    updated_at: Optional[str] = None,
) -> None:
    current, _ = _read_campaign_state(root)
    state = dict(current)
    state.update(
        {
            "running": _campaign_running_live(current),
            "active_cycle": int(cycle),
            "active_phase": _sanitize_text(phase, 60),
            "active_started_at": started_at.isoformat(),
            "updated_at": updated_at or utc_now().isoformat(),
        }
    )
    _write_json_private(campaign_state_path(root), state, 0o600)


def _start_cycle_progress(root: Path, cycle: int, started_at: datetime) -> None:
    started_iso = started_at.isoformat()
    try:
        _write_cycle_progress_state(
            root,
            cycle=cycle,
            phase="scope_sync",
            started_at=started_at,
            updated_at=started_iso,
        )
    except Exception:
        pass
    try:
        _append_campaign_log(
            root, f"[{started_iso}] cycle={cycle} started phase=scope_sync"
        )
    except Exception:
        pass


def _set_cycle_phase(
    root: Path,
    cycle: int,
    phase: str,
    started_at: datetime,
    phases: list[str],
) -> None:
    if phase in CYCLE_PHASES and phase not in phases:
        phases.append(phase)
    now_iso = utc_now().isoformat()
    try:
        _write_cycle_progress_state(
            root,
            cycle=cycle,
            phase=phase,
            started_at=started_at,
            updated_at=now_iso,
        )
    except Exception:
        pass
    try:
        _append_campaign_log(root, f"[{now_iso}] cycle={cycle} phase={phase}")
    except Exception:
        pass


def _record_cycle_failure(root: Path, exc: BaseException) -> None:
    """Clear active progress and persist last_error when a cycle raises."""
    try:
        current, _ = _read_campaign_state(root)
    except Exception:
        return
    if current.get("active_cycle") is None and current.get("active_phase") is None:
        return
    active_cycle = current.get("active_cycle")
    last_phase = _sanitize_text(current.get("active_phase") or "", 60)
    detail = str(exc)
    message = _sanitize_text(
        f"cycle failed: {type(exc).__name__}: {detail}" if detail else f"cycle failed: {type(exc).__name__}",
        300,
    )
    failed_at = utc_now().isoformat()
    state = dict(current)
    state.update(
        {
            "running": _campaign_running_live(current),
            "active_cycle": None,
            "active_phase": None,
            "active_started_at": None,
            "last_status": "failed",
            "last_error": message,
            "updated_at": failed_at,
        }
    )
    try:
        _write_json_private(campaign_state_path(root), state, 0o600)
    except Exception:
        pass
    try:
        _append_campaign_log(
            root,
            (
                f"[{failed_at}] cycle={active_cycle} status=failed "
                f"phase={last_phase} error={message}"
            ),
        )
    except Exception:
        pass


def _record_cycle_not_started(
    root: Path,
    *,
    status: str,
    message: str,
    cycle: Optional[int] = None,
    timestamp: Optional[str] = None,
    require_workspace: bool = False,
) -> None:
    """Best-effort state/log update when a cycle could not start.

    Never raises or acquires the workspace lock.  Existing running/cycle/
    last_cycle fields are preserved while stale active progress is cleared.
    """
    try:
        if require_workspace and not _workspace_initialized(root):
            if _lstat(campaign_state_path(root)) is None:
                return
        current, _ = _read_campaign_state(root)
        now_iso = timestamp or utc_now().isoformat()
        clean_message = _sanitize_text(message, 300)
        state = dict(current)
        state.update(
            {
                "running": _campaign_running_live(current),
                "active_cycle": None,
                "active_phase": None,
                "active_started_at": None,
                "last_status": _sanitize_text(status, 40) or "failed",
                "last_error": clean_message,
                "updated_at": now_iso,
            }
        )
        try:
            _write_json_private(campaign_state_path(root), state, 0o600)
        except Exception:
            pass
        if cycle is None:
            raw_cycle = current.get("cycle", 0)
            try:
                cycle = max(0, int(raw_cycle or 0))
            except (TypeError, ValueError, OverflowError):
                cycle = 0
        try:
            _append_campaign_log(
                root,
                f"[{now_iso}] cycle={cycle} status={status} error={clean_message}",
            )
        except Exception:
            pass
    except Exception:
        return


# ---------------------------------------------------------------------------
# Campaign lifecycle notifications
# ---------------------------------------------------------------------------

def _campaign_event_payload(
    status: str,
    *,
    cycle: Optional[int] = None,
    cycles: Optional[int] = None,
    report: Optional[Mapping[str, Any]] = None,
    error: Any = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {"status": _sanitize_text(status, 40) or "failed"}
    if cycle is not None:
        try:
            value = int(cycle)
        except (TypeError, ValueError, OverflowError):
            value = None
        if value is not None and value >= 0:
            payload["cycle"] = value
    if cycles is not None:
        try:
            value = int(cycles)
        except (TypeError, ValueError, OverflowError):
            value = None
        if value is not None and value >= 0:
            payload["cycles"] = value
    if isinstance(report, Mapping):
        for key in (
            "programs_synced",
            "diffs_detected",
            "leads_generated",
            "leads_qualified",
            "leads_enqueued",
            "leads_skipped",
            "tasks_queued",
        ):
            value = report.get(key)
            if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
                payload[key] = value
        for key in ("started_at", "finished_at"):
            raw = report.get(key)
            if isinstance(raw, str) and raw.strip():
                payload[key] = _sanitize_text(raw, 64)
    if error is not None and str(error).strip():
        payload["error"] = _sanitize_text(error, 300)
    return payload


def _emit_campaign_notification(
    root: Path,
    kind: str,
    payload: Mapping[str, Any],
    *,
    store: Any = None,
    cfg: Any = None,
    fingerprint: Optional[str] = None,
) -> None:
    """Best-effort durable notification for a campaign lifecycle outcome."""
    if not _workspace_initialized(root):
        return
    own_store = store is None
    try:
        from bounty_hunter.core.notifications import (
            NotificationDispatcher,
            NotificationOutbox,
        )

        if store is None:
            store = Store(root / "state" / "pipeline.db")
        outbox = NotificationOutbox(store)
        ident = (
            payload.get("started_at")
            or payload.get("finished_at")
            or payload.get("cycle")
            or utc_now().isoformat()
        )
        fp = fingerprint or f"{kind}:{payload.get('status', '')}:{ident}"
        outbox.enqueue(kind, fp, dict(payload))
        try:
            if cfg is None:
                cfg = load_workspace_config(root, allow_example_fallback=False)
            dispatcher = _build_dispatcher(root, store, cfg)
        except Exception:
            dispatcher = NotificationDispatcher(
                outbox,
                alerts_log=root / "state" / "alerts.jsonl",
            )
        dispatcher.flush()
    except Exception:
        return
    finally:
        if own_store and store is not None:
            try:
                store.close()
            except Exception:
                pass


def _run_notification_kind(status: str) -> str:
    return {
        "completed": "campaign_completed",
        "stopped": "campaign_stopped",
        "blocked": "campaign_blocked",
        "busy": "campaign_failed",
        "failed": "campaign_failed",
        "error": "campaign_failed",
    }.get(str(status or "").strip().lower(), "campaign_failed")


# ---------------------------------------------------------------------------
# Dispatch gate editing
# ---------------------------------------------------------------------------

def _workspace_initialized(root: Path) -> bool:
    try:
        root_info = os.lstat(root)
    except OSError:
        return False
    if stat.S_ISLNK(root_info.st_mode) or not stat.S_ISDIR(root_info.st_mode):
        return False
    config_dir = root / "config"
    try:
        config_info = os.lstat(config_dir)
    except OSError:
        return False
    if stat.S_ISLNK(config_info.st_mode) or not stat.S_ISDIR(config_info.st_mode):
        return False
    for name in ("pipeline.yaml", "pipeline.json"):
        try:
            info = os.lstat(config_dir / name)
        except FileNotFoundError:
            continue
        except OSError:
            continue
        if stat.S_ISREG(info.st_mode) and not stat.S_ISLNK(info.st_mode):
            return True
    return False


def _pipeline_config_path(root: Path) -> Path:
    config_dir = root / "config"
    info = _lstat(config_dir)
    if info is None or stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise ValueError("config directory is missing or invalid")
    yaml_path = config_dir / "pipeline.yaml"
    json_path = config_dir / "pipeline.json"
    yaml_exists = os.path.lexists(yaml_path)
    json_exists = os.path.lexists(json_path)
    if yaml_exists and json_exists:
        raise ValueError("ambiguous pipeline settings")
    path = yaml_path if yaml_exists else json_path if json_exists else None
    if path is None:
        raise ValueError("workspace is not initialized: missing config/pipeline.yaml or .json")
    file_info = os.lstat(path)
    if stat.S_ISLNK(file_info.st_mode):
        raise ValueError("refusing symlink pipeline configuration")
    if not stat.S_ISREG(file_info.st_mode):
        raise ValueError("pipeline configuration must be a regular file")
    return path


def _yaml_comment_index(text: str) -> Optional[int]:
    in_single = False
    in_double = False
    for idx, ch in enumerate(text):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or text[idx - 1].isspace():
                return idx
    return None


def _parse_yaml_text(text: str) -> Any:
    try:
        import yaml  # type: ignore[import-untyped]
    except ImportError:
        from bounty_hunter.core.config_io import _stdlib_yaml_load

        return _stdlib_yaml_load(text)

    from bounty_hunter.core.config_io import _unique

    class _StrictLoader(yaml.SafeLoader):
        def construct_mapping(self, node, deep=False):
            return _unique(self.construct_pairs(node, deep=deep))

    data = yaml.load(text, Loader=_StrictLoader)
    return {} if data is None else data


def _split_line_ending(raw: str) -> tuple[str, str]:
    if raw.endswith("\r\n"):
        return raw[:-2], "\r\n"
    if raw.endswith("\n"):
        return raw[:-1], "\n"
    return raw, ""


def _replace_yaml_dispatch_line(text: str, enabled: bool) -> Optional[str]:
    target = "true" if enabled else "false"
    lines = text.splitlines(keepends=True)
    pipeline_idx: Optional[int] = None
    for idx, raw in enumerate(lines):
        body, _ending = _split_line_ending(raw)
        if not body.strip() or body.lstrip().startswith("#"):
            continue
        if body[0].isspace():
            continue
        match = re.match(r"^pipeline\s*:\s*(.*)$", body)
        if match:
            rest = match.group(1)
            comment_idx = _yaml_comment_index(rest)
            value_part = rest[:comment_idx] if comment_idx is not None else rest
            if value_part.strip():
                return None  # inline mapping: use safe rewrite fallback
            pipeline_idx = idx
            break
    if pipeline_idx is None:
        return None

    block_end = len(lines)
    for idx in range(pipeline_idx + 1, len(lines)):
        body, _ending = _split_line_ending(lines[idx])
        if not body.strip() or body.lstrip().startswith("#"):
            continue
        if not body[0].isspace():
            block_end = idx
            break

    child_indent: Optional[int] = None
    dispatch_idx: Optional[int] = None
    for idx in range(pipeline_idx + 1, block_end):
        body, ending = _split_line_ending(lines[idx])
        if not body.strip() or body.lstrip().startswith("#"):
            continue
        indent = len(body) - len(body.lstrip(" "))
        if child_indent is None:
            child_indent = indent
        match = re.match(r"^(\s*)(dispatch_enabled)(\s*:\s*)(.*)$", body)
        if match:
            prefix = match.group(1) + match.group(2) + match.group(3)
            raw_value = match.group(4)
            comment_idx = _yaml_comment_index(raw_value)
            if comment_idx is None:
                new_raw_value = target
            else:
                before = raw_value[:comment_idx]
                after = raw_value[comment_idx:]
                lead = before[: len(before) - len(before.lstrip())]
                trail = before[len(before.rstrip()) :]
                new_raw_value = f"{lead}{target}{trail}{after}"
            lines[idx] = prefix + new_raw_value + ending
            dispatch_idx = idx
            break

    if dispatch_idx is None:
        indent = child_indent if child_indent is not None else 2
        if not lines[pipeline_idx].endswith(("\n", "\r")):
            lines[pipeline_idx] += "\n"
        lines.insert(pipeline_idx + 1, f"{' ' * indent}dispatch_enabled: {target}\n")
    return "".join(lines)


def _safe_rewrite_pipeline_text(text: str, enabled: bool, *, suffix: str) -> str:
    if suffix == ".json":
        data = json.loads(text)
        if not isinstance(data, dict):
            raise ValueError("pipeline configuration must be a mapping")
        pipeline = data.get("pipeline")
        if not isinstance(pipeline, dict):
            pipeline = {}
            data["pipeline"] = pipeline
        pipeline["dispatch_enabled"] = bool(enabled)
        return json.dumps(data, indent=2) + "\n"

    data = _parse_yaml_text(text)
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise ValueError("pipeline configuration must be a mapping")
    pipeline = data.get("pipeline")
    if not isinstance(pipeline, dict):
        pipeline = {}
        data["pipeline"] = pipeline
    pipeline["dispatch_enabled"] = bool(enabled)
    try:
        import yaml  # type: ignore[import-untyped]
    except ImportError as exc:
        raise ValueError("YAML writer unavailable") from exc
    return yaml.safe_dump(data, sort_keys=False, default_flow_style=False)


def _verify_pipeline_text(text: str, enabled: bool, *, suffix: str) -> bool:
    try:
        if suffix == ".json":
            data = json.loads(text)
        else:
            data = _parse_yaml_text(text)
    except Exception:
        return False
    if not isinstance(data, dict):
        return False
    pipeline = data.get("pipeline")
    if not isinstance(pipeline, dict):
        return False
    return pipeline.get("dispatch_enabled") is bool(enabled)


def _updated_pipeline_text(text: str, enabled: bool, *, suffix: str) -> str:
    candidate: Optional[str] = None
    if suffix != ".json":
        try:
            candidate = _replace_yaml_dispatch_line(text, enabled)
        except Exception:
            candidate = None
        if candidate is not None and _verify_pipeline_text(candidate, enabled, suffix=suffix):
            return candidate
    candidate = _safe_rewrite_pipeline_text(text, enabled, suffix=suffix)
    if not _verify_pipeline_text(candidate, enabled, suffix=suffix):
        raise ValueError("pipeline configuration verification failed")
    return candidate


def _dispatch_failure(root: Path, error: str) -> dict[str, Any]:
    gate = "Blocked"
    marker = "Unknown"
    try:
        cfg = load_workspace_config(root, allow_example_fallback=False)
        policy = dispatch_policy(cfg)
        gate = str(policy.get("effective") or "Blocked")
        marker = str(policy.get("marker") or "Unknown")
    except Exception:
        try:
            marker = dispatch_marker(root)
        except Exception:
            marker = "Unknown"
    return {
        "ok": False,
        "error": _sanitize_text(error, 300),
        "dispatch_enabled": False,
        "dispatch_gate": gate,
        "marker": marker,
    }


def set_dispatch(ws, enabled: bool) -> dict[str, Any]:
    """Enable or disable the live dispatch gate consistently and fail closed."""
    root = _workspace_root(ws)
    requested = bool(enabled)
    try:
        root_info = os.lstat(root)
        if stat.S_ISLNK(root_info.st_mode) or not stat.S_ISDIR(root_info.st_mode):
            return _dispatch_failure(root, "workspace must be a real directory")
        if not _workspace_initialized(root):
            return _dispatch_failure(root, "workspace is not initialized")
        pipe_path = _pipeline_config_path(root)
        state_dir = root / "state"
        state_info = _lstat(state_dir)
        if state_info is not None:
            if stat.S_ISLNK(state_info.st_mode):
                return _dispatch_failure(root, "state directory must not be a symlink")
            if not stat.S_ISDIR(state_info.st_mode):
                return _dispatch_failure(root, "state path must be a directory")
        marker_path = state_dir / "scout_dispatch.enabled"
        marker_info = _lstat(marker_path)
        marker_existed = marker_info is not None
        original_marker: Optional[bytes] = None
        if marker_info is not None:
            if stat.S_ISLNK(marker_info.st_mode) or not stat.S_ISREG(marker_info.st_mode):
                return _dispatch_failure(root, "refusing invalid dispatch marker")
            original_marker = _read_regular_bytes(marker_path, 64)

        original_bytes = _read_regular_bytes(pipe_path, 2 * 1024 * 1024)
        try:
            original_text = original_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            return _dispatch_failure(root, "pipeline configuration is not valid UTF-8")

        updated_text = _updated_pipeline_text(original_text, requested, suffix=pipe_path.suffix)
        _atomic_write_private(pipe_path, updated_text.encode("utf-8"), 0o600)

        try:
            if requested:
                _ensure_private_dir(state_dir, 0o700)
                _atomic_write_private(marker_path, b"enabled\n", 0o600)
            elif marker_existed:
                _remove_regular_file(marker_path)

            cfg = load_workspace_config(root, allow_example_fallback=False)
            policy = dispatch_policy(cfg)
            expected = "Enabled" if requested else "Disabled"
            if policy.get("effective") != expected:
                raise ValueError(
                    f"dispatch verification failed: expected {expected}, got {policy.get('effective')}"
                )
        except Exception as exc:
            # Roll back the config file and marker to their original state.
            try:
                _atomic_write_private(pipe_path, original_bytes, 0o600)
            except Exception:
                pass
            try:
                if marker_existed and original_marker is not None:
                    _ensure_private_dir(state_dir, 0o700)
                    _atomic_write_private(marker_path, original_marker, 0o600)
                elif not marker_existed:
                    info = _lstat(marker_path)
                    if info is not None and stat.S_ISREG(info.st_mode):
                        os.unlink(marker_path)
            except Exception:
                pass
            return _dispatch_failure(root, str(exc) or "dispatch verification failed")

        return {
            "ok": True,
            "dispatch_enabled": requested,
            "dispatch_gate": str(policy.get("effective") or "Blocked"),
            "marker": str(policy.get("marker") or "Unknown"),
        }
    except Exception as exc:
        return _dispatch_failure(root, str(exc) or "dispatch update failed")


# ---------------------------------------------------------------------------
# Read-only campaign status
# ---------------------------------------------------------------------------

def _safe_section(root: Path, name: str) -> dict[str, Any]:
    for suffix in (".yaml", ".json"):
        path = root / "config" / f"{name}{suffix}"
        info = _lstat(path)
        if info is None:
            continue
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            return {}
        try:
            return load_yaml_file(path)
        except Exception:
            return {}
    return {}


def _is_regular_file(path: Path) -> bool:
    info = _lstat(path)
    return info is not None and not stat.S_ISLNK(info.st_mode) and stat.S_ISREG(info.st_mode)


def _read_json_metadata(path: Path, limit: int = 512 * 1024) -> Optional[dict[str, Any]]:
    if not _is_regular_file(path):
        return None
    try:
        raw = _read_regular_bytes(path, limit)
        data = json.loads(raw.decode("utf-8"))
    except Exception:
        return None
    return data if isinstance(data, dict) else None


def _read_text_metadata(path: Path, limit: int = 128 * 1024) -> Optional[str]:
    if not _is_regular_file(path):
        return None
    try:
        return _read_regular_bytes(path, limit).decode("utf-8", errors="replace")
    except Exception:
        return None


def _review_verdict_for(finding_dir: Path, case_dir: Path) -> tuple[str, bool]:
    for candidate in (finding_dir / "review.json", case_dir / "review.json"):
        data = _read_json_metadata(candidate)
        if data is not None:
            verdict = str(data.get("verdict") or data.get("decision") or "").strip().lower()
            if verdict in ("pass", "passed", "reject", "rejected"):
                return ("pass" if verdict.startswith("pass") else "reject"), True
            return (verdict or "pending"), True
    for candidate in (finding_dir / "review.md", case_dir / "review.md"):
        text = _read_text_metadata(candidate)
        if text is not None:
            match = re.search(r"DECISION\s*:\s*([A-Za-z_-]+)", text, re.I)
            if match:
                word = match.group(1).strip().lower()
                return ("pass" if word.startswith("pass") else "reject"), True
            return "pending", True
    return "pending", False


def _second_opinion_for(case_dir: Path) -> tuple[str, bool]:
    data = _read_json_metadata(case_dir / "second-opinion.json")
    if data is not None:
        opinions = data.get("opinions")
        verdicts: list[str] = []
        if isinstance(opinions, list):
            for item in opinions:
                if isinstance(item, dict):
                    verdicts.append(str(item.get("verdict") or "").lower())
        if any("dissent" in v for v in verdicts):
            return "dissent", True
        return "concurring", True
    text = _read_text_metadata(case_dir / "second-opinion.md")
    if text is not None:
        if "DISSENT" in text.upper():
            return "dissent", True
        return "concurring", True
    return "pending", False


def _scan_findings(root: Path) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    cases_dir = root / "cases"
    info = _lstat(cases_dir)
    if info is None or stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        return findings
    try:
        case_entries = sorted(cases_dir.iterdir(), key=lambda p: p.name)
    except OSError:
        return findings
    for case_dir in case_entries:
        cinfo = _lstat(case_dir)
        if cinfo is None or stat.S_ISLNK(cinfo.st_mode) or not stat.S_ISDIR(cinfo.st_mode):
            continue
        findings_dir = case_dir / "findings"
        finfo = _lstat(findings_dir)
        if finfo is None or stat.S_ISLNK(finfo.st_mode) or not stat.S_ISDIR(finfo.st_mode):
            continue
        try:
            finding_entries = sorted(findings_dir.iterdir(), key=lambda p: p.name)
        except OSError:
            continue
        for finding_dir in finding_entries:
            dir_info = _lstat(finding_dir)
            if dir_info is None or stat.S_ISLNK(dir_info.st_mode) or not stat.S_ISDIR(dir_info.st_mode):
                continue
            payload = _read_json_metadata(finding_dir / "finding.json")
            if payload is None:
                continue
            try:
                mtime = os.lstat(finding_dir / "finding.json").st_mtime
            except OSError:
                mtime = 0.0
            finding_id = str(payload.get("id") or payload.get("finding_id") or finding_dir.name)
            title = _sanitize_text(payload.get("title") or finding_id, 200)
            severity = _sanitize_text(payload.get("severity") or "", 40)
            asset = _sanitize_text(payload.get("asset") or "", 300)
            case_id = str(payload.get("case_id") or case_dir.name)
            program_key = str(payload.get("program_key") or "")
            report_ready = _is_regular_file(finding_dir / "report.md")
            review_verdict, review_present = _review_verdict_for(finding_dir, case_dir)
            second_opinion, second_opinion_present = _second_opinion_for(case_dir)

            approval_payload = _read_json_metadata(finding_dir / "approval.json")
            approval_present = approval_payload is not None
            if approval_present:
                if approval_payload.get("consumed") is True:
                    approval_status = "consumed"
                elif approval_payload.get("approved") is True:
                    approval_status = "approved"
                else:
                    approval_status = "pending"
            else:
                approval_status = "missing"

            submission_present = _is_regular_file(finding_dir / "submission.json")
            submission_status = "submitted" if submission_present else "not_submitted"
            submission_draft_present = _is_regular_file(finding_dir / "submission_draft.json")

            findings.append(
                {
                    "finding_id": finding_id,
                    "case_id": case_id,
                    "program_key": program_key,
                    "title": title,
                    "severity": severity,
                    "asset": asset,
                    "report_ready": report_ready,
                    "review_verdict": review_verdict,
                    "review_present": review_present,
                    "second_opinion": second_opinion,
                    "second_opinion_present": second_opinion_present,
                    "approval_required": True,
                    "approval_present": approval_present,
                    "approval_status": approval_status,
                    "submission_draft": "present" if submission_draft_present else "none",
                    "submission_draft_present": submission_draft_present,
                    "submission_present": submission_present,
                    "submission_status": submission_status,
                    "_mtime": mtime,
                }
            )
    findings.sort(key=lambda item: (item.get("_mtime", 0.0), item.get("finding_id", "")), reverse=True)
    for item in findings:
        item.pop("_mtime", None)
    return findings[:100]


def _log_tail(root: Path) -> tuple[list[str], Optional[str]]:
    path = campaign_log_path(root)
    info = _lstat(path)
    if info is None:
        return [], None
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        return [], "campaign log invalid"
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
    )
    try:
        fd = os.open(path, flags)
    except OSError:
        return [], "campaign log unavailable"
    try:
        opened = os.fstat(fd)
        if not _same_open_file(info, opened):
            return [], "campaign log invalid"
        size = opened.st_size
        limit = 16 * 1024
        if size > limit:
            os.lseek(fd, size - limit, os.SEEK_SET)
        data = os.read(fd, limit)
    except OSError:
        return [], "campaign log unavailable"
    finally:
        os.close(fd)
    text = data.decode("utf-8", errors="replace")
    lines = [line[:300] for line in text.splitlines()]
    return lines[-60:], None


def campaign_status(ws) -> dict[str, Any]:
    """Return a strictly read-only snapshot of workspace, config, store, and campaign."""
    root = _workspace_root(ws)
    errors: list[str] = []
    initialized = _workspace_initialized(root)
    if not initialized:
        errors.append("workspace is not initialized")
    combined, env_error = _combined_env(root)
    if env_error:
        errors.append(env_error)

    cfg = None
    diagnostics: list[Any] = []
    failures = 0
    warnings = 0
    routing: Mapping[str, Any] = {}
    platforms: Mapping[str, Any] = {}
    if initialized:
        try:
            cfg = load_workspace_config(root, allow_example_fallback=False)
        except Exception:
            failures = 1
            errors.append("failed to parse configuration")
            routing = _safe_section(root, "routing")
            platforms = _safe_section(root, "platforms")
        else:
            routing = cfg.routing if isinstance(cfg.routing, Mapping) else {}
            platforms = cfg.platforms if isinstance(cfg.platforms, Mapping) else {}
            try:
                diagnostics, _counts = inspect_loaded(cfg, env=combined)
                failures = sum(1 for d in diagnostics if d.level == "fail")
                warnings = sum(1 for d in diagnostics if d.level == "warn")
            except Exception:
                failures = max(1, failures)
                errors.append("configuration diagnostics unavailable")

    roles_cfg = routing.get("roles") if isinstance(routing.get("roles"), Mapping) else {}
    referenced_providers: set[str] = set()
    for role in roles_cfg.values():
        if not isinstance(role, Mapping):
            continue
        direct_provider = role.get("provider")
        if direct_provider:
            referenced_providers.add(str(direct_provider))
        for key in ("candidates", "fallbacks"):
            entries = role.get(key)
            if isinstance(entries, Mapping):
                entries = list(entries.values())
            if not isinstance(entries, (list, tuple)):
                continue
            for entry in entries:
                if isinstance(entry, Mapping):
                    entry_provider = entry.get("provider")
                    if entry_provider:
                        referenced_providers.add(str(entry_provider))

    providers: list[dict[str, Any]] = []
    provider_state: dict[str, tuple[bool, bool]] = {}
    missing: set[str] = set()
    legacy_sample = is_legacy_sample_routing(root)
    providers_cfg = routing.get("providers") if isinstance(routing.get("providers"), Mapping) else {}
    for name, pcfg in providers_cfg.items():
        if not isinstance(pcfg, Mapping):
            continue
        provider_name = str(name)
        referenced = provider_name in referenced_providers
        env_name = str(pcfg.get("api_key_env") or "").strip()
        local = bool(pcfg.get("local", False))
        configured = bool(local) or not env_name or bool(str(combined.get(env_name, "")).strip())
        if referenced and not local and env_name and not configured and not legacy_sample:
            missing.add(env_name)
        provider_state[provider_name] = (local, configured)
        providers.append(
            {
                "name": provider_name,
                "type": str(pcfg.get("type") or ""),
                "family": str(pcfg.get("family") or ""),
                "local": local,
                "api_key_env": env_name,
                "configured": configured,
                "referenced": referenced,
            }
        )

    roles: dict[str, dict[str, str]] = {}
    for name, role in roles_cfg.items():
        if not isinstance(role, Mapping):
            continue
        provider = role.get("provider")
        model = role.get("model")
        if not provider:
            candidates = role.get("candidates")
            if isinstance(candidates, (list, tuple)) and candidates and isinstance(candidates[0], Mapping):
                provider = candidates[0].get("provider")
                model = model or candidates[0].get("model")
        roles[str(name)] = {
            "provider": str(provider or ""),
            "model": str(model or ""),
        }

    platforms_cfg = platforms.get("platforms") if isinstance(platforms.get("platforms"), Mapping) else {}
    platforms_enabled: list[str] = []
    for name, entry in platforms_cfg.items():
        if isinstance(entry, Mapping):
            enabled = bool(entry.get("enabled", True))
            if enabled:
                platforms_enabled.append(str(name))
            if not enabled:
                continue
            free_sources = entry.get("free_sources")
            if isinstance(free_sources, str):
                has_free_sources = bool(free_sources.strip())
            else:
                has_free_sources = bool(free_sources)
            if has_free_sources:
                continue
            for key in ("api_token_env", "pat_env"):
                env_name = str(entry.get(key) or "").strip()
                if env_name and not str(combined.get(env_name, "")).strip():
                    missing.add(env_name)
        else:
            platforms_enabled.append(str(name))
    platforms_enabled.sort()

    pipeline_cfg = cfg.pipeline.get("pipeline") if cfg is not None and isinstance(cfg.pipeline, Mapping) else {}
    if not isinstance(pipeline_cfg, Mapping):
        pipeline_cfg = {}

    def _flag(key: str) -> Optional[bool]:
        value = pipeline_cfg.get(key)
        return value if type(value) is bool else None

    dispatch_flag = _flag("dispatch_enabled")
    cron_flag = _flag("cron_paused")
    testing_flag = _flag("allow_active_testing_default")
    controls = {
        "dispatch_enabled": dispatch_flag,
        "cron_paused": cron_flag,
        "allow_active_testing_default": testing_flag,
        "dispatch": "Enabled" if dispatch_flag is True else "Disabled" if dispatch_flag is False else "Unknown",
        "scheduled": "Paused" if cron_flag is True else "Unpaused" if cron_flag is False else "Unknown",
        "testing": "Enabled" if testing_flag is True else "Disabled" if testing_flag is False else "Unknown",
    }

    dispatch_gate = "Blocked"
    marker_state = "Unknown"
    if cfg is not None:
        try:
            policy = dispatch_policy(cfg)
            dispatch_gate = str(policy.get("effective") or "Blocked")
            marker_state = str(policy.get("marker") or "Unknown")
        except Exception:
            dispatch_gate = "Blocked"
            try:
                marker_state = dispatch_marker(root)
            except Exception:
                marker_state = "Unknown"
        if dispatch_gate == "Blocked":
            failures += 1
    else:
        try:
            marker_state = dispatch_marker(root)
        except Exception:
            marker_state = "Unknown"

    tasks_by_status: dict[str, int] = {}
    tasks_by_role: dict[str, int] = {}
    tasks_total = 0
    cases_total = 0
    programs_total = 0
    programs_cash_paying = 0
    daily_spend_usd = 0.0
    recent_tasks: list[dict[str, Any]] = []
    recent_cases: list[dict[str, Any]] = []
    leads_total = 0
    try:
        with Store.preview(root / "state" / "pipeline.db") as store:
            if store is not None:
                rows = store.conn.execute(
                    "SELECT task_id, case_id, role, status, last_error, updated_at "
                    "FROM tasks ORDER BY updated_at DESC, task_id DESC"
                ).fetchall()
                tasks_total = len(rows)
                for row in rows:
                    status_value = str(row["status"])
                    role_value = str(row["role"])
                    tasks_by_status[status_value] = tasks_by_status.get(status_value, 0) + 1
                    tasks_by_role[role_value] = tasks_by_role.get(role_value, 0) + 1
                recent_tasks = [
                    {
                        "task_id": str(row["task_id"]),
                        "case_id": str(row["case_id"]),
                        "role": str(row["role"]),
                        "status": str(row["status"]),
                        "last_error": row["last_error"],
                        "updated_at": row["updated_at"],
                    }
                    for row in rows[:20]
                ]
                cases_total = int(
                    store.conn.execute("SELECT COUNT(*) FROM cases").fetchone()[0] or 0
                )
                case_rows = store.conn.execute(
                    "SELECT case_id, program_key, status, updated_at FROM cases "
                    "ORDER BY updated_at DESC, case_id DESC LIMIT 20"
                ).fetchall()
                recent_cases = [
                    {
                        "case_id": str(row["case_id"]),
                        "program_key": str(row["program_key"]),
                        "status": str(row["status"]),
                        "updated_at": row["updated_at"],
                    }
                    for row in case_rows
                ]
                prog_row = store.conn.execute(
                    "SELECT COUNT(*), COALESCE(SUM(CASE WHEN cash_paying = 1 THEN 1 ELSE 0 END), 0) "
                    "FROM programs"
                ).fetchone()
                programs_total = int(prog_row[0] or 0)
                programs_cash_paying = int(prog_row[1] or 0)
                daily_spend_usd = round(float(store.get_daily_spend()), 4)
                leads_total = int(
                    store.conn.execute(
                        "SELECT COUNT(*) FROM tasks WHERE idempotency_key LIKE 'lead:%'"
                    ).fetchone()[0]
                    or 0
                )
    except Exception:
        errors.append("store preview unavailable")

    findings = _scan_findings(root)
    log_tail, log_error = _log_tail(root)
    if log_error:
        errors.append(log_error)

    state, state_error = _read_campaign_state(root)
    if state_error:
        errors.append(state_error)
    state = _reconcile_running_view(state)
    stop_marker = _stop_requested(root)
    heartbeat_age = _heartbeat_age(state)
    raw_active_cycle = state.get("active_cycle")
    active_cycle = (
        raw_active_cycle
        if isinstance(raw_active_cycle, int) and not isinstance(raw_active_cycle, bool)
        else None
    )
    raw_active_phase = state.get("active_phase")
    active_phase = (
        raw_active_phase.strip()
        if isinstance(raw_active_phase, str) and raw_active_phase.strip()
        else None
    )
    raw_active_started = state.get("active_started_at")
    active_started_at = (
        raw_active_started
        if isinstance(raw_active_started, str) and raw_active_started.strip()
        else None
    )
    campaign = {
        "running": bool(state.get("running", False)),
        "stale_running": bool(state.get("stale_running", False)),
        "cycle": int(state.get("cycle", 0) or 0),
        "pid": state.get("pid"),
        "started_at": state.get("started_at"),
        "updated_at": state.get("updated_at"),
        "active_cycle": active_cycle,
        "active_phase": active_phase,
        "active_started_at": active_started_at,
        "last_cycle": state.get("last_cycle"),
        "last_status": state.get("last_status"),
        "last_error": state.get("last_error"),
        "heartbeat_age_seconds": heartbeat_age,
        "stop_requested": bool(state.get("stop_requested")) or stop_marker,
        "stop_marker": stop_marker,
    }

    providers_ready = bool(referenced_providers) and all(
        name in provider_state and (provider_state[name][0] or provider_state[name][1])
        for name in referenced_providers
    )
    ready = bool(
        initialized
        and failures == 0
        and providers_ready
        and bool(roles)
        and not errors
    )

    result: dict[str, Any] = {
        "workspace": str(root),
        "initialized": initialized,
        "ready": ready,
        "healthy": bool(ready),
        "config": {"failures": failures, "warnings": warnings},
        "diagnostics": [
            {"level": d.level, "file": d.file, "message": d.message} for d in diagnostics
        ],
        "providers": providers,
        "roles": roles,
        "missing_env": sorted(missing),
        "sample_routing": legacy_sample,
        "platforms_enabled": platforms_enabled,
        "controls": controls,
        "dispatch_gate": dispatch_gate,
        "dispatch_marker": marker_state,
        "tasks_by_status": tasks_by_status,
        "tasks_by_role": tasks_by_role,
        "tasks_total": tasks_total,
        "cases_total": cases_total,
        "leads_total": leads_total,
        "programs_total": programs_total,
        "programs_cash_paying": programs_cash_paying,
        "daily_spend_usd": daily_spend_usd,
        "recent_tasks": recent_tasks,
        "recent_cases": recent_cases,
        "findings": findings,
        "campaign": campaign,
        "log_tail": log_tail,
    }
    if errors:
        result["errors"] = list(errors)
        result["error"] = "; ".join(errors[:5])
    return result


# ---------------------------------------------------------------------------
# Discovery helpers
# ---------------------------------------------------------------------------

def _discovery_config(cfg) -> dict[str, Any]:
    pipeline = cfg.pipeline if isinstance(getattr(cfg, "pipeline", None), Mapping) else {}
    discovery = pipeline.get("discovery") if isinstance(pipeline, Mapping) else {}
    return discovery if isinstance(discovery, Mapping) else {}


def _cfg_int(discovery: Mapping[str, Any], key: str, default: int, *, minimum: int = 0) -> int:
    raw = discovery.get(key, default)
    if isinstance(raw, bool):
        return default
    try:
        value = int(raw)
    except (TypeError, ValueError, OverflowError):
        return default
    if value < minimum:
        return default
    return value


def _cfg_float(discovery: Mapping[str, Any], key: str, default: float, *, minimum: float = 0.0) -> float:
    raw = discovery.get(key, default)
    if isinstance(raw, bool):
        return default
    try:
        value = float(raw)
    except (TypeError, ValueError, OverflowError):
        return default
    if value != value or value < minimum:
        return default
    return value


def _lane_enabled(lanes_cfg: Mapping[str, Any], name: str, default: bool) -> bool:
    value = lanes_cfg.get(name, default)
    return value if type(value) is bool else default


def _normalized_pinned_refs(discovery: Mapping[str, Any]) -> dict[str, str]:
    raw = discovery.get("pinned_refs")
    if not isinstance(raw, Mapping):
        return {}
    refs: dict[str, str] = {}
    for key, value in raw.items():
        k = str(key or "").strip().lower()
        v = str(value or "").strip()
        if k and v:
            refs[k] = v
    return refs


def _resolve_pinned_ref(asset: ScopeAsset, ref_map: Mapping[str, str]) -> str:
    direct = str(asset.ref or "").strip()
    if direct:
        return direct
    identifier = str(asset.identifier or "").strip()
    candidates = [identifier.lower()]
    try:
        from bounty_hunter.roles._common import source_url_for_identifier

        normalized = source_url_for_identifier(identifier)
        if normalized:
            candidates.append(normalized.lower())
    except Exception:
        pass
    for key in candidates:
        if key and key in ref_map:
            return ref_map[key]
    return ""


def _eligible_discovery_programs(
    programs: Mapping[str, ProgramDetail],
) -> dict[str, ProgramDetail]:
    """Restrict discovery to verified, open, cash-paying programs."""
    eligible: dict[str, ProgramDetail] = {}
    for key, program in programs.items():
        try:
            if not (program.cash_paying and program.cash_bounty_verified):
                continue
            if str(program.summary.submission_state or "").strip().lower() != "open":
                continue
        except Exception:
            continue
        eligible[key] = program
    return eligible


def _repo_cache_dir(root: Path, cfg) -> Path:
    pipeline = cfg.pipeline if isinstance(getattr(cfg, "pipeline", None), Mapping) else {}
    storage = pipeline.get("storage") if isinstance(pipeline, Mapping) else {}
    raw = str(storage.get("repo_cache_dir") or "state/repo-cache").strip() if isinstance(storage, Mapping) else "state/repo-cache"
    path = Path(raw or "state/repo-cache").expanduser()
    if not path.is_absolute():
        path = root / path
    return path


def _scope_recon_leads(
    programs: Mapping[str, ProgramDetail],
    pinned_refs: Mapping[str, str],
    *,
    now: datetime,
    should_stop=None,
    resolver=None,
) -> list[Any]:
    from bounty_hunter.discovery.lead_queue import DiscoveryLead
    from bounty_hunter.discovery.source_pins import (
        SourcePinResolver,
        eligible_source_assets,
        normalized_source_url,
    )

    if resolver is None:
        resolver = SourcePinResolver(pinned_refs=pinned_refs, allow_remote=False)
    leads: list[Any] = []
    for program in programs.values():
        if should_stop is not None and should_stop():
            break
        source_assets = eligible_source_assets(program)
        if not source_assets:
            continue
        resolved: list[tuple[ScopeAsset, str, str]] = []
        missing = False
        resolution = resolver.resolve_program(program)
        if not resolution.complete:
            continue
        for asset in source_assets:
            if should_stop is not None and should_stop():
                missing = True
                break
            url = normalized_source_url(asset)
            ref = resolver.resolve_asset(asset)
            if not ref or not url:
                missing = True
                break
            resolved.append((asset, url, ref))
        if missing or not resolved:
            continue
        ref_map: dict[str, str] = {}
        for _asset, url, ref in resolved:
            ref_map[url.lower()] = ref
        primary_asset, primary_url, primary_ref = resolved[0]
        digest = hashlib.sha1(
            f"scope_recon:{program.program_key}:{primary_url}:{primary_ref}".encode("utf-8")
        ).hexdigest()[:12]
        leads.append(
            DiscoveryLead(
                lead_id=f"recon-{digest}",
                program_key=program.program_key,
                lane="scope_recon",
                title=f"Pinned scope recon: {program.program_key} source asset {primary_url}",
                trigger_summary=(
                    f"pinned source scope {primary_url}@{primary_ref} ready for recon"
                ),
                target_asset=primary_url,
                asset_type="source",
                ev_score=7.0,
                freshness_score=0.5,
                fixability_score=1.0,
                priority=70,
                evidence={
                    "scope_hash": program.scope_hash,
                    "source_assets": [
                        {"url": url, "ref": ref} for _asset, url, ref in resolved
                    ],
                    "pinned_ref": primary_ref,
                    "pinned_refs": ref_map,
                },
                metadata={
                    "pinned_ref": primary_ref,
                    "pinned_refs": ref_map,
                    "source_assets": [
                        {"url": url, "ref": ref} for _asset, url, ref in resolved
                    ],
                },
                created_at=now,
            )
        )
    return leads


def _source_repos(
    programs: Mapping[str, ProgramDetail],
    *,
    resolver=None,
) -> list[tuple[ProgramDetail, ScopeAsset, str, str]]:
    from bounty_hunter.discovery.source_pins import concrete_repo_slug, normalized_source_url

    seen: set[str] = set()
    rows: list[tuple[ProgramDetail, ScopeAsset, str, str]] = []
    for program in programs.values():
        try:
            if not (program.cash_paying and program.cash_bounty_verified):
                continue
            if str(program.summary.submission_state or "").strip().lower() != "open":
                continue
        except Exception:
            continue
        if resolver is not None:
            try:
                if not resolver.resolve_program(program).complete:
                    continue
            except Exception:
                continue
        for asset in program.assets:
            if str(asset.asset_type).lower() not in ("source", "contract"):
                continue
            if asset.bounty_eligible is not True:
                continue
            slug = concrete_repo_slug(asset.identifier)
            url = normalized_source_url(asset)
            if not slug or not url:
                continue
            key = f"{program.program_key}:{slug}"
            if key in seen:
                continue
            seen.add(key)
            rows.append((program, asset, slug, url))
    return rows


def _ast_sweep_leads(
    root: Path,
    programs: Mapping[str, ProgramDetail],
    *,
    offline: bool,
    max_repos: int,
    now: datetime,
    errors: list[str],
    should_stop=None,
    repo_cache_dir: Optional[Path] = None,
    resolver=None,
) -> list[Any]:
    from bounty_hunter.discovery.ast_sweep import RepoCacheManager, UnifiedASTSweeper
    from bounty_hunter.discovery.lead_queue import DiscoveryLead

    if max_repos <= 0:
        return []
    manager = RepoCacheManager(repo_cache_dir or (root / "state" / "repo-cache"))
    sweeper = UnifiedASTSweeper()
    leads: list[Any] = []
    scanned = 0
    for program, asset, slug, url in _source_repos(programs, resolver=resolver):
        if should_stop is not None and should_stop():
            break
        if scanned >= max_repos:
            break
        try:
            repo_dir = manager.repo_dir(slug)
        except ValueError:
            continue
        if not repo_dir.is_dir():
            if offline:
                continue
            if should_stop is not None and should_stop():
                break
            try:
                fetched = manager.ensure_repo(slug, clone_url=url)
            except Exception as exc:
                errors.append(_sanitize_text(f"repo fetch {slug} failed: {type(exc).__name__}"))
                continue
            if should_stop is not None and should_stop():
                break
            if fetched is None or not Path(fetched).is_dir():
                continue
            repo_dir = Path(fetched)
        if should_stop is not None and should_stop():
            break
        scanned += 1
        try:
            report = sweeper.sweep_local_repo(repo_dir, repo=slug)
        except Exception as exc:
            errors.append(_sanitize_text(f"ast sweep {slug} failed: {type(exc).__name__}"))
            continue
        if should_stop is not None and should_stop():
            break
        fixability = float((report.fixability or {}).get("score", 0.0) or 0.0)
        for hit in report.promoted_hits:
            if should_stop is not None and should_stop():
                break
            digest = hashlib.sha1(
                f"ast:{program.program_key}:{slug}:{hit.file}:{hit.line}:{hit.rule_id}".encode("utf-8")
            ).hexdigest()[:12]
            severity = str(hit.severity or "medium").lower()
            ev_base = {"critical": 9.0, "high": 8.0, "medium": 6.5, "low": 4.5}.get(severity, 5.5)
            leads.append(
                DiscoveryLead(
                    lead_id=f"ast-{digest}",
                    program_key=program.program_key,
                    lane="ast_sweep",
                    title=f"AST {hit.tool}/{hit.rule_id} in {slug}:{hit.file}:{hit.line}",
                    trigger_summary=f"{hit.rule_id} at {hit.file}:{hit.line}: {hit.message}",
                    target_asset=url,
                    asset_type="source",
                    ev_score=ev_base,
                    freshness_score=0.4,
                    fixability_score=max(0.0, min(1.0, fixability or 0.25)),
                    priority=60,
                    evidence={
                        "repo": slug,
                        "tool": hit.tool,
                        "rule_id": hit.rule_id,
                        "severity": severity,
                        "file": hit.file,
                        "line": hit.line,
                        "snippet": hit.snippet[:500],
                        "cwe": hit.cwe,
                    },
                    metadata={
                        "repo": slug,
                        "tool": hit.tool,
                        "rule_id": hit.rule_id,
                        "severity": severity,
                        "file": hit.file,
                        "line": hit.line,
                        "cwe": hit.cwe,
                    },
                    created_at=now,
                )
            )
    return leads


def _fix_bypass_leads(
    programs: Mapping[str, ProgramDetail],
    *,
    max_repos: int,
    now: datetime,
    errors: list[str],
    should_stop=None,
    resolver=None,
    repo_cache_dir: Optional[Path] = None,
) -> list[Any]:
    from bounty_hunter.discovery.advisory_miner import DiffEnrichedAdvisoryMiner
    from bounty_hunter.discovery.lead_queue import DiscoveryLead

    if max_repos <= 0:
        return []
    miner = DiffEnrichedAdvisoryMiner()
    leads: list[Any] = []
    seen_repos: set[str] = set()
    for program, _asset, slug, url in _source_repos(programs, resolver=resolver):
        if should_stop is not None and should_stop():
            break
        if slug in seen_repos:
            continue
        if len(seen_repos) >= max_repos:
            break
        seen_repos.add(slug)
        local_repo: Optional[Path] = None
        if repo_cache_dir is not None:
            try:
                from bounty_hunter.discovery.ast_sweep import RepoCacheManager

                cached = RepoCacheManager(repo_cache_dir).repo_dir(slug)
                if cached.is_dir() and not cached.is_symlink():
                    local_repo = cached.resolve()
            except Exception:
                local_repo = None
        try:
            candidates = miner.mine_repo(
                slug,
                days=14,
                program_hint=program.program_key,
                local_repo_path=local_repo,
                now=now,
            )
        except Exception as exc:
            errors.append(_sanitize_text(f"advisory mine {slug} failed: {type(exc).__name__}"))
            continue
        if should_stop is not None and should_stop():
            break
        for candidate in candidates:
            if should_stop is not None and should_stop():
                break
            digest = hashlib.sha1(
                f"fix:{program.program_key}:{candidate.repo}:{candidate.sha}".encode("utf-8")
            ).hexdigest()[:12]
            leads.append(
                DiscoveryLead(
                    lead_id=f"fix-{digest}",
                    program_key=program.program_key,
                    lane="fix_bypass",
                    title=f"Fix-bypass advisory {candidate.repo}@{candidate.sha[:12]}: {candidate.message[:120]}",
                    trigger_summary=(
                        f"security fix commit {candidate.sha} in {candidate.repo}: {candidate.message}"
                    ),
                    target_asset=url,
                    asset_type="source",
                    ev_score=7.5,
                    freshness_score=0.8,
                    fixability_score=0.9,
                    priority=75,
                    evidence={
                        "repo": candidate.repo,
                        "forge": candidate.forge,
                        "sha": candidate.sha,
                        "url": candidate.url,
                        "date": candidate.date,
                        "changed_files": list(candidate.changed_files),
                        "changed_symbols": list(candidate.changed_symbols),
                        "unified_diff": (candidate.unified_diff or "")[:16000],
                        "sibling_callers": [
                            dict(c) for c in candidate.sibling_callers[:25]
                        ],
                    },
                    metadata={
                        "repo": candidate.repo,
                        "forge": candidate.forge,
                        "sha": candidate.sha,
                        "url": candidate.url,
                    },
                    created_at=now,
                )
            )
    return leads


def _js_mining_leads(
    programs: Mapping[str, ProgramDetail],
    *,
    max_repos: int,
    now: datetime,
    errors: list[str],
    should_stop=None,
) -> list[Any]:
    from bounty_hunter.discovery.js_miner import PassiveJSMiner
    from bounty_hunter.discovery.lead_queue import DiscoveryLead

    if max_repos <= 0:
        return []
    miner = PassiveJSMiner()
    leads: list[Any] = []
    seen_domains: set[str] = set()
    for program in programs.values():
        if should_stop is not None and should_stop():
            break
        for asset in program.assets:
            if should_stop is not None and should_stop():
                break
            if str(asset.asset_type).lower() != "http" or not asset.bounty_eligible:
                continue
            origin = str(asset.origin or "")
            if not origin and str(asset.identifier).startswith(("http://", "https://")):
                origin = str(asset.identifier)
            host = (urlsplit(origin).hostname or "").lower() if origin else ""
            if not host or host in seen_domains:
                continue
            if len(seen_domains) >= max_repos:
                break
            seen_domains.add(host)
            try:
                report = miner.mine_domain(host)
            except Exception as exc:
                errors.append(_sanitize_text(f"js mining {host} failed: {type(exc).__name__}"))
                continue
            if should_stop is not None and should_stop():
                break
            evidence = {
                "domain": host,
                "subdomains": list(report.subdomains[:50]),
                "historical_api_urls": list(report.historical_api_urls[:50]),
                "js_bundle_urls": list(report.js_bundle_urls[:50]),
                "extracted_routes": list(report.extracted_routes[:50]),
                "graphql_operations": list(report.graphql_operations[:50]),
                "hidden_params": list(report.hidden_params[:50]),
                "source_maps": list(report.source_maps[:50]),
                "redacted_secrets": list(report.redacted_secrets[:20]),
            }
            if not any(
                evidence[key]
                for key in (
                    "historical_api_urls",
                    "js_bundle_urls",
                    "extracted_routes",
                    "graphql_operations",
                    "redacted_secrets",
                )
            ):
                continue
            digest = hashlib.sha1(f"js:{program.program_key}:{host}".encode("utf-8")).hexdigest()[:12]
            leads.append(
                DiscoveryLead(
                    lead_id=f"js-{digest}",
                    program_key=program.program_key,
                    lane="js_mining",
                    title=f"Passive JS/endpoint intel for {host} ({program.program_key})",
                    trigger_summary=(
                        f"passive mining found {len(report.historical_api_urls)} historical endpoints "
                        f"and {len(report.extracted_routes)} routes for {host}"
                    ),
                    target_asset=origin or f"https://{host}",
                    asset_type="http",
                    ev_score=6.0,
                    freshness_score=0.4,
                    fixability_score=1.0,
                    priority=50,
                    evidence=evidence,
                    metadata={"domain": host},
                    created_at=now,
                )
            )
    return leads


# ---------------------------------------------------------------------------
# Cycle execution
# ---------------------------------------------------------------------------

def _case_has_finding_packet(case_dir: Optional[Path]) -> bool:
    if case_dir is None:
        return False
    try:
        case_info = _lstat(case_dir)
    except Exception:
        return False
    if (
        case_info is None
        or stat.S_ISLNK(case_info.st_mode)
        or not stat.S_ISDIR(case_info.st_mode)
    ):
        return False
    findings_dir = case_dir / "findings"
    findings_info = _lstat(findings_dir)
    if (
        findings_info is None
        or stat.S_ISLNK(findings_info.st_mode)
        or not stat.S_ISDIR(findings_info.st_mode)
    ):
        return False
    try:
        entries = sorted(findings_dir.iterdir(), key=lambda p: p.name)
    except OSError:
        return False
    for entry in entries:
        entry_info = _lstat(entry)
        if (
            entry_info is None
            or stat.S_ISLNK(entry_info.st_mode)
            or not stat.S_ISDIR(entry_info.st_mode)
        ):
            continue
        finding_json = entry / "finding.json"
        json_info = _lstat(finding_json)
        if (
            json_info is not None
            and not stat.S_ISLNK(json_info.st_mode)
            and stat.S_ISREG(json_info.st_mode)
            and json_info.st_size > 0
        ):
            return True
    return False


def _active_case_targets(store: Store, root: Optional[Path] = None) -> set[str]:
    """Return targets with genuinely in-flight cases or durable finding packets.

    Completed Scout-only cases with no open task and no finding packet are
    treated as stale so they do not block future leads on the same target.
    """
    targets: set[str] = set()
    open_statuses = tuple(sorted(_OPEN_TASK_STATUSES))
    placeholders = ",".join("?" for _ in open_statuses)
    try:
        rows = store.conn.execute(
            "SELECT c.case_id, c.metadata_json, c.workspace_path, "
            "(SELECT COUNT(*) FROM tasks t WHERE t.case_id = c.case_id "
            f"AND t.status IN ({placeholders})) AS open_tasks "
            "FROM cases c WHERE c.status = 'active'",
            open_statuses,
        ).fetchall()
    except Exception:
        return targets
    root_path = Path(root).expanduser() if root is not None else None
    if root_path is None:
        try:
            root_path = Path(store.db_path).expanduser().parent.parent
        except Exception:
            root_path = None
    for row in rows:
        case_id = str(row["case_id"])
        try:
            metadata = json.loads(row["metadata_json"] or "{}")
        except Exception:
            continue
        if not isinstance(metadata, dict):
            continue
        target = metadata.get("target_asset")
        if not isinstance(target, str) or not target.strip():
            continue
        has_open_tasks = int(row["open_tasks"] or 0) > 0
        if not has_open_tasks:
            candidate_dirs: list[Path] = []
            raw_ws = str(row["workspace_path"] or "").strip()
            if raw_ws:
                case_dir = Path(raw_ws).expanduser()
                if not case_dir.is_absolute() and root_path is not None:
                    case_dir = root_path / case_dir
                candidate_dirs.append(case_dir)
            if root_path is not None:
                default_dir = root_path / "cases" / case_id
                if default_dir not in candidate_dirs:
                    candidate_dirs.append(default_dir)
            if not any(_case_has_finding_packet(path) for path in candidate_dirs):
                continue
        targets.add(target.strip())
    return targets






def _snapshot_payload(
    details: list[ProgramDetail], recorded_at: datetime
) -> dict[str, Any]:
    programs: list[dict[str, Any]] = []
    assets: list[dict[str, Any]] = []
    seen_programs: set[str] = set()
    for detail in details:
        s = detail.summary
        if detail.program_key not in seen_programs:
            seen_programs.add(detail.program_key)
            programs.append(
                {
                    "platform": s.platform,
                    "handle": s.handle,
                    "name": s.name,
                    "program_url": s.program_url,
                    "offers_bounties": bool(s.offers_bounties),
                    "max_payout": int(s.max_payout),
                    "payout_currency": s.payout_currency,
                }
            )
        for asset in detail.assets:
            assets.append(
                {
                    "platform": asset.platform,
                    "program_handle": asset.program_handle,
                    "asset_type": asset.asset_type,
                    "identifier": asset.identifier,
                    "origin": asset.origin,
                    "ref": asset.ref,
                    "bounty_eligible": bool(asset.bounty_eligible),
                }
            )
    return {
        "recorded_at": recorded_at.isoformat(),
        "programs": programs,
        "assets": assets,
    }


def _empty_report(
    *,
    cycle: int,
    started_at: datetime,
    finished_at: datetime,
    status: str,
    ok: bool,
    last_cycle: Any = None,
) -> dict[str, Any]:
    return {
        "ok": ok,
        "status": status,
        "cycle": cycle,
        "started_at": started_at.isoformat(),
        "finished_at": finished_at.isoformat(),
        "programs_synced": 0,
        "diffs_detected": 0,
        "leads_generated": 0,
        "leads_qualified": 0,
        "leads_enqueued": 0,
        "leads_skipped": 0,
        "enqueued": [],
        "rejected": [],
        "tasks_queued": 0,
        "remaining": {
            "tasks_total": 0,
            "tasks_by_status": {},
            "queued": 0,
            "running": 0,
            "done": 0,
            "blocked": 0,
            "failed": 0,
        },
        "remaining_tasks": 0,
        "errors": [],
        "last_cycle": last_cycle,
    }


def run_cycle(
    ws,
    *,
    fixtures_dir=None,
    sync: bool = True,
    discover: bool = True,
    drain: bool = True,
    max_leads: Optional[int] = 5,
    router=None,
    registry=None,
    task_runner=None,
    job_name: str = CAMPAIGN_JOB,
    now: Optional[datetime] = None,
    stop_event=None,
    notify: bool = True,
) -> dict[str, Any]:
    """Run one fail-closed campaign cycle: sync, discover, qualify, enqueue, drain."""
    root = _workspace_root(ws)
    try:
        return _run_cycle_impl(
            ws,
            fixtures_dir=fixtures_dir,
            sync=sync,
            discover=discover,
            drain=drain,
            max_leads=max_leads,
            router=router,
            registry=registry,
            task_runner=task_runner,
            job_name=job_name,
            now=now,
            stop_event=stop_event,
            notify=notify,
        )
    except CampaignBlocked as exc:
        message = str(exc) or type(exc).__name__
        _record_cycle_not_started(
            root,
            status="blocked",
            message=message,
            require_workspace=True,
        )
        if notify:
            payload = _campaign_event_payload("blocked", error=message)
            _emit_campaign_notification(
                root,
                "campaign_blocked",
                payload,
                fingerprint=f"campaign_blocked:{utc_now().isoformat()}",
            )
        raise
    except BaseException as exc:
        _record_cycle_failure(root, exc)
        if notify:
            payload = _campaign_event_payload(
                "failed",
                error=f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__,
            )
            _emit_campaign_notification(
                root,
                "campaign_failed",
                payload,
                fingerprint=f"campaign_failed:{utc_now().isoformat()}",
            )
        raise


def _run_cycle_impl(
    ws,
    *,
    fixtures_dir=None,
    sync: bool = True,
    discover: bool = True,
    drain: bool = True,
    max_leads: Optional[int] = 5,
    router=None,
    registry=None,
    task_runner=None,
    job_name: str = CAMPAIGN_JOB,
    now: Optional[datetime] = None,
    stop_event=None,
    notify: bool = True,
) -> dict[str, Any]:
    root = _workspace_root(ws)
    _load_workspace_env_lazy(root)
    try:
        cfg = load_workspace_config(root, allow_example_fallback=False)
    except Exception as exc:
        raise CampaignBlocked("configuration unavailable") from exc
    try:
        policy = dispatch_policy(cfg)
    except Exception as exc:
        raise CampaignBlocked("dispatch gate unavailable") from exc
    if policy.get("effective") != "Enabled":
        raise CampaignBlocked(f"dispatch is {policy.get('effective', 'Blocked')}")

    started = now or utc_now()
    if started.tzinfo is None:
        started = started.replace(tzinfo=timezone.utc)
    existing_state, _state_error = _read_campaign_state(root)
    next_cycle = int(existing_state.get("cycle", 0) or 0) + 1
    previous_last_cycle = existing_state.get("last_cycle")

    with _locked_store(root, "campaign") as store:
        if store is None:
            finished = utc_now()
            busy_message = "workspace lock busy: another campaign process holds the cycle lock"
            _record_cycle_not_started(
                root,
                status="busy",
                message=busy_message,
                cycle=next_cycle,
                timestamp=finished.isoformat(),
            )
            report = _empty_report(
                cycle=int(existing_state.get("cycle", 0) or 0),
                started_at=started,
                finished_at=finished,
                status="busy",
                ok=False,
                last_cycle=previous_last_cycle,
            )
            if notify:
                payload = _campaign_event_payload(
                    "busy",
                    cycle=int(existing_state.get("cycle", 0) or 0),
                    report=report,
                    error=busy_message,
                )
                _emit_campaign_notification(
                    root,
                    "campaign_failed",
                    payload,
                    fingerprint=f"campaign_busy:{started.isoformat()}",
                )
            return report

        errors: list[str] = []
        enqueued: list[dict[str, Any]] = []
        rejected: list[dict[str, Any]] = []
        phase_history: list[str] = ["scope_sync"]
        _start_cycle_progress(root, next_cycle, started)
        stopped = False

        def _check_stop() -> bool:
            nonlocal stopped
            if not stopped and _stop_now(root, stop_event):
                stopped = True
            return stopped

        _check_stop()
        discovery_cfg = _discovery_config(cfg)
        lanes_cfg = discovery_cfg.get("lanes") if isinstance(discovery_cfg.get("lanes"), Mapping) else {}
        lanes = {
            "day0_scope_diff": _lane_enabled(lanes_cfg, "day0_scope_diff", True),
            "scope_recon": _lane_enabled(lanes_cfg, "scope_recon", True),
            "ast_sweep": _lane_enabled(lanes_cfg, "ast_sweep", True),
            "fix_bypass": _lane_enabled(lanes_cfg, "fix_bypass", True),
            "js_mining": _lane_enabled(lanes_cfg, "js_mining", False),
        }
        max_leads_cfg = _cfg_int(discovery_cfg, "max_leads_per_cycle", 5, minimum=0)
        max_repos = _cfg_int(discovery_cfg, "max_repos_per_cycle", 2, minimum=0)
        cooldown = _cfg_int(discovery_cfg, "cooldown_seconds", 3600, minimum=0)
        min_fixability = _cfg_float(discovery_cfg, "min_source_fixability", 0.25, minimum=0.0)
        pinned_refs = _normalized_pinned_refs(discovery_cfg)
        try:
            requested_max = int(max_leads) if max_leads is not None else max_leads_cfg
        except (TypeError, ValueError, OverflowError):
            requested_max = max_leads_cfg
        effective_max_leads = max(0, min(requested_max, max_leads_cfg))

        offline = fixtures_dir is not None
        fdir: Optional[Path] = None
        if fixtures_dir is not None:
            try:
                fdir = Path(fixtures_dir).expanduser().resolve()
            except Exception:
                fdir = Path(str(fixtures_dir))

        repo_cache_dir = _repo_cache_dir(root, cfg)
        pin_timeout = _cfg_float(discovery_cfg, "source_pin_timeout_seconds", 15.0, minimum=1.0)
        from bounty_hunter.discovery.source_pins import SourcePinResolver

        pin_resolver = SourcePinResolver(
            pinned_refs=pinned_refs,
            repo_cache_dir=repo_cache_dir,
            allow_remote=not offline,
            timeout=pin_timeout,
            should_stop=_check_stop,
        )

        reg = registry
        if sync and reg is None and not stopped:
            reg = _build_registry(fixtures_dir=fdir, config=cfg)

        programs_map: dict[str, ProgramDetail] = {}
        diff_pairs: list[tuple[ProgramDetail, Any]] = []
        programs_synced = 0
        diffs_detected = 0
        synced_details: list[ProgramDetail] = []
        raw_leads: list[Any] = []
        leads_generated = 0
        leads_qualified = 0
        leads_enqueued = 0
        leads_skipped = 0
        tasks_queued = 0
        selected: list[Any] = []
        dedupe_skipped = 0
        qualified: list[Any] = []

        if not stopped and sync:
            adapters = reg.enabled_adapters() if hasattr(reg, "enabled_adapters") else {}
            for platform_id, adapter in adapters.items():
                if _check_stop():
                    break
                try:
                    summaries = adapter.sync_catalog(limit=50)
                except Exception as exc:
                    errors.append(
                        _sanitize_text(f"sync {platform_id} failed: {type(exc).__name__}")
                    )
                    continue
                for summary in summaries or []:
                    if _check_stop():
                        break
                    handle = str(getattr(summary, "handle", "") or "").strip()
                    if not handle:
                        continue
                    if _check_stop():
                        break
                    try:
                        detail = adapter.fetch_program_detail(handle, allow_mirror_fallback=False)
                    except Exception as exc:
                        errors.append(
                            _sanitize_text(
                                f"detail {platform_id}:{handle} failed: {type(exc).__name__}"
                            )
                        )
                        continue
                    if _check_stop():
                        break
                    try:
                        diff = store.upsert_program(detail)
                    except Exception as exc:
                        errors.append(
                            _sanitize_text(
                                f"upsert {platform_id}:{handle} failed: {type(exc).__name__}"
                            )
                        )
                        continue
                    programs_map[detail.program_key] = detail
                    synced_details.append(detail)
                    programs_synced += 1
                    if diff.added or diff.removed or diff.changed:
                        diffs_detected += 1
                        diff_pairs.append((detail, diff))
            if not stopped:
                try:
                    snapshot = _snapshot_payload(synced_details, started)
                    _write_json_private(root / "state" / "catalog_snapshot.json", snapshot, 0o600)
                except Exception as exc:
                    errors.append(_sanitize_text(f"snapshot write failed: {type(exc).__name__}"))
        elif not stopped:
            programs_map = _load_program_details_from_store(store)

        # Adapters stamp verified_at during sync; keep the qualification clock at
        # least as fresh as the newest verification so a cycle never rejects its
        # own freshly fetched scope for a negative age.
        clock = started
        for detail in programs_map.values():
            verified = detail.verified_at
            if verified is not None:
                if verified.tzinfo is None:
                    verified = verified.replace(tzinfo=timezone.utc)
                if verified > clock:
                    clock = verified

        discovery_programs = _eligible_discovery_programs(programs_map)
        if not _check_stop():
            _set_cycle_phase(root, next_cycle, "discovery", started, phase_history)
            if discover:
                discovery_diffs = [
                    (detail, diff)
                    for detail, diff in diff_pairs
                    if detail.program_key in discovery_programs
                ]
                if lanes["day0_scope_diff"] and discovery_diffs and not _check_stop():
                    try:
                        from bounty_hunter.discovery.scope_diff_sniper import ScopeDiffSniper

                        raw_leads.extend(ScopeDiffSniper().snipe(discovery_diffs, now=clock))
                    except Exception as exc:
                        errors.append(_sanitize_text(f"day0 sniper failed: {type(exc).__name__}"))
                if lanes["scope_recon"] and not _check_stop():
                    try:
                        raw_leads.extend(
                            _scope_recon_leads(
                                discovery_programs,
                                pinned_refs,
                                now=clock,
                                should_stop=_check_stop,
                                resolver=pin_resolver,
                            )
                        )
                    except Exception as exc:
                        errors.append(_sanitize_text(f"scope_recon failed: {type(exc).__name__}"))
                if lanes["ast_sweep"] and not _check_stop():
                    raw_leads.extend(
                        _ast_sweep_leads(
                            root,
                            discovery_programs,
                            offline=offline,
                            max_repos=max_repos,
                            now=clock,
                            errors=errors,
                            should_stop=_check_stop,
                            repo_cache_dir=repo_cache_dir,
                            resolver=pin_resolver,
                        )
                    )
                if lanes["fix_bypass"] and not offline and not _check_stop():
                    raw_leads.extend(
                        _fix_bypass_leads(
                            discovery_programs,
                            max_repos=max_repos,
                            now=clock,
                            errors=errors,
                            should_stop=_check_stop,
                            resolver=pin_resolver,
                            repo_cache_dir=repo_cache_dir,
                        )
                    )
                if lanes["js_mining"] and not offline and not _check_stop():
                    raw_leads.extend(
                        _js_mining_leads(
                            discovery_programs,
                            max_repos=max_repos,
                            now=clock,
                            errors=errors,
                            should_stop=_check_stop,
                        )
                    )

        if not _check_stop():
            _set_cycle_phase(root, next_cycle, "qualify_enqueue", started, phase_history)

            # Attach fail-closed source pins (operator pins, cached local HEAD, or
            # resolved remote HEAD) to every lead so downstream Scout/scope
            # contracts receive the exact refs they require.
            from dataclasses import replace

            enriched: list[Any] = []
            resolved_by_program: dict[str, Any] = {}
            for lead in raw_leads:
                if _check_stop():
                    break
                metadata = dict(getattr(lead, "metadata", {}) or {})
                if not metadata.get("pinned_refs"):
                    program_key = str(getattr(lead, "program_key", "") or "")
                    program = discovery_programs.get(program_key)
                    if program is not None:
                        if program_key not in resolved_by_program:
                            resolved_by_program[program_key] = pin_resolver.resolve_program(program)
                        resolution = resolved_by_program[program_key]
                        if resolution.complete and resolution.refs:
                            canonical_refs: dict[str, str] = {}
                            for raw_key, raw_ref in resolution.refs.items():
                                key = str(raw_key or "").strip().lower()
                                value = str(raw_ref or "").strip()
                                if key and value:
                                    canonical_refs[key] = value
                            metadata["pinned_refs"] = canonical_refs
                            target = str(getattr(lead, "target_asset", "") or "").strip().lower()
                            target_ref = canonical_refs.get(target, "")
                            if target_ref:
                                metadata["pinned_ref"] = target_ref
                            lead = replace(lead, metadata=metadata)
                enriched.append(lead)
            raw_leads = enriched

            if not _check_stop():
                leads_generated = len(raw_leads)
                raw_leads.sort(
                    key=lambda lead: (
                        int(getattr(lead, "priority", 0) or 0),
                        float(getattr(lead, "ev_score", 0.0) or 0.0),
                        float(getattr(lead, "freshness_score", 0.0) or 0.0),
                    ),
                    reverse=True,
                )

                seen_programs: set[str] = set()
                active_targets = _active_case_targets(store)
                for lead in raw_leads:
                    if _check_stop():
                        break
                    if len(selected) >= effective_max_leads:
                        dedupe_skipped += 1
                        continue
                    try:
                        if store.get_task_by_key(f"lead:{lead.lead_id}") is not None:
                            dedupe_skipped += 1
                            continue
                    except Exception:
                        pass
                    if lead.program_key in seen_programs:
                        dedupe_skipped += 1
                        continue
                    if lead.target_asset in active_targets:
                        dedupe_skipped += 1
                        continue
                    selected.append(lead)
                    seen_programs.add(lead.program_key)
                    active_targets.add(lead.target_asset)

            if not _check_stop():
                from bounty_hunter.discovery.lead_queue import LeadQueue

                queue = LeadQueue(
                    cooldown_seconds=cooldown,
                    min_source_fixability=min_fixability,
                )
                qualified = queue.qualify_and_rank(selected, programs=programs_map, now=clock)
                qualified_ids = {lead.lead_id for lead in qualified}
                for lead in selected:
                    if _check_stop():
                        break
                    if lead.lead_id in qualified_ids:
                        continue
                    try:
                        ok, reason = queue.qualify_lead(
                            lead, program=programs_map.get(lead.program_key), now=clock
                        )
                    except Exception as exc:
                        ok, reason = False, type(exc).__name__
                    rejected.append(
                        {
                            "lead_id": lead.lead_id,
                            "program_key": lead.program_key,
                            "lane": lead.lane,
                            "reason": _sanitize_text(reason, 200),
                        }
                    )

            leads_qualified = len(qualified)
            leads_skipped = dedupe_skipped + len(rejected)
            if not _check_stop():
                fsm = StateMachine(store, scope_age=limits(cfg).scope)
                for lead in qualified:
                    if _check_stop():
                        break
                    try:
                        task = queue.enqueue_to_store(
                            lead,
                            store=store,
                            fsm=fsm,
                            workspace_root=root / "cases",
                            now=clock,
                        )
                        enqueued.append(
                            {
                                "lead_id": lead.lead_id,
                                "case_id": f"case-{lead.lead_id}",
                                "task_id": task.task_id,
                                "program_key": lead.program_key,
                                "lane": lead.lane,
                                "target_asset": lead.target_asset,
                            }
                        )
                    except Exception as exc:
                        errors.append(
                            _sanitize_text(f"enqueue {lead.lead_id} failed: {type(exc).__name__}")
                        )
            leads_enqueued = len(enqueued)
            tasks_queued = leads_enqueued

        if not _check_stop():
            _set_cycle_phase(root, next_cycle, "drain", started, phase_history)
            if drain:
                dispatcher = None
                proxy_module = None
                try:
                    dispatcher = _build_dispatcher(root, store, cfg)
                except Exception as exc:
                    errors.append(_sanitize_text(f"dispatcher unavailable: {type(exc).__name__}"))
                try:
                    from bounty_hunter.security import proxy_manager as proxy_module  # type: ignore[no-redef]
                except Exception:
                    proxy_module = None
                try:
                    from bounty_hunter.core.orchestrator import Orchestrator

                    if task_runner is not None:
                        runner = task_runner
                    else:
                        if reg is None:
                            reg = _build_registry(fixtures_dir=fdir, config=cfg)
                        runner = _build_task_runner(
                            root,
                            store,
                            fsm,
                            cfg,
                            job_name=job_name,
                            router=router,
                            registry=reg,
                        )
                    orchestrator = Orchestrator(
                        store,
                        fsm,
                        runner=runner,
                        max_workers=cfg.max_concurrent_workers,
                        min_free_ram_mb_per_worker=cfg.min_free_ram_mb_per_worker,
                    )
                    try:
                        asyncio.run(
                            orchestrator.run_until_empty(
                                stop_check=lambda: _stop_now(root, stop_event)
                            )
                        )
                    except ExceptionGroup as exc:
                        errors.append(
                            _sanitize_text(f"orchestrator failed: {type(exc).__name__}")
                        )
                    except Exception as exc:
                        errors.append(
                            _sanitize_text(f"orchestrator failed: {type(exc).__name__}")
                        )
                except Exception as exc:
                    errors.append(_sanitize_text(f"orchestrator setup failed: {type(exc).__name__}"))
                finally:
                    if dispatcher is not None:
                        try:
                            dispatcher.flush()
                        except Exception as exc:
                            errors.append(
                                _sanitize_text(f"dispatcher flush failed: {type(exc).__name__}")
                            )
                    if proxy_module is not None:
                        try:
                            proxy_module.reap_stale_proxies(set(), workspace=root)
                        except Exception as exc:
                            errors.append(
                                _sanitize_text(f"proxy reap failed: {type(exc).__name__}")
                            )

        _check_stop()
        _set_cycle_phase(root, next_cycle, "finalize", started, phase_history)
        tasks_by_status: dict[str, int] = {}
        try:
            all_tasks = store.list_tasks()
            for task in all_tasks:
                key = task.status.value
                tasks_by_status[key] = tasks_by_status.get(key, 0) + 1
            tasks_total = len(all_tasks)
        except Exception:
            tasks_total = 0
            errors.append("unable to count remaining tasks")
        remaining = {
            "tasks_total": tasks_total,
            "tasks_by_status": tasks_by_status,
            "queued": tasks_by_status.get("queued", 0),
            "running": tasks_by_status.get("running", 0),
            "done": tasks_by_status.get("done", 0),
            "blocked": tasks_by_status.get("blocked", 0),
            "failed": tasks_by_status.get("failed", 0),
        }
        remaining_tasks = sum(
            count
            for key, count in tasks_by_status.items()
            if key not in ("done", "archived", "failed", "blocked")
        )
        finished = utc_now()
        ok = not errors
        if stopped:
            status = "stopped"
        else:
            status = "completed" if ok else "failed"
        report: dict[str, Any] = {
            "ok": ok,
            "status": status,
            "cycle": next_cycle,
            "started_at": started.isoformat(),
            "finished_at": finished.isoformat(),
            "programs_synced": programs_synced,
            "diffs_detected": diffs_detected,
            "leads_generated": leads_generated,
            "leads_qualified": leads_qualified,
            "leads_enqueued": leads_enqueued,
            "leads_skipped": leads_skipped,
            "enqueued": enqueued,
            "rejected": rejected,
            "tasks_queued": tasks_queued,
            "remaining": remaining,
            "remaining_tasks": remaining_tasks,
            "errors": list(errors),
        }
        last_cycle_payload = dict(report)
        last_cycle_payload.pop("last_cycle", None)
        report["last_cycle"] = last_cycle_payload

        try:
            current_state, _ = _read_campaign_state(root)
            new_state = dict(current_state)
            new_state.update(
                {
                    "cycle": next_cycle,
                    "last_cycle": last_cycle_payload,
                    "last_status": status,
                    "last_error": errors[0] if errors else None,
                    "updated_at": finished.isoformat(),
                    "running": _campaign_running_live(current_state),
                    "stop_requested": bool(current_state.get("stop_requested"))
                    or _stop_now(root, stop_event),
                    "active_cycle": None,
                    "active_phase": None,
                    "active_started_at": None,
                }
            )
            _write_json_private(campaign_state_path(root), new_state, 0o600)
        except Exception:
            errors.append("campaign state write failed")
            report["errors"] = list(errors)
            report["ok"] = False
            ok = False
            status = "failed"
            report["status"] = status
            report["last_cycle"] = dict(report)
            report["last_cycle"].pop("last_cycle", None)

        try:
            _append_campaign_log(
                root,
                (
                    f"[{finished.isoformat()}] cycle={next_cycle} status={status} "
                    f"programs_synced={programs_synced} diffs={diffs_detected} "
                    f"leads={leads_generated}/{leads_qualified}/{leads_enqueued} "
                    f"errors={len(errors)}"
                ),
            )
            for error in errors[:5]:
                _append_campaign_log(
                    root, f"[{finished.isoformat()}] cycle={next_cycle} error={error}"
                )
        except Exception:
            errors.append("campaign log write failed")
            report["ok"] = False
            errors = list(errors)
            report["errors"] = errors
            report["status"] = "failed"
            report["last_cycle"] = dict(report)
            report["last_cycle"].pop("last_cycle", None)
            try:
                current_state, _ = _read_campaign_state(root)
                state = dict(current_state)
                state.update(
                    {
                        "cycle": next_cycle,
                        "last_cycle": report["last_cycle"],
                        "last_status": "failed",
                        "last_error": errors[0] if errors else None,
                        "updated_at": utc_now().isoformat(),
                        "running": _campaign_running_live(current_state),
                        "active_cycle": None,
                        "active_phase": None,
                        "active_started_at": None,
                    }
                )
                _write_json_private(campaign_state_path(root), state, 0o600)
            except Exception:
                pass
        if notify:
            final_status = str(report.get("status") or status or "failed")
            kind = _run_notification_kind(final_status)
            error = None
            raw_errors = report.get("errors")
            if isinstance(raw_errors, (list, tuple)):
                error = next((item for item in raw_errors if str(item or "").strip()), None)
            payload = _campaign_event_payload(
                final_status,
                cycle=report.get("cycle"),
                report=report,
                error=error,
            )
            _emit_campaign_notification(
                root,
                kind,
                payload,
                store=store,
                cfg=cfg,
                fingerprint=(
                    f"{kind}:cycle:{report.get('cycle')}:{report.get('started_at', '')}"
                ),
            )
        return report


# ---------------------------------------------------------------------------
# Continuous campaign loop
# ---------------------------------------------------------------------------

def _invoke_on_cycle(callback, report: dict[str, Any]) -> None:
    import inspect

    result: Any
    try:
        signature = inspect.signature(callback)
        positional = [
            p
            for p in signature.parameters.values()
            if p.kind
            in (
                inspect.Parameter.POSITIONAL_ONLY,
                inspect.Parameter.POSITIONAL_OR_KEYWORD,
                inspect.Parameter.VAR_POSITIONAL,
            )
        ]
        result = callback(report) if positional else callback()
    except (ValueError, TypeError):
        try:
            result = callback(report)
        except TypeError:
            result = callback()
    if inspect.isawaitable(result):
        asyncio.run(result)


def _sleep_interruptible(seconds: float, stop_event, root: Path) -> None:
    deadline = time.monotonic() + max(0.0, float(seconds))
    while True:
        if _stop_now(root, stop_event):
            return
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return
        time.sleep(min(0.25, remaining))


def _write_campaign_state(root: Path, state: Mapping[str, Any]) -> None:
    _write_json_private(campaign_state_path(root), dict(state), 0o600)


def run_campaign(
    ws,
    *,
    once: bool = False,
    interval: Optional[float] = None,
    enable: bool = False,
    disable: bool = False,
    fixtures_dir=None,
    max_leads: Optional[int] = None,
    stop_event=None,
    router=None,
    registry=None,
    task_runner=None,
    job_name: str = CAMPAIGN_JOB,
    on_cycle=None,
) -> dict[str, Any]:
    """Run the autonomous campaign once or continuously until stopped."""
    root = _workspace_root(ws)
    _load_workspace_env_lazy(root)

    if disable:
        result = set_dispatch(root, False)
        if not result.get("ok"):
            return {
                "ok": False,
                "status": "error",
                "error": result.get("error", "unable to disable dispatch"),
                "cycles": 0,
                "last_cycle": None,
            }
        try:
            state, _ = _read_campaign_state(root)
            state = _merge_state_defaults(state)
            state["running"] = False
            state["stop_requested"] = False
            state["updated_at"] = utc_now().isoformat()
            state["active_cycle"] = None
            state["active_phase"] = None
            state["active_started_at"] = None
            _write_campaign_state(root, state)
            _append_campaign_log(root, f"[{utc_now().isoformat()}] campaign disabled")
        except Exception:
            return {
                "ok": False,
                "status": "error",
                "error": "unable to update campaign state",
                "cycles": 0,
                "last_cycle": None,
            }
        return {
            "ok": True,
            "status": "disabled",
            "dispatch_enabled": False,
            "dispatch_gate": result.get("dispatch_gate"),
            "marker": result.get("marker"),
            "cycles": 0,
            "last_cycle": state.get("last_cycle"),
        }

    if enable:
        result = set_dispatch(root, True)
        if not result.get("ok"):
            return {
                "ok": False,
                "status": "error",
                "error": result.get("error", "unable to enable dispatch"),
                "cycles": 0,
                "last_cycle": None,
            }

    cfg = None
    try:
        cfg = load_workspace_config(root, allow_example_fallback=False)
    except Exception:
        cfg = None
    discovery_cfg = _discovery_config(cfg) if cfg is not None else {}
    cfg_max_leads = _cfg_int(discovery_cfg, "max_leads_per_cycle", 5, minimum=0)
    cfg_interval = _cfg_float(discovery_cfg, "cycle_interval_seconds", 60.0, minimum=0.0)
    effective_max_leads = cfg_max_leads if max_leads is None else max(0, int(max_leads))
    effective_interval = (
        max(0.0, float(interval)) if interval is not None else cfg_interval
    )

    if once:
        try:
            report = run_cycle(
                root,
                fixtures_dir=fixtures_dir,
                max_leads=effective_max_leads,
                router=router,
                registry=registry,
                task_runner=task_runner,
                job_name=job_name,
                stop_event=stop_event,
                notify=False,
            )
        except CampaignBlocked as exc:
            message = _sanitize_text(str(exc))
            payload = _campaign_event_payload("blocked", cycles=0, error=message)
            _emit_campaign_notification(
                root,
                "campaign_blocked",
                payload,
                fingerprint=f"campaign_blocked:{utc_now().isoformat()}",
            )
            return {
                "ok": False,
                "status": "blocked",
                "error": message,
                "cycles": 0,
                "last_cycle": None,
            }
        except Exception as exc:
            message = _sanitize_text(f"{type(exc).__name__}: {exc}")
            payload = _campaign_event_payload("failed", cycles=0, error=message)
            _emit_campaign_notification(
                root,
                "campaign_failed",
                payload,
                fingerprint=f"campaign_failed:{utc_now().isoformat()}",
            )
            return {
                "ok": False,
                "status": "error",
                "error": message,
                "cycles": 0,
                "last_cycle": None,
            }
        cycles = 1 if report.get("status") != "busy" else 0
        final_status = str(report.get("status", "completed"))
        kind = _run_notification_kind(final_status)
        raw_errors = report.get("errors")
        error = (
            next((item for item in raw_errors if str(item or "").strip()), None)
            if isinstance(raw_errors, (list, tuple))
            else None
        )
        payload = _campaign_event_payload(
            final_status,
            cycle=report.get("cycle"),
            cycles=cycles,
            report=report,
            error=error,
        )
        _emit_campaign_notification(
            root,
            kind,
            payload,
            fingerprint=f"{kind}:cycle:{report.get('cycle')}:{report.get('started_at', '')}",
        )
        return {
            "ok": bool(report.get("ok")),
            "status": final_status,
            "cycles": cycles,
            "last_cycle": report,
            "report": report,
        }

    start = utc_now()
    try:
        existing, _ = _read_campaign_state(root)
        state = _merge_state_defaults(existing)
        _remove_stop_marker(root)
        state.update(
            {
                "running": True,
                "stale_running": False,
                "pid": os.getpid(),
                "started_at": start.isoformat(),
                "updated_at": start.isoformat(),
                "stop_requested": False,
                "active_cycle": None,
                "active_phase": None,
                "active_started_at": None,
            }
        )
        _write_campaign_state(root, state)
        _append_campaign_log(
            root,
            f"[{start.isoformat()}] campaign started pid={os.getpid()} interval={effective_interval}",
        )
    except Exception as exc:
        detail = _sanitize_text(
            f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__, 200
        )
        payload = _campaign_event_payload("error", cycles=0, error=detail)
        _emit_campaign_notification(
            root,
            "campaign_failed",
            payload,
            fingerprint=f"campaign_failed:{utc_now().isoformat()}",
        )
        return {
            "ok": False,
            "status": "error",
            "error": f"unable to start campaign state: {detail}",
            "cycles": 0,
            "last_cycle": None,
        }

    cycles = 0
    last_cycle: Optional[dict[str, Any]] = None
    try:
        while True:
            if _stop_now(root, stop_event):
                break
            try:
                report = run_cycle(
                    root,
                    fixtures_dir=fixtures_dir,
                    max_leads=effective_max_leads,
                    router=router,
                    registry=registry,
                    task_runner=task_runner,
                    job_name=job_name,
                    stop_event=stop_event,
                    notify=False,
                )
                cycles += 1
                last_cycle = report
                if str(report.get("status") or "") == "failed":
                    raw_errors = report.get("errors")
                    error = (
                        next((item for item in raw_errors if str(item or "").strip()), None)
                        if isinstance(raw_errors, (list, tuple))
                        else None
                    )
                    payload = _campaign_event_payload(
                        "failed",
                        cycle=report.get("cycle"),
                        cycles=cycles,
                        report=report,
                        error=error,
                    )
                    _emit_campaign_notification(
                        root,
                        "campaign_failed",
                        payload,
                        fingerprint=(
                            f"campaign_failed:cycle:{report.get('cycle')}:"
                            f"{report.get('started_at', '')}"
                        ),
                    )
                if on_cycle is not None:
                    try:
                        _invoke_on_cycle(on_cycle, report)
                    except Exception as exc:
                        try:
                            _append_campaign_log(
                                root,
                                _sanitize_text(f"on_cycle error: {type(exc).__name__}"),
                            )
                        except Exception:
                            pass
                if report.get("status") == "stopped" or _stop_now(root, stop_event):
                    break
            except CampaignBlocked as exc:
                message = _sanitize_text(str(exc))
                try:
                    state, _ = _read_campaign_state(root)
                    state = _merge_state_defaults(state)
                    state.update(
                        {
                            "running": False,
                            "updated_at": utc_now().isoformat(),
                            "stop_requested": _stop_now(root, stop_event),
                            "last_status": "blocked",
                            "last_error": message,
                            "active_cycle": None,
                            "active_phase": None,
                            "active_started_at": None,
                        }
                    )
                    _write_campaign_state(root, state)
                except Exception:
                    pass
                payload = _campaign_event_payload(
                    "blocked",
                    cycles=cycles,
                    report=last_cycle if isinstance(last_cycle, Mapping) else None,
                    error=message,
                )
                _emit_campaign_notification(
                    root,
                    "campaign_blocked",
                    payload,
                    fingerprint=f"campaign_blocked:{start.isoformat()}:{cycles}",
                )
                return {
                    "ok": False,
                    "status": "blocked",
                    "error": message,
                    "cycles": cycles,
                    "last_cycle": last_cycle,
                }
            except Exception as exc:
                message = _sanitize_text(f"cycle failed: {type(exc).__name__}: {exc}")
                try:
                    _append_campaign_log(root, message)
                except Exception:
                    pass
                try:
                    state, _ = _read_campaign_state(root)
                    state = _merge_state_defaults(state)
                    state.update(
                        {
                            "updated_at": utc_now().isoformat(),
                            "last_status": "failed",
                            "last_error": message,
                            "active_cycle": None,
                            "active_phase": None,
                            "active_started_at": None,
                        }
                    )
                    _write_campaign_state(root, state)
                except Exception:
                    pass
                payload = _campaign_event_payload(
                    "failed", cycles=cycles, error=message
                )
                _emit_campaign_notification(
                    root,
                    "campaign_failed",
                    payload,
                    fingerprint=f"campaign_failed:{start.isoformat()}:{cycles}:{utc_now().isoformat()}",
                )
            if _stop_now(root, stop_event):
                break
            _sleep_interruptible(effective_interval, stop_event, root)
    except KeyboardInterrupt:
        pass
    finally:
        try:
            state, _ = _read_campaign_state(root)
            state = _merge_state_defaults(state)
            state.update(
                {
                    "running": False,
                    "updated_at": utc_now().isoformat(),
                    "stop_requested": _stop_now(root, stop_event),
                    "active_cycle": None,
                    "active_phase": None,
                    "active_started_at": None,
                }
            )
            _write_campaign_state(root, state)
            _append_campaign_log(
                root, f"[{utc_now().isoformat()}] campaign stopped cycles={cycles}"
            )
        except Exception:
            pass
    payload = _campaign_event_payload(
        "stopped",
        cycle=(
            last_cycle.get("cycle")
            if isinstance(last_cycle, Mapping)
            else None
        ),
        cycles=cycles,
        report=last_cycle if isinstance(last_cycle, Mapping) else None,
    )
    _emit_campaign_notification(
        root,
        "campaign_stopped",
        payload,
        cfg=cfg,
        fingerprint=f"campaign_stopped:{start.isoformat()}",
    )
    return {
        "ok": True,
        "status": "stopped",
        "cycles": cycles,
        "last_cycle": last_cycle,
    }
