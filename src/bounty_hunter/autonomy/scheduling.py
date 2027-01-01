"""Safe persistent hunt scheduling for CyberSnipe autonomy.

Schedules live in ``<workspace>/state/autonomy/schedules.json`` and are written
atomically with private POSIX permissions.  The defaults are intentionally
fail-closed: new schedules are both disabled and paused, so nothing runs until
an operator explicitly enables and unpauses a schedule.
"""

from __future__ import annotations

import asyncio
import inspect
import json
import math
import os
import re
import stat
import uuid
from dataclasses import asdict, dataclass, field, is_dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Optional

SCHEDULES_RELATIVE = Path("state") / "autonomy" / "schedules.json"
AUDIT_RELATIVE = Path("state") / "autonomy" / "schedules.audit.log"

MIN_INTERVAL_SECONDS = 60
MAX_INTERVAL_SECONDS = 365 * 24 * 60 * 60
MAX_SCHEDULES = 200
MAX_FILE_BYTES = 512 * 1024
MAX_GOAL_CHARS = 4000
MAX_METADATA_BYTES = 16 * 1024
MAX_AUDIT_BYTES = 256 * 1024
MAX_AUDIT_LINE_CHARS = 2000

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_SAFE_GOAL_FIELDS = ("goal", "objective", "description", "text", "goal_text", "statement", "name")


class ScheduleError(ValueError):
    """Raised when a schedule store or schedule definition is invalid."""


def _is_posix_os() -> bool:
    return getattr(os, "name", "") == "posix"


def _lstat(path: Path):
    try:
        return os.lstat(path)
    except FileNotFoundError:
        return None


def _same_open_file(info, opened) -> bool:
    if not stat.S_ISREG(opened.st_mode):
        return False
    if _is_posix_os():
        try:
            return bool(os.path.samestat(info, opened))
        except (AttributeError, OSError, ValueError):
            return False
    dev_left = getattr(info, "st_dev", None)
    dev_right = getattr(opened, "st_dev", None)
    if dev_left not in (None, 0) and dev_right not in (None, 0) and dev_left != dev_right:
        return False
    ino_left = getattr(info, "st_ino", None)
    ino_right = getattr(opened, "st_ino", None)
    if ino_left not in (None, 0) and ino_right not in (None, 0):
        return ino_left == ino_right
    return True


def _apply_fd_mode(fd: int, mode: int) -> None:
    fchmod = getattr(os, "fchmod", None)
    if not callable(fchmod):
        if _is_posix_os():
            raise OSError("unable to secure file permissions: fchmod unavailable")
        return
    try:
        fchmod(fd, mode)
    except (OSError, NotImplementedError):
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
            raise ScheduleError("unable to create private directory") from exc
        info = _lstat(path)
    if info is None:
        raise ScheduleError("unable to inspect private directory")
    if stat.S_ISLNK(info.st_mode):
        raise ScheduleError("private directory must not be a symlink")
    if not stat.S_ISDIR(info.st_mode):
        raise ScheduleError("private path must be a directory")
    try:
        os.chmod(path, mode)
    except (OSError, NotImplementedError, AttributeError) as exc:
        if _is_posix_os():
            raise ScheduleError("unable to secure private directory permissions") from exc
    return path


def _check_existing_dir_chain(root: Path, parts: Iterable[str]) -> None:
    cursor = Path(root)
    for part in parts:
        cursor = cursor / part
        info = _lstat(cursor)
        if info is None:
            return
        if stat.S_ISLNK(info.st_mode):
            raise ScheduleError("refusing symlink schedule directory")
        if not stat.S_ISDIR(info.st_mode):
            raise ScheduleError("schedule path component is not a directory")


def _read_regular_bytes(path: Path, limit: int = MAX_FILE_BYTES) -> bytes:
    path = Path(path)
    try:
        info = os.lstat(path)
    except OSError as exc:
        raise ScheduleError("unable to inspect schedule file") from exc
    if stat.S_ISLNK(info.st_mode):
        raise ScheduleError("refusing symlink schedule file")
    if not stat.S_ISREG(info.st_mode):
        raise ScheduleError("refusing non-regular schedule file")
    if info.st_size > limit:
        raise ScheduleError("schedule file is too large")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
    )
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise ScheduleError("unable to read schedule file") from exc
    try:
        opened = os.fstat(fd)
        if not _same_open_file(info, opened):
            raise ScheduleError("schedule file changed while opening")
        with os.fdopen(fd, "rb") as stream:
            fd = None
            data = stream.read(limit + 1)
    except OSError as exc:
        raise ScheduleError("unable to read schedule file") from exc
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
    if len(data) > limit:
        raise ScheduleError("schedule file is too large")
    return data


def _atomic_write_private(path: Path, data: bytes, mode: int = 0o600) -> None:
    path = Path(path)
    info = _lstat(path)
    if info is not None:
        if stat.S_ISLNK(info.st_mode):
            raise ScheduleError("refusing symlink destination")
        if not stat.S_ISREG(info.st_mode):
            raise ScheduleError("refusing non-regular destination")
    parent_info = _lstat(path.parent)
    if parent_info is not None and stat.S_ISLNK(parent_info.st_mode):
        raise ScheduleError("refusing symlink directory")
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
        try:
            os.fsync(fd)
        except (OSError, AttributeError):
            pass
        os.close(fd)
        fd = None
        latest = _lstat(path)
        if latest is not None:
            if stat.S_ISLNK(latest.st_mode):
                raise ScheduleError("refusing symlink destination")
            if not stat.S_ISREG(latest.st_mode):
                raise ScheduleError("refusing non-regular destination")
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


def _parse_time(value: Any, *, default: Optional[datetime] = None) -> datetime:
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        if not math.isfinite(float(value)):
            raise ScheduleError("invalid timestamp")
        dt = datetime.fromtimestamp(float(value), tz=timezone.utc)
    elif isinstance(value, str) and value.strip():
        text = value.strip()
        try:
            dt = datetime.fromisoformat(text[:-1] + "+00:00" if text.endswith("Z") else text)
        except ValueError as exc:
            raise ScheduleError("invalid timestamp") from exc
    elif default is not None:
        dt = default
    else:
        raise ScheduleError("invalid timestamp")
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _format_time(dt: datetime) -> str:
    return _parse_time(dt).isoformat()


def _utc_now(now: Any = None) -> datetime:
    if now is None:
        return datetime.now(timezone.utc)
    return _parse_time(now)


def _normalize_goal(goal: Any) -> Any:
    if isinstance(goal, str):
        text = goal.strip()
        if not text:
            raise ScheduleError("goal must be a non-empty string")
        if len(text) > MAX_GOAL_CHARS:
            raise ScheduleError("goal is too long")
        return text
    if isinstance(goal, Mapping):
        try:
            payload = json.loads(json.dumps(dict(goal), default=str, allow_nan=False))
        except (TypeError, ValueError) as exc:
            raise ScheduleError("goal is not serializable") from exc
        encoded = json.dumps(payload, sort_keys=True, allow_nan=False)
        if len(encoded) > MAX_GOAL_CHARS * 4:
            raise ScheduleError("goal is too large")
        if not payload:
            raise ScheduleError("goal must not be empty")
        return payload
    if is_dataclass(goal):
        try:
            payload = json.loads(
                json.dumps(asdict(goal), default=str, allow_nan=False)
            )
        except (TypeError, ValueError) as exc:
            raise ScheduleError("goal is not serializable") from exc
        if not payload:
            raise ScheduleError("goal must not be empty")
        return payload
    if hasattr(goal, "to_dict") and callable(goal.to_dict):
        try:
            payload = json.loads(
                json.dumps(goal.to_dict(), default=str, allow_nan=False)
            )
        except (TypeError, ValueError) as exc:
            raise ScheduleError("goal is not serializable") from exc
        if not payload:
            raise ScheduleError("goal must not be empty")
        return payload
    raise ScheduleError("goal must be a non-empty string or serializable mapping")


def _normalize_interval(value: Any) -> int | float:
    if isinstance(value, bool):
        raise ScheduleError("interval_seconds must be a number")
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ScheduleError("interval_seconds must be a number") from exc
    if not math.isfinite(number):
        raise ScheduleError("interval_seconds must be finite")
    if number < MIN_INTERVAL_SECONDS:
        raise ScheduleError(
            f"interval_seconds must be at least {MIN_INTERVAL_SECONDS}"
        )
    if number > MAX_INTERVAL_SECONDS:
        raise ScheduleError(
            f"interval_seconds must be at most {MAX_INTERVAL_SECONDS}"
        )
    if number.is_integer():
        return int(number)
    return number


def _normalize_metadata(metadata: Any) -> dict[str, Any]:
    if metadata is None:
        return {}
    if not isinstance(metadata, Mapping):
        raise ScheduleError("metadata must be a mapping")
    try:
        encoded = json.dumps(dict(metadata), allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise ScheduleError("metadata is not serializable") from exc
    if len(encoded.encode("utf-8")) > MAX_METADATA_BYTES:
        raise ScheduleError("metadata is too large")
    try:
        payload = json.loads(encoded)
    except ValueError as exc:
        raise ScheduleError("metadata is not serializable") from exc
    if not isinstance(payload, dict):
        raise ScheduleError("metadata must be a mapping")
    return payload


def _validate_id(schedule_id: Any) -> str:
    if not isinstance(schedule_id, str) or not _ID_RE.match(schedule_id):
        raise ScheduleError("invalid schedule id")
    return schedule_id


def _coerce_goal_text(goal: Any) -> str:
    if isinstance(goal, str):
        text = goal
    elif hasattr(goal, "goal"):
        text = str(getattr(goal, "goal") or "")
    elif isinstance(goal, Mapping):
        text = next(
            (str(goal[key]) for key in _SAFE_GOAL_FIELDS if isinstance(goal.get(key), str)),
            "",
        )
    else:
        text = str(goal)
    text = " ".join(text.strip().split())
    if not text:
        text = "unnamed-goal"
    return text[:120]


def schedules_path(workspace: Path | str) -> Path:
    return Path(workspace).expanduser() / SCHEDULES_RELATIVE


def audit_log_path(workspace: Path | str) -> Path:
    return Path(workspace).expanduser() / AUDIT_RELATIVE


@dataclass
class HuntSchedule:
    """A persisted, fail-closed hunt schedule."""

    id: str
    goal: Any
    interval_seconds: int | float
    enabled: bool = False
    paused: bool = True
    next_run_at: str = ""
    created_at: str = ""
    updated_at: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "goal": self.goal,
            "interval_seconds": self.interval_seconds,
            "enabled": bool(self.enabled),
            "paused": bool(self.paused),
            "next_run_at": self.next_run_at,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "metadata": dict(self.metadata or {}),
        }

    @classmethod
    def from_dict(cls, data: Any) -> "HuntSchedule":
        if not isinstance(data, Mapping):
            raise ScheduleError("schedule entry must be an object")
        schedule_id = _validate_id(data.get("id"))
        if "goal" not in data:
            raise ScheduleError("schedule entry is missing goal")
        goal = _normalize_goal(data.get("goal"))
        interval = _normalize_interval(data.get("interval_seconds"))
        created = _format_time(_parse_time(data.get("created_at")))
        updated = _format_time(_parse_time(data.get("updated_at") or created))
        next_run = _format_time(
            _parse_time(data.get("next_run_at") or updated)
        )
        metadata = _normalize_metadata(data.get("metadata"))
        enabled = data.get("enabled", False)
        paused = data.get("paused", True)
        if not isinstance(enabled, bool) or not isinstance(paused, bool):
            raise ScheduleError("enabled and paused must be booleans")
        return cls(
            id=schedule_id,
            goal=goal,
            interval_seconds=interval,
            enabled=enabled,
            paused=paused,
            next_run_at=next_run,
            created_at=created,
            updated_at=updated,
            metadata=metadata,
        )


class HuntScheduler:
    """Persistent schedule store with safe defaults and explicit opt-in."""

    def __init__(self, workspace: Path | str, *, audit: bool = True) -> None:
        self.workspace = Path(workspace).expanduser()
        self.path = self.workspace / SCHEDULES_RELATIVE
        self.audit_path = self.workspace / AUDIT_RELATIVE
        self.audit_enabled = bool(audit)

    # ------------------------------------------------------------------
    # Store I/O
    # ------------------------------------------------------------------
    def _read(self, *, create: bool = False) -> list[HuntSchedule]:
        root = self.workspace
        if create:
            if not root.exists():
                _ensure_private_dir(root, 0o700)
            elif root.is_symlink() or not root.is_dir():
                raise ScheduleError("workspace path is not a directory")
            _ensure_private_dir(root / "state", 0o700)
            _ensure_private_dir(root / "state" / "autonomy", 0o700)
        else:
            root_info = _lstat(root)
            if root_info is None:
                return []
            if stat.S_ISLNK(root_info.st_mode):
                raise ScheduleError("workspace directory must not be a symlink")
            if not stat.S_ISDIR(root_info.st_mode):
                raise ScheduleError("workspace path is not a directory")
            _check_existing_dir_chain(root, ("state", "autonomy"))
        path = self.path
        info = _lstat(path)
        if info is None:
            return []
        raw = _read_regular_bytes(path, MAX_FILE_BYTES)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise ScheduleError("schedule store is not valid JSON") from exc
        if isinstance(data, dict):
            entries = data.get("schedules", [])
        elif isinstance(data, list):
            entries = data
        else:
            raise ScheduleError("schedule store has invalid shape")
        if not isinstance(entries, list):
            raise ScheduleError("schedule store has invalid shape")
        if len(entries) > MAX_SCHEDULES:
            raise ScheduleError("too many schedules")
        schedules: list[HuntSchedule] = []
        seen: set[str] = set()
        for entry in entries:
            schedule = HuntSchedule.from_dict(entry)
            if schedule.id in seen:
                raise ScheduleError("duplicate schedule id")
            seen.add(schedule.id)
            schedules.append(schedule)
        return schedules

    def _write(self, schedules: list[HuntSchedule]) -> None:
        if len(schedules) > MAX_SCHEDULES:
            raise ScheduleError("too many schedules")
        _ensure_private_dir(self.workspace, 0o700)
        _ensure_private_dir(self.workspace / "state", 0o700)
        _ensure_private_dir(self.workspace / "state" / "autonomy", 0o700)
        payload = {
            "version": 1,
            "schedules": [schedule.to_dict() for schedule in schedules],
        }
        try:
            serialized = json.dumps(
                payload,
                indent=2,
                sort_keys=False,
                default=str,
                allow_nan=False,
            )
        except (TypeError, ValueError) as exc:
            raise ScheduleError("schedule store is not serializable") from exc
        encoded = (serialized + "\n").encode("utf-8")
        if len(encoded) > MAX_FILE_BYTES:
            raise ScheduleError("schedule store is too large")
        _atomic_write_private(self.path, encoded, 0o600)

    def _audit(self, event: str, **fields: Any) -> None:
        if not self.audit_enabled:
            return
        try:
            _ensure_private_dir(self.workspace, 0o700)
            _ensure_private_dir(self.workspace / "state", 0o700)
            _ensure_private_dir(self.workspace / "state" / "autonomy", 0o700)
            entry = {
                "at": _format_time(_utc_now()),
                "event": str(event)[:80],
                **{key: fields[key] for key in sorted(fields)},
            }
            line = json.dumps(entry, sort_keys=True, default=str)[:MAX_AUDIT_LINE_CHARS] + "\n"
            active = self.audit_path
            info = _lstat(active)
            if info is not None:
                if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
                    return
                if info.st_size + len(line.encode("utf-8")) > MAX_AUDIT_BYTES:
                    try:
                        old = _read_regular_bytes(active, MAX_AUDIT_BYTES)
                    except ScheduleError:
                        return
                    keep = old[-(MAX_AUDIT_BYTES // 2) :]
                    payload = keep + line.encode("utf-8")
                    _atomic_write_private(active, payload, 0o600)
                    return
            flags = (
                os.O_WRONLY
                | os.O_CREAT
                | os.O_APPEND
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_BINARY", 0)
            )
            fd = os.open(active, flags, 0o600)
            try:
                _apply_fd_mode(fd, 0o600)
                os.write(fd, line.encode("utf-8"))
            finally:
                os.close(fd)
        except Exception:
            # Audit logging must never compromise the fail-closed schedule store.
            return

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------
    def add_schedule(
        self,
        goal: Any,
        interval_seconds: Any,
        enabled: bool = False,
        paused: bool = True,
        *,
        schedule_id: Optional[str] = None,
        next_run_at: Any = None,
        metadata: Optional[Mapping[str, Any]] = None,
        now: Any = None,
    ) -> HuntSchedule:
        """Add a schedule. Defaults are disabled and paused (fail-closed)."""
        if not isinstance(enabled, bool) or not isinstance(paused, bool):
            raise ScheduleError("enabled and paused must be booleans")
        normalized_goal = _normalize_goal(goal)
        interval = _normalize_interval(interval_seconds)
        meta = _normalize_metadata(metadata)
        current = _utc_now(now)
        stamp = _format_time(current)
        if schedule_id is None:
            slug = re.sub(r"[^A-Za-z0-9._-]+", "-", _coerce_goal_text(goal)).strip("-._") or "goal"
            schedule_id = f"{slug[:32]}-{uuid.uuid4().hex[:10]}"
        sid = _validate_id(schedule_id)
        schedules = self._read()
        if any(item.id == sid for item in schedules):
            raise ScheduleError("schedule id already exists")
        if len(schedules) >= MAX_SCHEDULES:
            raise ScheduleError("too many schedules")
        if next_run_at is not None:
            due_at = _parse_time(next_run_at)
        elif enabled and not paused:
            # Explicitly enabled schedules become eligible on the next due tick.
            due_at = current
        else:
            due_at = current + timedelta(seconds=float(interval))
        schedule = HuntSchedule(
            id=sid,
            goal=normalized_goal,
            interval_seconds=interval,
            enabled=enabled,
            paused=paused,
            next_run_at=_format_time(due_at),
            created_at=stamp,
            updated_at=stamp,
            metadata=meta,
        )
        schedules.append(schedule)
        self._write(schedules)
        self._audit(
            "schedule_added",
            schedule_id=sid,
            interval_seconds=interval,
            enabled=enabled,
            paused=paused,
        )
        return HuntSchedule.from_dict(schedule.to_dict())

    def list_schedules(self) -> list[HuntSchedule]:
        return [HuntSchedule.from_dict(item.to_dict()) for item in self._read()]

    def get_schedule(self, schedule_id: str) -> Optional[HuntSchedule]:
        sid = _validate_id(schedule_id)
        for schedule in self._read():
            if schedule.id == sid:
                return HuntSchedule.from_dict(schedule.to_dict())
        return None

    def _find(self, schedules: list[HuntSchedule], schedule_id: str) -> tuple[int, HuntSchedule]:
        sid = _validate_id(schedule_id)
        for index, schedule in enumerate(schedules):
            if schedule.id == sid:
                return index, schedule
        raise KeyError(schedule_id)

    def set_enabled(
        self,
        schedule_id: str,
        enabled: bool,
        *,
        now: Any = None,
    ) -> HuntSchedule:
        if not isinstance(enabled, bool):
            raise ScheduleError("enabled must be a boolean")
        schedules = self._read()
        index, schedule = self._find(schedules, schedule_id)
        current = _utc_now(now)
        schedule.enabled = enabled
        schedule.updated_at = _format_time(current)
        if enabled and not schedule.paused:
            schedule.next_run_at = _format_time(current)
        schedules[index] = schedule
        self._write(schedules)
        self._audit("schedule_enabled" if enabled else "schedule_disabled", schedule_id=schedule.id)
        return HuntSchedule.from_dict(schedule.to_dict())

    def set_paused(
        self,
        schedule_id: str,
        paused: bool,
        *,
        enabled: Optional[bool] = None,
        now: Any = None,
    ) -> HuntSchedule:
        if not isinstance(paused, bool):
            raise ScheduleError("paused must be a boolean")
        if enabled is not None and not isinstance(enabled, bool):
            raise ScheduleError("enabled must be a boolean")
        schedules = self._read()
        index, schedule = self._find(schedules, schedule_id)
        current = _utc_now(now)
        was_paused = schedule.paused
        schedule.paused = paused
        if enabled is not None:
            schedule.enabled = enabled
        schedule.updated_at = _format_time(current)
        if was_paused and not paused and schedule.enabled:
            schedule.next_run_at = _format_time(current)
        elif paused and not was_paused:
            # Keep the existing next_run_at; it is ignored while paused.
            pass
        schedules[index] = schedule
        self._write(schedules)
        self._audit(
            "schedule_unpaused" if not paused else "schedule_paused",
            schedule_id=schedule.id,
            enabled=schedule.enabled,
        )
        return HuntSchedule.from_dict(schedule.to_dict())

    def remove(self, schedule_id: str) -> bool:
        schedules = self._read()
        sid = _validate_id(schedule_id)
        remaining = [item for item in schedules if item.id != sid]
        if len(remaining) == len(schedules):
            return False
        self._write(remaining)
        self._audit("schedule_removed", schedule_id=sid)
        return True

    def due(self, now: Any = None) -> list[HuntSchedule]:
        """Return only schedules that are enabled, unpaused, and due."""
        current = _utc_now(now)
        ready: list[HuntSchedule] = []
        for schedule in self._read():
            if not schedule.enabled or schedule.paused:
                continue
            if _parse_time(schedule.next_run_at) <= current:
                ready.append(HuntSchedule.from_dict(schedule.to_dict()))
        ready.sort(key=lambda item: (_parse_time(item.next_run_at), item.id))
        return ready

    def mark_run(self, schedule_id: str, now: Any = None) -> HuntSchedule:
        """Advance ``next_run_at`` by the schedule interval after a run."""
        current = _utc_now(now)
        schedules = self._read()
        index, schedule = self._find(schedules, schedule_id)
        interval = float(schedule.interval_seconds)
        previous_due = _parse_time(schedule.next_run_at)
        base = current if current >= previous_due else previous_due
        schedule.next_run_at = _format_time(base + timedelta(seconds=interval))
        schedule.updated_at = _format_time(current)
        schedules[index] = schedule
        self._write(schedules)
        self._audit(
            "schedule_run",
            schedule_id=schedule.id,
            next_run_at=schedule.next_run_at,
        )
        return HuntSchedule.from_dict(schedule.to_dict())

    @staticmethod
    def _call_runner(runner: Callable[..., Any], schedule: HuntSchedule) -> Any:
        try:
            sig = inspect.signature(runner)
        except (TypeError, ValueError):
            return runner(schedule)
        positional = [
            p
            for p in sig.parameters.values()
            if p.kind in (
                inspect.Parameter.POSITIONAL_ONLY,
                inspect.Parameter.POSITIONAL_OR_KEYWORD,
            )
        ]
        has_varargs = any(
            p.kind == inspect.Parameter.VAR_POSITIONAL
            for p in sig.parameters.values()
        )
        required = [
            p for p in positional if p.default is inspect.Parameter.empty
        ]
        if not positional and not has_varargs and not any(
            p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
        ):
            return runner()
        if len(required) == 0 and len(positional) == 0:
            return runner()
        return runner(schedule)

    def run_due(
        self,
        now: Any = None,
        runner: Optional[Callable[[HuntSchedule], Any]] = None,
    ) -> list[HuntSchedule]:
        """Execute every due schedule with ``runner(schedule)`` and advance it."""
        if runner is None or not callable(runner):
            raise ScheduleError("runner must be callable")
        current = _utc_now(now)
        executed: list[HuntSchedule] = []
        for schedule in self.due(now=current):
            try:
                result = self._call_runner(runner, HuntSchedule.from_dict(schedule.to_dict()))
                if inspect.isawaitable(result):
                    try:
                        asyncio.get_running_loop()
                    except RuntimeError:
                        result = asyncio.run(result)
                    else:
                        raise ScheduleError("async runner requires a synchronous caller")
            except Exception as exc:
                self._audit(
                    "schedule_run_failed",
                    schedule_id=schedule.id,
                    error=f"{type(exc).__name__}: {exc}"[:300],
                )
                # Advance on failure too so a broken callback cannot spin tightly.
                updated = self.mark_run(schedule.id, now=current)
                executed.append(updated)
                continue
            updated = self.mark_run(schedule.id, now=current)
            self._audit("schedule_run_ok", schedule_id=schedule.id)
            executed.append(updated)
        return executed


__all__ = [
    "AUDIT_RELATIVE",
    "HuntSchedule",
    "HuntScheduler",
    "MAX_INTERVAL_SECONDS",
    "MAX_SCHEDULES",
    "MIN_INTERVAL_SECONDS",
    "SCHEDULES_RELATIVE",
    "ScheduleError",
    "audit_log_path",
    "schedules_path",
]
