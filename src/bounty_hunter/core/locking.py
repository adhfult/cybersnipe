"""Cross-platform non-blocking exclusive workspace locks preventing overlapping runs."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Optional

try:
    import fcntl
except ImportError:  # Windows native Python
    fcntl = None  # type: ignore[assignment]
    import msvcrt  # type: ignore[import-not-found]


_SAFE_LOCK_RE = re.compile(r"[^A-Za-z0-9._-]+")


class LockContentionError(RuntimeError):
    """Raised when another process already holds the requested workspace lock."""


def _acquire_nb(fd: int, handle: Any) -> bool:
    if fcntl is not None:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except BlockingIOError:
            return False
    try:
        handle.seek(0)
        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)  # type: ignore[name-defined]
        return True
    except OSError:
        return False


def _release_lock(fd: int, handle: Any) -> None:
    if fcntl is not None:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        return
    try:
        handle.seek(0)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)  # type: ignore[name-defined]
    except OSError:
        pass


class WorkspaceLock:
    """Exclusive non-blocking process lock stored under ``<workspace>/state/locks/<name>.lock``."""

    def __init__(self, workspace: Path | str, name: str) -> None:
        safe = _SAFE_LOCK_RE.sub("_", str(name or "").strip()).strip("._-")
        if not safe:
            raise ValueError(f"invalid lock name: {name!r}")
        self.workspace = Path(workspace).expanduser().resolve()
        self.lock_dir = self.workspace / "state" / "locks"
        self.path = self.lock_dir / f"{safe}.lock"
        self._handle: Optional[Any] = None

    def acquire(self) -> bool:
        if self._handle is not None:
            return True
        self.lock_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.lock_dir, 0o700)
        except OSError:
            pass
        if self.path.is_symlink():
            raise LockContentionError(f"refusing symlink lock path: {self.path}")
        fd = os.open(str(self.path), os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
        handle = os.fdopen(fd, "r+", encoding="utf-8")
        if not _acquire_nb(handle.fileno(), handle):
            handle.close()
            return False
        try:
            handle.seek(0)
            handle.truncate(0)
            handle.write(f"{os.getpid()}\n")
            handle.flush()
        except OSError:
            pass
        self._handle = handle
        return True

    def release(self) -> None:
        handle = self._handle
        if handle is None:
            return
        self._handle = None
        try:
            _release_lock(handle.fileno(), handle)
        finally:
            try:
                handle.close()
            except OSError:
                pass

    def __enter__(self) -> WorkspaceLock:
        if not self.acquire():
            raise LockContentionError(f"lock already held: {self.path}")
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.release()
