"""Read the desktop's local, opt-in performance timeline without creating files."""

import json
import os
from pathlib import Path
import stat
import time


FORMAT = "cybersnipe-desktop-history-1"
KINDS = ("enabled", "opened", "sample", "closed", "interrupted")
METRICS = (
    "startup_ms", "navigation_p95_ms", "render_p95_ms", "navigation_samples",
    "render_samples", "stall_count", "max_lag_ms", "cpu_percent", "peak_rss_mib", "previous_interruption",
)
MAX_EVENTS = 48
MAX_BYTES = 32 * 1024
DAYS = 14


def history_path():
    return Path.home() / ".cybersnipe" / "desktop-history.json"


def measurements(data):
    """Project local readings onto the same numeric allowlist used for exports."""
    return {key: data[key] for key in METRICS
            if type(data.get(key)) in (int, float) and 0 <= data[key] < 1e12}


def _private(info, *, directory=False):
    if getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        return False
    if os.name == "posix" and (info.st_uid != os.getuid() or info.st_mode & 0o077):
        return False
    if directory:
        return stat.S_ISDIR(info.st_mode)
    return stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= MAX_BYTES


def _valid(event):
    if not isinstance(event, dict) or event.keys() != {"at", "kind", "age_s", "metrics"}:
        return False
    metrics = event["metrics"]
    return (event["kind"] in KINDS and type(event["at"]) is int and 0 <= event["at"] <= 4102444800
            and type(event["age_s"]) is int and 0 <= event["age_s"] <= 315360000
            and isinstance(metrics, dict) and metrics == measurements(metrics))


def _recent(rows):
    if not isinstance(rows, list) or len(rows) > MAX_EVENTS or not all(map(_valid, rows)):
        raise ValueError("Invalid desktop event")
    now = int(time.time())
    return tuple(row for row in rows if 0 <= now - row["at"] < DAYS * 86400)


def encode(rows):
    recent = _recent(list(rows[:MAX_EVENTS]))
    raw = json.dumps({"format": FORMAT, "events": recent}, separators=(",", ":")).encode()
    if len(raw) > MAX_BYTES:
        raise ValueError("Too many desktop measurements")
    return raw


def _unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate desktop history field")
    return result


def load_history():
    """Return None for no opt-in file and reject unreadable or unexpected data."""
    path = history_path()
    try:
        if not _private(path.parent.lstat(), directory=True):
            raise ValueError("Private preferences directory required")
        info = path.lstat()
    except FileNotFoundError:
        return None
    if not _private(info):
        raise ValueError("Unsafe desktop history file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        opened = os.fstat(stream.fileno())
        if not _private(opened) or not os.path.samestat(info, opened):
            raise ValueError("Desktop history changed during open")
        raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("Oversized desktop history")
    data = json.loads(raw, object_pairs_hook=_unique)
    if not isinstance(data, dict) or data.keys() != {"format", "events"} or data["format"] != FORMAT:
        raise ValueError("Unknown desktop history")
    return _recent(data["events"])


def read_history():
    """Newest first. Missing, disabled and invalid histories never expose any data."""
    try:
        return load_history() or ()
    except (OSError, ValueError, RuntimeError):
        return ()
