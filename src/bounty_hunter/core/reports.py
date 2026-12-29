"""Bounded diagnostic exports. Never serialize user settings, paths or operational data."""

from datetime import date, datetime, timezone
import os
import shutil

from . import history
from .diagnostics import INPUT_ERRORS, resolve_workspace, status
from .plans import inspect_plan


def window(start="", end=""):
    """Map inclusive UTC calendar dates to a half-open timestamp range."""
    def seconds(text):
        day = date.fromisoformat(text)
        if day.isoformat() != text or day.year < 1970:
            raise ValueError("invalid date")
        return (day - date(1970, 1, 1)).days * 86400

    first = seconds(start) if start else 0
    until = seconds(end) + 86400 if end else 253402300800
    if first >= until:
        raise ValueError("invalid range")
    return first, until


def summary(workspace, *, start="", end="", limit=48, include_controls=False, integrity_cache=None):
    workspace = resolve_workspace(workspace)
    first, until = window(start, end)
    now = datetime.now(timezone.utc)
    report = status(workspace, include_controls=include_controls, integrity_cache=integrity_cache)
    # Keep billing and operational counters out of downloadable reports.
    database = report["database"]
    report["database"] = {k: database[k] for k in ("state", "version", "integrity", "integrity_age_seconds", "bytes") if k in database}
    db = workspace / "state/diagnostics.sqlite3"
    records = history.recent(db, limit, start=first, end=until)
    for sample in records["samples"]:
        sample.pop("pending", None)
    usage = shutil.disk_usage(workspace)
    try:
        schedule = inspect_plan(workspace, now)
    except INPUT_ERRORS:
        schedule = {"state": "invalid_or_unavailable"}
    report.update(at=now.isoformat(), history=records, schedule=schedule,
                  range_utc={"start": start, "end": end, "limit": limit},
                  storage={"free": usage.free, "total": usage.total,
                           "history": db.stat().st_size if os.path.lexists(db) else 0})
    return report
