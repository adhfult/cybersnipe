"""Bounded, foreground maintenance schedules. No task scripts or integration plugins."""

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import os
import shutil
import tempfile
from pathlib import Path
from time import monotonic, sleep

from . import history
from .diagnostics import INPUT_ERRORS, checkup, resolve_workspace, status
from .recovery import snapshot


@dataclass(frozen=True)
class Schedule:
    job: str = "status"
    runs: int = 1
    interval: int = 300
    backup: Path | None = None
    max_age_hours: int | None = None
    backup_dir: Path | None = None
    retain_days: int | None = None
    max_db_mib: int | None = None
    min_free_mib: int | None = None

    def validate(self):
        for value in (self.interval, self.runs, self.max_age_hours, self.retain_days,
                      self.max_db_mib, self.min_free_mib):
            if value is not None and (type(value) is not int or value <= 0):
                raise ValueError("expected positive whole numbers")
        if type(self.interval) is not int or type(self.runs) is not int or not isinstance(self.job, str):
            raise ValueError("invalid job")
        if self.job not in {"status", "checkup", "backup"}:
            raise ValueError("unsupported job")
        if not 1 <= self.runs <= 1440 or not 60 <= self.interval <= 86400:
            raise ValueError("invalid run count or delay")
        if self.retain_days is not None and not 1 <= self.retain_days <= 36500:
            raise ValueError("invalid retention")
        if self.job == "checkup":
            if not self.backup or not self.max_age_hours or self.max_age_hours < 1:
                raise ValueError("checkup requires a backup and age limit")
        elif self.backup is not None or self.max_age_hours is not None:
            raise ValueError("unexpected recovery options")
        if self.job == "backup":
            if not self.backup_dir or self.runs > 24 or (self.runs > 1 and self.interval < 3600):
                raise ValueError("expected a private backup directory and at most one backup per hour")
        elif self.backup_dir is not None:
            raise ValueError("unexpected backup directory")


@contextmanager
def exclusive(state: Path):
    if os.name != "posix":
        raise ValueError("native scheduling requires POSIX locking")
    import fcntl

    state.mkdir(mode=0o700, exist_ok=True)
    fd = os.open(state, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def _backup(workspace: Path, directory: Path, now: datetime) -> dict:
    start = monotonic()
    report = status(workspace)
    outcome = "failed" if report["database"]["state"] == "current" else "source_not_current"
    if report["database"]["state"] == "current" and report["healthy"]:
        try:
            folder = directory.absolute()
            if (folder.resolve() != folder or not folder.is_dir() or folder.stat().st_mode & 0o077
                    or folder.is_relative_to(workspace)):
                raise ValueError("expected private external directory")
            target = folder / now.strftime("snapshot-%Y%m%dT%H%M%S%fZ.db")
            snapshot(workspace / "state/pipeline.db", target)
            outcome = "created"
        except INPUT_ERRORS:
            outcome = "failed"
    report["healthy"] = outcome == "created"
    report["recovery"] = {"state": outcome}
    report["total_elapsed_ms"] = round(1000 * (monotonic() - start), 3)
    return report


def _utcnow():
    return datetime.now(timezone.utc)


def _over_budget(root, plan):
    if plan.max_db_mib is None and plan.min_free_mib is None:
        return False
    live = root / "state/pipeline.db"
    source = live.stat().st_size if live.is_file() else 0
    if plan.max_db_mib and source > plan.max_db_mib * 1048576:
        return True
    if not plan.min_free_mib:
        return False
    reserve = plan.min_free_mib * 1048576
    if shutil.disk_usage(root).free < reserve:
        return True
    if plan.job == "backup":
        return shutil.disk_usage(plan.backup_dir).free < reserve + source
    if plan.job == "checkup":
        return shutil.disk_usage(tempfile.gettempdir()).free < reserve + plan.backup.stat().st_size
    return False


def run_one(root, plan, now, sequence):
    db = root / "state/diagnostics.sqlite3"
    history.recent(db, limit=1)
    try:
        if _over_budget(root, plan):
            result = {"schema_version": 1, "healthy": False, "elapsed_ms": 0, "database": {},
                      "recovery": {"state": "resource_limit"}}
        elif plan.job == "backup":
            result = _backup(root, plan.backup_dir, now)
        elif plan.job == "checkup":
            result = checkup(root, plan.backup, max_age_hours=plan.max_age_hours, now=now)
        else:
            result = status(root)
    except INPUT_ERRORS:
        result = {"schema_version": 1, "healthy": False, "elapsed_ms": 0, "database": {},
                  "recovery": {"state": "invalid_or_unavailable"}}
    result.update(operation=plan.job, at=now.isoformat(), sequence=sequence)
    history.record(db, result, now)
    if plan.retain_days is not None:
        result["retention"] = history.prune(db, plan.retain_days, now, apply=True)
    return result


def run_schedule(workspace: Path, plan: Schedule, *, clock=_utcnow, wait=sleep):
    """Yield one report per run. Skip missed time, never queue catch-up work."""
    plan.validate()
    root = resolve_workspace(workspace)
    db = root / "state/diagnostics.sqlite3"
    with exclusive(db.parent):
        for index in range(plan.runs):
            if index:
                wait(plan.interval)
            result = run_one(root, plan, clock(), index + 1)
            yield result
            if not result["healthy"] and (plan.job == "backup" or result.get("recovery", {}).get("state") == "resource_limit"):
                break
