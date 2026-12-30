"""Private, versioned schedules. Only local maintenance jobs can be persisted."""

from dataclasses import asdict, fields
from datetime import datetime, timezone
import json
import os
from pathlib import Path
from tempfile import NamedTemporaryFile

from .recovery import checked_path
from .routines import Schedule, exclusive, run_one

FILE = "maintenance-plan.json"
_STATES = {"ready", "running", "completed", "failed", "interrupted"}


def describe(plan: Schedule) -> dict:
    plan.validate()
    return {k: v for k, v in asdict(plan).items() if k not in ("backup", "backup_dir")}


def _validate_saved(plan):
    plan.validate()
    if plan.runs != 1 or (plan.job == "backup" and plan.interval < 3600):
        raise ValueError("saved plans run once per due time")
    for path in (plan.backup, plan.backup_dir):
        if path is not None and not path.is_absolute():
            raise ValueError("saved backup paths must be absolute")


def _read(path):
    if os.name != "posix":
        raise ValueError("saved plans require POSIX")
    info = checked_path(path).stat()
    if info.st_nlink != 1 or info.st_mode & 0o077 or info.st_size > 16384 or info.st_uid != os.getuid():
        raise ValueError("expected private plan")
    data = json.loads(path.read_bytes())
    if (not isinstance(data, dict) or set(data) != {"schema", "plan", "due", "state"}
            or type(data["schema"]) is not int or data["schema"] != 1
            or type(data["due"]) is not int or not 0 <= data["due"] < 253402300800
            or not isinstance(data["state"], str) or data["state"] not in _STATES):
        raise ValueError("invalid schedule")
    values = data["plan"]
    if not isinstance(values, dict) or set(values) != {field.name for field in fields(Schedule)}:
        raise ValueError("invalid plan")
    for key in ("backup", "backup_dir"):
        if values[key] is not None:
            if not isinstance(values[key], str) or not values[key]:
                raise ValueError("invalid path")
            values[key] = Path(values[key])
    plan = Schedule(**values)
    _validate_saved(plan)
    return plan, data["due"], data["state"]


def _write(path, plan, due, state):
    data = {"schema": 1, "plan": asdict(plan), "due": due, "state": state}
    with NamedTemporaryFile(dir=path.parent, mode="w", delete=False) as tmp:
        try:
            json.dump(data, tmp, default=str)
            tmp.flush()
            os.fsync(tmp.fileno())
            os.replace(tmp.name, path)
        finally:
            Path(tmp.name).unlink(missing_ok=True)
    if os.name == "posix":
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def configure(root, plan, now, *, apply=False, replace=False):
    _validate_saved(plan)
    path = root / "state" / FILE
    result = {"preview": not apply, "plan": describe(plan), "exists": os.path.lexists(path)}
    if apply:
        with exclusive(path.parent):
            if os.path.lexists(path):
                if not replace:
                    raise FileExistsError("plan already exists")
                _read(path)
            _write(path, plan, int(now.timestamp()), "ready")
    return result


def _summary(plan, due, state, now):
    seconds = int(now.timestamp()) - due
    return {"plan": describe(plan), "state": state, "due": seconds >= 0,
            "due_utc": datetime.fromtimestamp(due, timezone.utc).isoformat(),
            "missed": max(0, seconds // plan.interval)}


def inspect_plan(root, now):
    path = root / "state" / FILE
    if not os.path.lexists(path):
        return {"state": "absent"}
    if os.name != "posix":
        raise ValueError("saved plans require POSIX")
    return _summary(*_read(path), now)


def tick(root, now):
    """Claim a due interval before work. Never replay an uncertain backup."""
    path = root / "state" / FILE
    if not os.path.lexists(path):
        raise ValueError("no saved plan")
    with exclusive(path.parent):
        plan, due, state = _read(path)
        if state == "running":
            state = "interrupted"
            _write(path, plan, due, state)
        summary = _summary(plan, due, state, now)
        if not summary["due"]:
            return dict(summary, ran=False, healthy=state not in {"interrupted", "failed"})
        next_due = int(now.timestamp()) + plan.interval
        _write(path, plan, next_due, "running")
        try:
            report = run_one(root, plan, now, 1)
        except (Exception, KeyboardInterrupt):
            _write(path, plan, next_due, "interrupted")
            raise
        _write(path, plan, next_due, "completed" if report["healthy"] else "failed")
        return dict(report, ran=True, previous_state=state, missed=summary["missed"])
