"""Read local maintenance state without loading adapters or opening the writable store."""

from datetime import datetime
import os
from pathlib import Path
import sqlite3
import sys
from time import perf_counter, process_time

from .config import inspect_loaded
from .policy import limits
from .settings import load_maintenance_config
from .schema import StoreBindingError
from .recovery import database_health, restore_drill


def resolve_workspace(explicit: Path | None) -> Path:
    """An explicit directory takes precedence over the portable environment setting."""
    raw = explicit if explicit is not None else os.environ.get("BOUNTY_WORKSPACE")
    if not raw:
        raise ValueError("provide --workspace or BOUNTY_WORKSPACE")
    path = Path(raw).expanduser().absolute()
    if not path.is_dir() or path.resolve() != path or (path / "state").is_symlink():
        raise ValueError("expected an existing, unlinked workspace")
    return path


INPUT_ERRORS = (OSError, sqlite3.Error, StoreBindingError, ValueError, OverflowError)


def _controls(cfg):
    pipe = cfg.pipeline.get("pipeline")
    if not isinstance(pipe, dict):
        return {}
    def flag(key, yes, no):
        value = pipe.get(key)
        return yes if value is True else no if value is False else "Unknown"
    return {
        "dispatch": flag("dispatch_enabled", "Enabled", "Disabled"),
        "scheduled": flag("cron_paused", "Paused", "Unpaused"),
        "testing": flag("allow_active_testing_default", "Enabled", "Disabled"),
    }


def status(workspace: Path, *, include_controls=False) -> dict:
    workspace = resolve_workspace(workspace)
    start = perf_counter()
    cpu = process_time()
    try:
        cfg = load_maintenance_config(workspace)
        diagnostics, providers = inspect_loaded(cfg)
        config = {"failures": sum(d.level == "fail" for d in diagnostics),
                  "warnings": sum(d.level == "warn" for d in diagnostics)}
        if include_controls:
            config["controls"] = _controls(cfg)
            if not config["failures"]:
                config["limits"] = limits(cfg).hours()
        if providers is not None:
            config["providers"] = providers
    except Exception:
        # Parser exceptions can include raw configuration or credential data.
        config = {"failures": 1, "warnings": 0}
    try:
        database = database_health(workspace / "state" / "pipeline.db")
    except INPUT_ERRORS:
        database = {"state": "invalid_or_unavailable"}
    resources = {"cpu_ms": round(1000 * (process_time() - cpu), 3)}
    if sys.platform.startswith("linux"):
        import resource
        resources["peak_rss_kib"] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return {
        "schema_version": 1,
        "healthy": not config["failures"] and database["state"] in ("current", "absent"),
        "configuration": config,
        "database": database,
        "process": resources,
        "elapsed_ms": round(1000 * (perf_counter() - start), 3),
    }


def checkup(workspace: Path, backup: Path, *, max_age_hours: int, now: datetime) -> dict:
    """One fixed maintenance job suitable for an external scheduler."""
    start = perf_counter()
    report = status(workspace)
    if report["database"]["state"] != "current":
        recovery = {"state": "source_not_current"}
    else:
        try:
            recovery = restore_drill(backup, workspace / "state/pipeline.db",
                                     now=now.timestamp(), max_age_hours=max_age_hours)
        except TimeoutError:
            recovery = {"state": "timed_out"}
        except INPUT_ERRORS:
            recovery = {"state": "invalid_or_unavailable"}
    report["recovery"] = recovery
    report["healthy"] = report["healthy"] and recovery["state"] == "verified"
    report["total_elapsed_ms"] = round(1000 * (perf_counter() - start), 3)
    return report
