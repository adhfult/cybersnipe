"""Opt-in diagnostic history. Only aggregate health values are retained."""

from contextlib import closing
from datetime import datetime, timedelta
import os
from pathlib import Path
import sqlite3

from .recovery import checked_path, read_only

_APP_ID = 0x42484431
_SCHEMA = """
    CREATE TABLE samples (
        recorded INTEGER NOT NULL,
        healthy INTEGER NOT NULL,
        duration_ms REAL NOT NULL,
        db_bytes INTEGER NOT NULL,
        pending INTEGER NOT NULL
    );
    CREATE TABLE cleanups (recorded INTEGER NOT NULL, removed INTEGER NOT NULL);
"""


def _private(path: Path):
    info = checked_path(path).stat()
    if os.name != "posix" or info.st_nlink != 1 or info.st_mode & 0o077:
        raise ValueError("history must be private")


def _open(path: Path, *, create: bool):
    if os.name != "posix":
        raise ValueError("history needs POSIX file permissions")
    if path.parent.resolve() != path.parent.absolute():
        raise ValueError("linked directory")
    if create and not path.exists():
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
        with closing(sqlite3.connect(path)) as db:
            db.executescript(f"BEGIN; PRAGMA application_id={_APP_ID}; {_SCHEMA} COMMIT;")
    _private(path)
    return sqlite3.connect(path.absolute().as_uri() + "?mode=rw", uri=True, timeout=2)


def _check(db):
    db.execute("PRAGMA trusted_schema=OFF")
    if db.execute("PRAGMA application_id").fetchone()[0] != _APP_ID:
        raise ValueError("unexpected history database")
    if db.execute("SELECT 1 FROM sqlite_master WHERE type IN ('trigger','view')").fetchone():
        raise ValueError("unexpected history objects")


# Old histories have only the original five columns. Upgrade on the next write.
_DETAILS = {
    "job": "TEXT NOT NULL DEFAULT 'status'",
    "outcome": "TEXT NOT NULL DEFAULT 'unknown'",
    "cpu_ms": "REAL",
    "rss_kib": "INTEGER",
}
_JOBS = {"status", "checkup", "backup"}
_OUTCOMES = {"timed_out", "resource_limit", "ok", "failed", "unknown", "verified", "created", "stale", "upgrade_required",
             "invalid_or_unavailable", "source_not_current", "same_as_live", "future_timestamp",
             "changed_during_check", "unverified_origin", "workspace_mismatch"}


def _columns(db):
    return {row[1] for row in db.execute("PRAGMA table_info(samples)")}


def record(path: Path, report: dict, now: datetime) -> None:
    state = report["database"]
    process = report.get("process", {})
    job = report.get("operation", "status")
    outcome = report.get("recovery", {}).get("state", "ok" if report["healthy"] else "failed")
    if job not in _JOBS or outcome not in _OUTCOMES:
        raise ValueError("unsupported maintenance event")
    values = (int(now.timestamp()), int(report["healthy"]), report.get("total_elapsed_ms", report["elapsed_ms"]),
              state.get("bytes", 0), state.get("notifications", {}).get("pending", 0),
              job, outcome, process.get("cpu_ms"), process.get("peak_rss_kib"))
    with closing(_open(path, create=True)) as db, db:
        _check(db)
        db.execute("BEGIN IMMEDIATE")
        db.execute("CREATE INDEX IF NOT EXISTS samples_recorded ON samples(recorded)")
        columns = _columns(db)
        for key, declaration in _DETAILS.items():
            if key not in columns:
                db.execute(f"ALTER TABLE samples ADD COLUMN {key} {declaration}")
        db.execute("""INSERT INTO samples
                      (recorded, healthy, duration_ms, db_bytes, pending, job, outcome, cpu_ms, rss_kib)
                      VALUES (?,?,?,?,?,?,?,?,?)""", values)


def recent(path: Path, limit: int = 48, *, start=0, end=253402300800) -> dict:
    """Read bounded aggregate history. Never surface arbitrary database strings."""
    if type(limit) is not int or not 1 <= limit <= 500:
        raise ValueError("invalid history limit")
    if not path.exists() and not path.is_symlink():
        return {"samples": [], "pruned": 0}
    _private(path)
    with read_only(path) as db:
        db.execute("BEGIN")
        _check(db)
        legacy = "'status' AS job,'unknown' AS outcome,NULL AS cpu_ms,NULL AS rss_kib"
        extra = "job,outcome,cpu_ms,rss_kib" if _DETAILS.keys() <= _columns(db) else legacy
        db.row_factory = sqlite3.Row
        rows = db.execute(f"""SELECT recorded, healthy, duration_ms, db_bytes, pending, {extra}
                              FROM samples WHERE recorded >= ? AND recorded < ?
                              ORDER BY recorded DESC, rowid DESC LIMIT ?""", (start, end, limit))
        samples = []
        for row in rows:
            if row["job"] not in _JOBS or row["outcome"] not in _OUTCOMES:
                raise ValueError("unrecognized history")
            for key in ("recorded", "healthy", "duration_ms", "db_bytes", "pending", "cpu_ms", "rss_kib"):
                value = row[key]
                if value is None and key in ("cpu_ms", "rss_kib"):
                    continue
                if not isinstance(value, (int, float)) or not 0 <= value < 2**63:
                    raise ValueError("invalid metric")
            if row["healthy"] not in (0, 1) or not 0 <= row["recorded"] < 253402300800:
                raise ValueError("invalid sample")
            samples.append(dict(row))
        pruned = db.execute("SELECT coalesce(sum(removed),0) FROM cleanups").fetchone()[0]
        return {"samples": samples, "pruned": int(pruned)}


def prune(path: Path, days: int, now: datetime, *, apply: bool = False) -> dict:
    """Only diagnostic samples are eligible. Preserve a receipt for each committed prune."""
    if type(days) is not int or not 1 <= days <= 36500:
        raise ValueError("invalid retention interval")
    cutoff = int((now - timedelta(days=days)).timestamp())
    if not path.exists() and not path.is_symlink():
        return {"eligible": 0, "removed": 0}
    manager = closing(_open(path, create=False)) if apply else read_only(path)
    with manager as db, db:
        _check(db)
        db.execute("BEGIN IMMEDIATE" if apply else "BEGIN")
        count = db.execute("SELECT count(*) FROM samples WHERE recorded < ?", (cutoff,)).fetchone()[0]
        if apply and count:
            db.execute("DELETE FROM samples WHERE recorded < ?", (cutoff,))
            db.execute("INSERT INTO cleanups VALUES (?,?)", (int(now.timestamp()), count))
        return {"eligible": count, "removed": count if apply else 0}
