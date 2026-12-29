"""Read-only inspection and verified SQLite snapshots. Never open the operational Store."""

from contextlib import closing, contextmanager
import math
import os
from pathlib import Path
import sqlite3
import stat
from time import monotonic

from .schema import SCHEMA_VERSION, StoreBindingError, inspect_schema


def checked_path(path: Path) -> Path:
    path = path.absolute()
    if path.resolve() != path or not path.is_file():
        raise ValueError("expected a regular file without symbolic links")
    return path


@contextmanager
def read_only(path: Path):
    uri = checked_path(path).as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True, timeout=2.0)) as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        yield db


def verify(db: sqlite3.Connection) -> int:
    version = inspect_schema(db)
    if db.execute("PRAGMA integrity_check").fetchone() != ("ok",):
        raise StoreBindingError("SQLite integrity check failed")
    if db.execute("PRAGMA foreign_key_check").fetchone():
        raise StoreBindingError("foreign key check failed")
    return version


def database_generation(path):
    """Detect replacement or writes, including transactions still in the WAL."""
    def fingerprint(file):
        try:
            info = file.lstat()
        except FileNotFoundError:
            return None
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("unsafe database path")
        return (info.st_dev, info.st_ino, info.st_mtime_ns, info.st_ctime_ns, info.st_size)
    return tuple(fingerprint(Path(str(path) + suffix)) for suffix in ("", "-wal", "-journal"))


class IntegrityCache:
    """One successful scan per dashboard instance, never used by maintenance jobs."""
    def __init__(self):
        self.generation = None
        self.checked = 0.0


def database_health(path: Path, *, cache=None) -> dict:
    """Always read current schema, recovery hold and counters in one transaction."""
    if not path.exists() and not path.is_symlink():
        if cache is not None:
            cache.generation = None
        return {"state": "absent"}
    with read_only(path) as db:
        if cache is None:
            db.execute("BEGIN")
            return _summary(db, verify(db))
        previous, cache.generation = cache.generation, None
        before = database_generation(path)
        started = monotonic()
        reuse = previous == before and 0 <= started - cache.checked < 15
        db.execute("BEGIN")
        result = _summary(db, inspect_schema(db) if reuse else verify(db))
        if not before[0] or database_generation(path) != before:
            raise StoreBindingError("database changed during dashboard check")
        cache.generation = before
        if not reuse:
            cache.checked = started
        result["integrity_age_seconds"] = int(monotonic() - cache.checked)
        return result


def on_hold(db):
    return db.execute("SELECT 1 FROM sqlite_master WHERE name='recovery_hold'").fetchone() is not None


def _quarantine(db):
    """A current-format backup can never restore an unused decision."""
    with db:
        db.execute("CREATE TABLE IF NOT EXISTS recovery_hold (locked INTEGER)")
        db.execute("""UPDATE approvals SET approved=0, revoked_at=CURRENT_TIMESTAMP
            WHERE consumed=0 AND approved=1 AND expired_at IS NULL AND revoked_at IS NULL""")


def _summary(db: sqlite3.Connection, version: int) -> dict:
    """Read aggregate measurements from a verified database."""
    pending, inflight, acked = db.execute("""
        SELECT count(CASE WHEN status='pending' THEN 1 END),
               count(CASE WHEN status='inflight' THEN 1 END),
               count(CASE WHEN status='acked' THEN 1 END)
        FROM notifications_outbox
    """).fetchone()
    approvals, consumed = db.execute(
        "SELECT count(*), count(CASE WHEN consumed=1 THEN 1 END) FROM approvals"
    ).fetchone()
    tokens_in, tokens_out, cost = db.execute(
        "SELECT total(input_tokens), total(output_tokens), total(cost_usd) FROM cost_ledger"
    ).fetchone()
    if any(not math.isfinite(x) or x < 0 for x in (tokens_in, tokens_out, cost)):
        raise StoreBindingError("invalid usage totals")
    return {
        "state": "upgrade_required" if version != SCHEMA_VERSION else (
            "recovery_required" if on_hold(db) else "current"),
        "version": version,
        "integrity": "ok",
        "bytes": db.execute("PRAGMA page_size").fetchone()[0] * db.execute("PRAGMA page_count").fetchone()[0],
        "notifications": {"pending": pending, "inflight": inflight, "acked": acked},
        "approvals": {"total": approvals, "consumed": consumed},
        "usage": {"input_tokens": int(tokens_in), "output_tokens": int(tokens_out), "cost_usd": round(cost, 6)},
    }


def _progress_guard():
    """Bound both a stalled backup and total copy time, checked between page batches."""
    started = advanced = monotonic()
    best = 0

    def check(status, remaining, total):
        nonlocal best, advanced
        now = monotonic()
        if now - started > 300 or now - advanced > 60:
            raise TimeoutError("backup timed out")
        if total - remaining > best:
            best = total - remaining
            advanced = now

    return check


def snapshot(source: Path, destination: Path) -> int:
    """Publish only a verified, private, standalone file. Never overwrite an existing path."""
    from tempfile import TemporaryDirectory
    from . import provenance

    dest = destination.absolute()
    if dest.parent.resolve() != dest.parent or not dest.parent.is_dir():
        raise ValueError("invalid destination directory")
    if any(os.path.lexists(str(dest) + suffix) for suffix in ("", "-wal", "-shm", "-journal", provenance.SUFFIX)):
        raise FileExistsError("destination or sidecar already exists")
    with TemporaryDirectory(dir=dest.parent) as staging:
        candidate = Path(staging) / "snapshot.db"
        candidate.touch(mode=0o600, exist_ok=False)
        with read_only(source) as src, closing(sqlite3.connect(candidate)) as target:
            inspect_schema(src)
            src.backup(target, pages=256, progress=_progress_guard())
            target.execute("PRAGMA trusted_schema=OFF")
            target.execute("PRAGMA journal_mode=DELETE")
            current = inspect_schema(target) == SCHEMA_VERSION and not on_hold(target)
            if current:
                _quarantine(target)
            version = verify(target)
        # Both names are on the same filesystem. link fails if another publisher won.
        if current and source.absolute().parts[-2:] == ("state", "pipeline.db"):
            provenance.publish(source, candidate, dest, version)
        else:
            os.link(candidate, dest)
    return version


def _standalone(path: Path) -> os.stat_result:
    """Reject a shared or live database before using it as a recovery copy."""
    info = checked_path(path).stat()
    if info.st_nlink != 1 or (os.name == "posix" and info.st_mode & 0o077):
        raise ValueError("expected a private standalone backup")
    if any(os.path.lexists(str(path) + suffix) for suffix in ("-wal", "-shm", "-journal")):
        raise ValueError("backup has database sidecars")
    # SQLite file-format bytes 18 and 19 are the write and read versions.
    # Even a read-only open of a WAL file can create -shm and -wal files.
    with path.open("rb") as stream:
        stream.seek(18)
        if stream.read(2) != b"\x01\x01":
            raise ValueError("expected a rollback-journal snapshot")
    return info


def restore_drill(backup: Path, live: Path, *, now: float, max_age_hours: int) -> dict:
    """Restore to private scratch space. Never replace, migrate or dispatch from a database."""
    from tempfile import TemporaryDirectory
    from . import provenance

    if type(max_age_hours) is not int or max_age_hours <= 0:
        raise ValueError("expected a positive backup age limit")
    if backup.absolute() == live.absolute():
        return {"state": "same_as_live"}
    before = _standalone(backup)
    if os.path.samestat(before, checked_path(live).stat()):
        return {"state": "same_as_live"}
    age = now - before.st_mtime
    if age < 0:
        return {"state": "future_timestamp"}
    if age > max_age_hours * 3600:
        return {"state": "stale", "age_seconds": int(age)}
    with read_only(backup) as db:
        version = inspect_schema(db)
        if version != SCHEMA_VERSION:
            return {"state": "upgrade_required", "version": version}
        if not on_hold(db):
            return {"state": "unverified_origin"}
    metadata = provenance.metadata_generation(live, backup)
    origin, created = provenance.authenticate(live, backup, version)
    if origin != "verified":
        return {"state": origin}
    if created > now:
        return {"state": "future_timestamp"}
    age = max(age, now - created)
    if age > max_age_hours * 3600:
        return {"state": "stale", "age_seconds": int(age)}
    with TemporaryDirectory() as scratch:
        copy = Path(scratch).resolve() / "restored.db"
        version = snapshot(backup, copy)
        # snapshot verified integrity and foreign keys on this private copy.
        # Reopen for a schema and aggregate read without a second full integrity scan.
        with read_only(copy) as db:
            db.execute("BEGIN")
            restored = _summary(db, inspect_schema(db))
    after = _standalone(backup)
    if (metadata != provenance.metadata_generation(live, backup)
            or not os.path.samestat(before, after) or before.st_size != after.st_size
            or before.st_mtime_ns != after.st_mtime_ns or before.st_ctime_ns != after.st_ctime_ns):
        return {"state": "changed_during_check"}
    if version != restored["version"]:
        raise StoreBindingError("inconsistent restored version")
    state = "verified" if restored["state"] == "recovery_required" else "upgrade_required"
    return {"state": state, "version": version, "age_seconds": int(age)}
