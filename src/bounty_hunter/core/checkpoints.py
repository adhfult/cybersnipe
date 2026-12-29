"""Private review checkpoints. Keep the last trusted head outside this workspace."""

from datetime import timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import sqlite3
from contextlib import closing

from .plans import FILE, _read as read_plan
from .recovery import checked_path, read_only
from .routines import exclusive
from .schema import SCHEMA_VERSION, inspect_schema

NAME = "security-checkpoints.jsonl"
LIMIT = 8 * 1024 * 1024
_HEX = re.compile("[0-9a-f]{64}")
_FIELDS = ("configuration", "decisions", "schedule")


def _encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode() + b"\n"


def _configuration(root):
    digest = sha256(b"cybersnipe/config/1")
    folder = root / "config"
    if folder.is_symlink() or (folder.exists() and not folder.is_dir()):
        raise ValueError("invalid config directory")
    for section in ("pipeline", "routing", "platforms", "harnesses", "sandboxes"):
        for suffix in (".json", ".yaml"):
            path = folder / (section + suffix)
            if os.path.lexists(path):
                with checked_path(path).open("rb") as handle:
                    value = handle.read(LIMIT + 1)
                if len(value) > LIMIT:
                    raise ValueError("oversize configuration")
                digest.update(_encode([path.name, sha256(value).hexdigest()]))
    return digest.hexdigest()


def _decisions(root):
    path = root / "state/pipeline.db"
    digest = sha256(b"cybersnipe/approvals/1")
    if not os.path.lexists(path):
        return digest.hexdigest()
    with read_only(path) as db:
        db.execute("BEGIN")
        if inspect_schema(db) != SCHEMA_VERSION:
            raise ValueError("upgrade required")
        digest.update(b"present")
        rows = db.execute("""
            SELECT a.approval_id, a.case_id, a.finding_id, a.approver, a.action,
                   a.approved, a.consumed, a.material_hash, a.scope_hash, a.approved_at, a.consumed_at,
                   a.revoked_at, a.expired_at, c.program_key, p.platform, p.handle, p.program_url, c.scope_hash, p.scope_hash,
                   p.submission_state, p.offers_bounties, p.cash_paying, p.cash_bounty_verified, p.verified_at
            FROM approvals a LEFT JOIN cases c ON c.case_id=a.case_id
            LEFT JOIN programs p ON p.program_key=c.program_key ORDER BY a.approval_id
        """)
        for row in rows:
            try:
                digest.update(_encode(row))
            except TypeError:
                raise ValueError("invalid approval data") from None
    return digest.hexdigest()


def _snapshot(root):
    path = root / "state" / FILE
    # Changing due times and progress are routine. Only track operator choices.
    plan = read_plan(path)[0] if os.path.lexists(path) else None
    data = json.dumps(plan.__dict__ if plan else None, sort_keys=True, default=str).encode()
    return {"configuration": _configuration(root), "decisions": _decisions(root),
            "schedule": sha256(data).hexdigest()}


def _valid(entry, head, number):
    if not isinstance(entry, dict) or set(entry) != {"v", "n", "at", "previous", *_FIELDS}:
        return False
    if any(type(entry[k]) is not int for k in ("v", "n", "at")):
        return False
    return (entry["v"] == 1 and entry["n"] == number and entry["previous"] == head
            and 0 <= entry["at"] < 253402300800
            and all(isinstance(entry[k], str) and _HEX.fullmatch(entry[k]) for k in _FIELDS))


def _chain(path):
    head, last = "empty", None
    if not os.path.lexists(path):
        return head, last
    if os.name != "posix":
        raise ValueError("POSIX permissions required")
    with checked_path(path).open("rb") as handle:
        info = os.fstat(handle.fileno())
        if (info.st_nlink != 1 or info.st_uid != os.getuid() or info.st_mode & 0o077
                or not 0 < info.st_size <= LIMIT or not stat.S_ISREG(info.st_mode)):
            raise ValueError("invalid checkpoint file")
        size = 0
        for number, line in enumerate(iter(lambda: handle.readline(1025), b""), 1):
            size += len(line)
            if len(line) > 1024 or size > LIMIT:
                raise ValueError("invalid checkpoint size")
            entry = json.loads(line)
            if not _valid(entry, head, number) or _encode(entry) != line:
                raise ValueError("broken checkpoint chain")
            head, last = sha256(line).hexdigest(), entry
    return head, last


def _append(path, line, first):
    flags = os.O_WRONLY | os.O_NOFOLLOW | os.O_APPEND | os.O_NONBLOCK
    if first:
        flags |= os.O_CREAT | os.O_EXCL
    fd = os.open(path, flags, 0o600)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_mode & 0o077
                or info.st_uid != os.getuid() or info.st_size + len(line) > LIMIT):
            raise ValueError("invalid checkpoint destination")
        if os.write(fd, line) != len(line):
            raise OSError("partial checkpoint")
        os.fsync(fd)
    finally:
        os.close(fd)
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def _inspect(root, *, expect=None, accept=None, now=None):
    path = root / "state" / NAME
    head, last = _chain(path)
    if expect is not None and expect != head:
        return {"healthy": False, "state": "head_mismatch"}
    values = _snapshot(root)
    changed = [key for key in _FIELDS if last and values[key] != last[key]]
    fingerprint = sha256(_encode(values)).hexdigest()
    number = last["n"] if last else 0
    if now is not None:
        if accept != fingerprint or expect is None:
            return {"healthy": False, "state": "review_required"}
        entry = dict(values, v=1, n=number + 1, at=int(now.astimezone(timezone.utc).timestamp()), previous=head)
        line = _encode(entry)
        _append(path, line, last is None)
        return {"healthy": True, "state": "recorded", "head": sha256(line).hexdigest(),
                "number": number + 1, "changed": changed}
    state = "changed" if changed else ("consistent" if last else "uninitialized")
    return {"state": state, "healthy": not changed and last is not None and expect is not None, "number": number,
            "head": head, "anchored": expect is not None and last is not None,
            "snapshot": fingerprint, "changed": changed}


def inspect(root, *, expect=None):
    return _inspect(root, expect=expect)


def record(root: Path, now, *, expect, accept):
    if not expect or not accept:
        raise ValueError("review the previous head and current snapshot")
    with exclusive(root / "state"):
        return _inspect(root, expect=expect, accept=accept, now=now)


def reconcile(root, *, expect, accept):
    """Release a quarantined database only against a separately trusted recorded head."""
    from .recovery import on_hold, verify
    from .diagnostics import status
    if not expect or not _HEX.fullmatch(expect) or not accept:
        raise ValueError("review a fresh checkpoint before reconciliation")
    path = checked_path(root / "state/pipeline.db")
    with exclusive(root / "state"), closing(sqlite3.connect(path.as_uri() + "?mode=rw", uri=True)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("BEGIN IMMEDIATE")
        if not on_hold(db) or verify(db) != SCHEMA_VERSION:
            raise ValueError("expected a quarantined database")
        report = _inspect(root, expect=expect)
        if not report["healthy"] or report.get("snapshot") != accept:
            raise ValueError("checkpoint drift")
        config = status(root, include_controls=True)["configuration"]
        if config["failures"] or config.get("controls") != {
            "dispatch": "Disabled", "scheduled": "Paused", "testing": "Disabled",
        }:
            raise ValueError("verify restricted policy before recovery")
        if db.execute("SELECT 1 FROM approvals WHERE approved=1 AND consumed=0").fetchone():
            raise ValueError("outstanding approvals")
        db.execute("DROP TABLE recovery_hold")
        db.commit()
    return {"state": "reconciled", "healthy": True}
