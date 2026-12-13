"""Standalone SQLite Kanban board store compatible with Hermes kanban_db.

Zero Hermes or third-party dependencies: uses Python stdlib ``sqlite3`` only,
preserving the exact Hermes ``kanban.db`` schema, WAL concurrency, idempotency
keys, parent-child gating, and ``PRAGMA database_list`` binding verification.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import secrets
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator, Optional

DEFAULT_BOARD = "default"
DEDICATED_BOARD = "bug-bounty"
TERMINAL_STATUSES = ("done", "archived")
_BOARD_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS tasks (
    id                   TEXT PRIMARY KEY,
    title                TEXT NOT NULL,
    body                 TEXT,
    assignee             TEXT,
    status               TEXT NOT NULL,
    priority             INTEGER DEFAULT 0,
    created_by           TEXT,
    created_at           INTEGER NOT NULL,
    started_at           INTEGER,
    completed_at         INTEGER,
    workspace_kind       TEXT NOT NULL DEFAULT 'scratch',
    workspace_path       TEXT,
    branch_name          TEXT,
    project_id           TEXT,
    claim_lock           TEXT,
    claim_expires        INTEGER,
    tenant               TEXT,
    result               TEXT,
    idempotency_key      TEXT,
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    worker_pid           INTEGER,
    worker_started_at    INTEGER,
    last_failure_error   TEXT,
    max_runtime_seconds  INTEGER,
    last_heartbeat_at    INTEGER,
    current_run_id       INTEGER,
    workflow_template_id TEXT,
    current_step_key     TEXT,
    skills               TEXT,
    model_override       TEXT,
    provider_override    TEXT,
    reasoning_effort     TEXT,
    max_retries          INTEGER,
    goal_mode            INTEGER NOT NULL DEFAULT 0,
    goal_max_turns       INTEGER,
    session_id           TEXT,
    block_kind           TEXT,
    block_recurrences    INTEGER NOT NULL DEFAULT 0,
    scheduled_until      INTEGER
);

CREATE TABLE IF NOT EXISTS task_links (
    parent_id  TEXT NOT NULL,
    child_id   TEXT NOT NULL,
    PRIMARY KEY (parent_id, child_id)
);

CREATE TABLE IF NOT EXISTS task_comments (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id    TEXT NOT NULL,
    author     TEXT NOT NULL,
    body       TEXT NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS task_events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id    TEXT NOT NULL,
    run_id     INTEGER,
    kind       TEXT NOT NULL,
    payload    TEXT,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS task_runs (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id             TEXT NOT NULL,
    profile             TEXT,
    step_key            TEXT,
    status              TEXT NOT NULL,
    claim_lock          TEXT,
    claim_expires       INTEGER,
    worker_pid          INTEGER,
    worker_started_at   INTEGER,
    max_runtime_seconds INTEGER,
    last_heartbeat_at   INTEGER,
    started_at          INTEGER NOT NULL,
    ended_at            INTEGER,
    outcome             TEXT,
    summary             TEXT,
    metadata            TEXT,
    error               TEXT
);

CREATE TABLE IF NOT EXISTS task_attachments (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id      TEXT NOT NULL,
    filename     TEXT NOT NULL,
    stored_path  TEXT NOT NULL,
    content_type TEXT,
    size         INTEGER NOT NULL DEFAULT 0,
    uploaded_by  TEXT,
    created_at   INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS kanban_notify_subs (
    task_id            TEXT NOT NULL,
    platform           TEXT NOT NULL,
    chat_id            TEXT NOT NULL,
    thread_id          TEXT NOT NULL DEFAULT '',
    user_id            TEXT,
    user_id_alt        TEXT,
    chat_type          TEXT,
    notifier_profile   TEXT,
    delivery_mode      TEXT NOT NULL DEFAULT 'notify',
    delivery_metadata  TEXT,
    created_at         INTEGER NOT NULL,
    last_event_id      INTEGER NOT NULL DEFAULT 0,
    last_ping_event_id INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (task_id, platform, chat_id, thread_id)
);

CREATE INDEX IF NOT EXISTS idx_tasks_status     ON tasks(status);
CREATE INDEX IF NOT EXISTS idx_links_child      ON task_links(child_id);
CREATE INDEX IF NOT EXISTS idx_links_parent     ON task_links(parent_id);
CREATE INDEX IF NOT EXISTS idx_comments_task    ON task_comments(task_id, created_at);
CREATE INDEX IF NOT EXISTS idx_events_task      ON task_events(task_id, created_at);
CREATE INDEX IF NOT EXISTS idx_runs_task        ON task_runs(task_id, started_at);
CREATE INDEX IF NOT EXISTS idx_runs_status      ON task_runs(status);
CREATE INDEX IF NOT EXISTS idx_attachments_task ON task_attachments(task_id, created_at);
CREATE INDEX IF NOT EXISTS idx_notify_task      ON kanban_notify_subs(task_id);
"""


@dataclass
class Task:
    """In-memory view of a row from the ``tasks`` table."""

    id: str
    title: str
    body: Optional[str]
    assignee: Optional[str]
    status: str
    priority: int
    created_by: Optional[str]
    created_at: Optional[int]
    started_at: Optional[int]
    completed_at: Optional[int]
    workspace_kind: str
    workspace_path: Optional[str]
    idempotency_key: Optional[str] = None
    result: Optional[str] = None

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> "Task":
        return cls(
            id=row["id"],
            title=row["title"],
            body=row["body"],
            assignee=row["assignee"],
            status=row["status"],
            priority=int(row["priority"] or 0),
            created_by=row["created_by"],
            created_at=row["created_at"],
            started_at=row["started_at"],
            completed_at=row["completed_at"],
            workspace_kind=row["workspace_kind"],
            workspace_path=row["workspace_path"],
            idempotency_key=row["idempotency_key"],
            result=row["result"],
        )


def kanban_home() -> Path:
    """Resolve the Kanban root directory from ``HERMES_KANBAN_HOME`` or ``HERMES_ROOT``."""
    home = os.environ.get("HERMES_KANBAN_HOME", "").strip()
    if home:
        return Path(home).expanduser()
    root = os.environ.get("HERMES_ROOT", "").strip()
    if root:
        return Path(root).expanduser()
    return Path.home() / ".hermes"


def _normalize_board_slug(board: str) -> str:
    slug = str(board or "").strip()
    if not slug or ".." in slug or "/" in slug or "\\" in slug or not _BOARD_SLUG_RE.fullmatch(slug):
        raise ValueError(f"invalid board slug: {board!r}")
    return slug


def board_dir(board: str) -> Path:
    slug = _normalize_board_slug(board)
    return kanban_home() / "kanban" / "boards" / slug


def _is_fenced() -> bool:
    """True when running inside a dispatched worker or delegated child context."""
    return bool(
        os.environ.get("HERMES_KANBAN_TASK", "").strip()
        or os.environ.get("HERMES_DELEGATED_CHILD_CONTEXT", "").strip()
    )


def get_current_board() -> str:
    env_board = os.environ.get("HERMES_KANBAN_BOARD", "").strip()
    if env_board:
        return _normalize_board_slug(env_board)
    current_file = kanban_home() / "kanban" / "current"
    try:
        if current_file.is_file():
            raw = current_file.read_text(encoding="utf-8").strip()
            if raw:
                return _normalize_board_slug(raw)
    except OSError:
        pass
    return DEFAULT_BOARD


def kanban_db_path(board: Optional[str] = None) -> Path:
    """Resolve the ``kanban.db`` path using Hermes pin-vs-board precedence."""
    pin = os.environ.get("HERMES_KANBAN_DB", "").strip()
    explicit_slug = _normalize_board_slug(board) if board is not None else None
    if pin and (explicit_slug is None or _is_fenced()):
        return Path(pin).expanduser()
    slug = explicit_slug if explicit_slug is not None else get_current_board()
    if slug == DEFAULT_BOARD:
        return kanban_home() / "kanban.db"
    return board_dir(slug) / "kanban.db"


def board_exists(board: Optional[str] = None) -> bool:
    """Return True when the requested board exists on disk (``default`` always exists)."""
    try:
        slug = _normalize_board_slug(board) if board is not None else get_current_board()
    except ValueError:
        return False
    if slug == DEFAULT_BOARD:
        return True
    d = board_dir(slug)
    return (d / "board.json").is_file() and (d / "kanban.db").is_file()


def create_board(board: str, *, title: Optional[str] = None) -> Path:
    """Create a named board directory, ``board.json``, and initialized ``kanban.db``."""
    slug = _normalize_board_slug(board)
    if slug == DEFAULT_BOARD:
        db_path = kanban_home() / "kanban.db"
    else:
        d = board_dir(slug)
        d.mkdir(parents=True, exist_ok=True)
        meta = d / "board.json"
        if not meta.exists():
            meta.write_text(
                json.dumps({"slug": slug, "title": title or slug, "created_at": int(time.time())}, indent=2),
                encoding="utf-8",
            )
        db_path = d / "kanban.db"
    conn = connect(db_path=db_path)
    conn.close()
    return db_path


def _schema_present(conn: sqlite3.Connection) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='tasks'"
    ).fetchone()
    return row is not None


def connect(db_path: Optional[Path] = None, *, board: Optional[str] = None) -> sqlite3.Connection:
    """Open and initialize a Kanban SQLite connection in WAL mode."""
    path = Path(db_path) if db_path is not None else kanban_db_path(board=board)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), isolation_level=None, timeout=30.0)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA busy_timeout=30000")
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        if not _schema_present(conn):
            conn.executescript(SCHEMA_SQL)
    except BaseException:
        with contextlib.suppress(Exception):
            conn.close()
        raise
    return conn


@contextlib.contextmanager
def write_txn(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    """Immediate write transaction boundary with automatic rollback on error."""
    if getattr(conn, "in_transaction", False):
        yield conn
        return
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield conn
    except BaseException:
        with contextlib.suppress(sqlite3.OperationalError):
            conn.execute("ROLLBACK")
        raise
    else:
        conn.execute("COMMIT")


def bound_db_path(conn: sqlite3.Connection) -> Path:
    """Return the resolved main DB file backing *conn* via ``PRAGMA database_list``."""
    rows = conn.execute("PRAGMA database_list").fetchall()
    for row in rows:
        name, file_path = row[1], row[2]
        if name == "main":
            if not isinstance(file_path, str) or not file_path.strip():
                raise ValueError("board connection has no on-disk database; refusing in-memory board")
            return Path(file_path).expanduser().resolve()
    raise ValueError("board connection exposes no main database")


def dedicated_db_path(board: str = DEDICATED_BOARD) -> Path:
    """Resolve the dedicated board path, ignoring ``HERMES_KANBAN_DB`` env redirects."""
    slug = _normalize_board_slug(board)
    if slug != DEDICATED_BOARD:
        raise ValueError(f"dedicated board must be {DEDICATED_BOARD!r}, not {board!r}")
    saved = os.environ.pop("HERMES_KANBAN_DB", None)
    try:
        return kanban_db_path(board=slug).expanduser().resolve()
    finally:
        if saved is not None:
            os.environ["HERMES_KANBAN_DB"] = saved


def check_bound(conn: sqlite3.Connection, board: str = DEDICATED_BOARD) -> Path:
    """Verify *conn* is actually bound to the dedicated board's database file."""
    expected = dedicated_db_path(board)
    actual = bound_db_path(conn)
    if actual != expected:
        raise ValueError(
            f"connection is not bound to the dedicated board {board!r}: "
            f"opened {str(actual)!r}, expected {str(expected)!r}"
        )
    return actual


def get_task(conn: sqlite3.Connection, task_id: str) -> Optional[Task]:
    row = conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
    return Task.from_row(row) if row is not None else None


def create_task(
    conn: sqlite3.Connection,
    *,
    title: str,
    body: Optional[str] = None,
    assignee: Optional[str] = None,
    workspace_kind: str = "scratch",
    workspace_path: Optional[str] = None,
    idempotency_key: Optional[str] = None,
    initial_status: str = "ready",
    priority: int = 0,
    created_by: Optional[str] = None,
) -> str:
    """Create a task idempotently (reusing existing id when *idempotency_key* matches)."""
    with write_txn(conn):
        if idempotency_key:
            existing = conn.execute(
                "SELECT id FROM tasks WHERE idempotency_key = ?",
                (idempotency_key,),
            ).fetchone()
            if existing is not None:
                return str(existing["id"])
        task_id = f"t_{secrets.token_hex(6)}"
        now = int(time.time())
        db_status = "blocked" if initial_status == "blocked" else "ready"
        conn.execute(
            """
            INSERT INTO tasks (
                id, title, body, assignee, status, priority, created_by,
                created_at, workspace_kind, workspace_path, idempotency_key
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                task_id,
                title,
                body,
                assignee,
                db_status,
                int(priority),
                created_by,
                now,
                workspace_kind,
                workspace_path,
                idempotency_key,
            ),
        )
        return task_id


def _reachable(conn: sqlite3.Connection, start_id: str, target_id: str) -> bool:
    seen = {start_id}
    stack = [start_id]
    while stack:
        cur = stack.pop()
        rows = conn.execute("SELECT child_id FROM task_links WHERE parent_id = ?", (cur,)).fetchall()
        for row in rows:
            nxt = str(row["child_id"])
            if nxt == target_id:
                return True
            if nxt not in seen:
                seen.add(nxt)
                stack.append(nxt)
    return False


def link_tasks(conn: sqlite3.Connection, parent_id: str, child_id: str) -> None:
    """Add a parent->child dependency edge, refusing cycles and gating ready children."""
    if parent_id == child_id:
        raise ValueError("cannot link a task to itself")
    if _reachable(conn, child_id, parent_id):
        raise ValueError(f"linking {parent_id} -> {child_id} would create a dependency cycle")
    with write_txn(conn):
        conn.execute(
            "INSERT OR IGNORE INTO task_links (parent_id, child_id) VALUES (?, ?)",
            (parent_id, child_id),
        )
        parent = conn.execute("SELECT status FROM tasks WHERE id = ?", (parent_id,)).fetchone()
        child = conn.execute("SELECT status FROM tasks WHERE id = ?", (child_id,)).fetchone()
        if parent is not None and child is not None:
            if parent["status"] not in TERMINAL_STATUSES and child["status"] == "ready":
                conn.execute("UPDATE tasks SET status = 'todo' WHERE id = ?", (child_id,))


def complete_task(conn: sqlite3.Connection, task_id: str, *, summary: Optional[str] = None) -> None:
    """Mark *task_id* as done."""
    with write_txn(conn):
        conn.execute(
            "UPDATE tasks SET status = 'done', completed_at = ?, result = COALESCE(?, result) WHERE id = ?",
            (int(time.time()), summary, task_id),
        )


def recompute_ready(conn: sqlite3.Connection) -> int:
    """Promote ``todo`` tasks whose parents are all terminal to ``ready``."""
    with write_txn(conn):
        rows = conn.execute("SELECT id FROM tasks WHERE status = 'todo'").fetchall()
        promoted = 0
        for row in rows:
            tid = str(row["id"])
            parents = conn.execute(
                """
                SELECT t.status
                FROM task_links l
                JOIN tasks t ON t.id = l.parent_id
                WHERE l.child_id = ?
                """,
                (tid,),
            ).fetchall()
            if not parents:
                continue
            if all(p["status"] in TERMINAL_STATUSES for p in parents):
                conn.execute("UPDATE tasks SET status = 'ready' WHERE id = ?", (tid,))
                promoted += 1
        return promoted
