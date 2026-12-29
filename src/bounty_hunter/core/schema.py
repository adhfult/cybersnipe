"""Read-only core schema identification for maintenance and migrations."""

import sqlite3

SCHEMA_VERSION = 2
TABLES = {"programs", "scope_assets", "scope_diffs", "cases", "tasks", "task_edges",
          "task_events", "checklists", "approvals", "cost_ledger", "notifications_outbox"}


class StoreBindingError(RuntimeError):
    """The selected database cannot be used as a core store."""


def inspect_schema(conn: sqlite3.Connection, *, allow_empty: bool = False) -> int:
    version = conn.execute("PRAGMA user_version").fetchone()[0]
    if not 0 <= version <= SCHEMA_VERSION:
        raise StoreBindingError(f"unsupported database schema version {version}")
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if allow_empty and not tables and version == 0:
        return version
    if not TABLES.issubset(tables):
        raise StoreBindingError("unrecognized or incomplete core database")
    columns = {r[1] for r in conn.execute("PRAGMA table_info(approvals)")}
    outbox = {r[1] for r in conn.execute("PRAGMA table_info(notifications_outbox)")}
    if not {"approval_id", "approved", "consumed", "scope_hash", "approved_at"} <= columns:
        raise StoreBindingError("missing approval fields")
    if ("attempts" in outbox) != (version >= 1):
        raise StoreBindingError("outbox version mismatch")
    if version >= 2:
        trigger = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='trigger' AND name='approval_terminal' AND tbl_name='approvals'"
        ).fetchone()
        if not trigger or not {"expired_at", "revoked_at"} <= columns:
            raise StoreBindingError("missing approval safeguards")
    return version
