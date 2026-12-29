"""Read-only core schema identification for maintenance and migrations."""

import sqlite3

TERMINAL_SQL = """CREATE TRIGGER approval_terminal BEFORE UPDATE ON approvals
        WHEN OLD.consumed != 0 OR OLD.revoked_at IS NOT NULL OR OLD.expired_at IS NOT NULL
            OR NEW.approved > OLD.approved OR NEW.approval_id != OLD.approval_id
            OR NEW.case_id != OLD.case_id OR NEW.finding_id != OLD.finding_id
            OR NEW.approver != OLD.approver OR NEW.action != OLD.action
            OR NEW.scope_hash != OLD.scope_hash OR NEW.approved_at != OLD.approved_at
        BEGIN
            SELECT RAISE(ABORT, 'approval decision cannot be reused or rebound');
        END"""

MATERIAL_SQL = """CREATE TRIGGER approval_material BEFORE UPDATE OF material_hash ON approvals
        BEGIN SELECT RAISE(ABORT, 'immutable approval material'); END"""

SCHEMA_VERSION = 4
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
        _check_trigger(conn, "approval_terminal", TERMINAL_SQL)
        if not {"expired_at", "revoked_at"} <= columns:
            raise StoreBindingError("missing approval safeguards")
    if version >= 3:
        _check_trigger(conn, "approval_material", MATERIAL_SQL)
        if "material_hash" not in columns:
            raise StoreBindingError("missing material binding")
    if version >= 4:
        columns = {r[1]: r[3] for r in conn.execute("PRAGMA table_info(cost_ledger)")}
        if columns.get("case_id") != 0 or not any(
            tuple(fk[2:5]) == ("cases", "case_id", "case_id")
            for fk in conn.execute("PRAGMA foreign_key_list(cost_ledger)")
        ):
            raise StoreBindingError("invalid cost ledger binding")
    return version


def _check_trigger(conn, name, expected):
    row = conn.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name=? AND tbl_name='approvals'",
                       (name,)).fetchone()
    if not row or row[0].strip() != expected:
        raise StoreBindingError("missing or changed approval safeguard")
