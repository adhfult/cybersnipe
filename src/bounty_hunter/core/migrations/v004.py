"""Record usage without a case while keeping named costs bound to real cases."""

import sqlite3
from datetime import datetime

from ..models import utc_cost_time
from ..schema import StoreBindingError


def upgrade(conn: sqlite3.Connection) -> None:
    # Rebuilding a table would silently drop custom triggers or cascade into
    # third-party tables. Refuse those layouts before changing anything.
    if conn.execute("""
        SELECT 1 FROM sqlite_schema WHERE tbl_name='cost_ledger'
        AND (type='trigger' OR (type='index' AND sql IS NOT NULL AND name!='idx_cost_case_created'))
    """).fetchone() or conn.execute("""
        SELECT 1 FROM sqlite_schema AS s, pragma_foreign_key_list(s.name) AS fk
        WHERE s.type='table' AND fk."table"='cost_ledger' COLLATE NOCASE
    """).fetchone():
        raise StoreBindingError("custom cost ledger dependencies require manual review")

    conn.execute("""CREATE TABLE new_cost_ledger (
        entry_id TEXT PRIMARY KEY,
        case_id TEXT REFERENCES cases(case_id) ON DELETE CASCADE,
        task_id TEXT NOT NULL,
        role TEXT NOT NULL,
        provider TEXT NOT NULL,
        model TEXT NOT NULL,
        family TEXT NOT NULL,
        input_tokens INTEGER NOT NULL DEFAULT 0,
        output_tokens INTEGER NOT NULL DEFAULT 0,
        cached_tokens INTEGER NOT NULL DEFAULT 0,
        cost_usd REAL NOT NULL DEFAULT 0.0,
        latency_ms REAL NOT NULL DEFAULT 0.0,
        created_at TEXT NOT NULL
    )""")
    columns = [row[1] for row in conn.execute("PRAGMA table_xinfo(new_cost_ledger)")]
    if [row[1] for row in conn.execute("PRAGMA table_xinfo(cost_ledger)")] != columns:
        raise StoreBindingError("unexpected cost ledger layout")
    rows = conn.execute("SELECT * FROM cost_ledger")
    conn.executemany(
        "INSERT INTO new_cost_ledger VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        ((*row[:-1], utc_cost_time(datetime.fromisoformat(row[-1])).isoformat()) for row in rows),
    )
    conn.execute("DROP TABLE cost_ledger")
    conn.execute("ALTER TABLE new_cost_ledger RENAME TO cost_ledger")
    conn.execute("CREATE INDEX idx_cost_case_created ON cost_ledger(case_id, created_at)")
    conn.execute("CREATE INDEX idx_cost_created ON cost_ledger(created_at)")
