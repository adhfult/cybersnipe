"""Keep revocation and observed expiry terminal, even after a clock rollback."""

import sqlite3

from ..schema import TERMINAL_SQL


def upgrade(conn: sqlite3.Connection) -> None:
    conn.execute("ALTER TABLE approvals ADD COLUMN revoked_at TEXT")
    conn.execute("ALTER TABLE approvals ADD COLUMN expired_at TEXT")
    conn.execute(TERMINAL_SQL)
