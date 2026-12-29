"""Bind new decisions to reviewed content. Retire unbound legacy decisions."""
import sqlite3

from ..schema import MATERIAL_SQL


def upgrade(conn: sqlite3.Connection) -> None:
    conn.execute("ALTER TABLE approvals ADD COLUMN material_hash TEXT")
    conn.execute("""UPDATE approvals SET approved=0, revoked_at=CURRENT_TIMESTAMP
        WHERE approved=1 AND consumed=0 AND revoked_at IS NULL AND expired_at IS NULL""")
    conn.execute(MATERIAL_SQL)
