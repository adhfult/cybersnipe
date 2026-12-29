"""Keep revocation and observed expiry terminal, even after a clock rollback."""

import sqlite3


def upgrade(conn: sqlite3.Connection) -> None:
    conn.execute("ALTER TABLE approvals ADD COLUMN revoked_at TEXT")
    conn.execute("ALTER TABLE approvals ADD COLUMN expired_at TEXT")
    conn.execute("""
        CREATE TRIGGER approval_terminal BEFORE UPDATE ON approvals
        WHEN OLD.consumed != 0 OR OLD.revoked_at IS NOT NULL OR OLD.expired_at IS NOT NULL
            OR NEW.approved > OLD.approved OR NEW.approval_id != OLD.approval_id
            OR NEW.case_id != OLD.case_id OR NEW.finding_id != OLD.finding_id
            OR NEW.approver != OLD.approver OR NEW.action != OLD.action
            OR NEW.scope_hash != OLD.scope_hash OR NEW.approved_at != OLD.approved_at
        BEGIN
            SELECT RAISE(ABORT, 'approval decision cannot be reused or rebound');
        END
    """)
