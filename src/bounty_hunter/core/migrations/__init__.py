"""Ordered transactional migrations for the core database only."""

import sqlite3

from . import v001, v002, v003, v004
from .v001 import CORE_SCHEMA_SQL

from ..schema import SCHEMA_VERSION, TABLES, StoreBindingError, inspect_schema


def migrate(conn: sqlite3.Connection, schema: str = CORE_SCHEMA_SQL) -> None:
    """Recheck the version after obtaining the lock in case another opener upgraded."""
    if inspect_schema(conn, allow_empty=True) == SCHEMA_VERSION:
        return
    conn.execute("BEGIN IMMEDIATE")
    try:
        version = inspect_schema(conn, allow_empty=True)
        if version < 1:
            v001.upgrade(conn, schema)
            conn.execute("PRAGMA user_version = 1")
        if version < 2:
            v002.upgrade(conn)
            conn.execute("PRAGMA user_version = 2")
        if version < 3:
            v003.upgrade(conn)
            conn.execute("PRAGMA user_version = 3")
        if version < 4:
            v004.upgrade(conn)
            conn.execute("PRAGMA user_version = 4")
        inspect_schema(conn)
        if conn.execute("PRAGMA foreign_key_check").fetchone():
            raise StoreBindingError("foreign key violation during migration")
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
