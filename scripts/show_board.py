"""Print the bug-bounty board from the correct per-board database."""
import os
import sqlite3
from pathlib import Path

DB = str(Path(os.environ.get('HERMES_KANBAN_HOME', str(Path.home() / '.hermes'))) / 'kanban' / 'boards' / 'bug-bounty' / 'kanban.db')
con = sqlite3.connect(DB)
con.row_factory = sqlite3.Row

rows = list(con.execute(
    "SELECT id, title, status, assignee, created_at, last_failure_error "
    "FROM tasks ORDER BY rowid DESC LIMIT 20"))

print(f"recent tasks: {len(rows)}")
for r in rows:
    d = dict(r)
    print(f"  {str(d.get('id'))[:14]:14} {str(d.get('status')):12} "
          f"{(d.get('assignee') or '-')[:14]:14} {(d.get('title') or '')[:62]}")
    err = (d.get('last_failure_error') or '')[:60]
    if err:
        print(f"       err: {err}")

print("\nby status:")
for row in con.execute("SELECT status, COUNT(*) c FROM tasks GROUP BY status ORDER BY c DESC"):
    print(f"  {row['status']}: {row['c']}")
con.close()
