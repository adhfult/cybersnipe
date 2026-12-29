"""Measure local console scaling and compression using only synthetic diagnostic history."""

import argparse
from contextlib import closing
from datetime import datetime, timezone
import gzip
import json
from pathlib import Path
import platform
import sqlite3
import tempfile
from time import process_time

from bounty_hunter.core import history, reports
from bounty_hunter.core.diagnostics import status
from bounty_hunter.dashboard_view import render
from tools.bench_offline import measure


def seed(root, rows):
    path = root / "state/diagnostics.sqlite3"
    now = datetime(2026, 6, 1, tzinfo=timezone.utc)
    history.record(path, status(root), now)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("DELETE FROM samples")
        db.executemany("""INSERT INTO samples
            (recorded,healthy,duration_ms,db_bytes,pending,job,outcome,cpu_ms,rss_kib)
            VALUES (?,?,?,?,?,'status','ok',?,?)""",
            ((int(now.timestamp()) - i * 60, 1, (i * 17 % 501) / 10, 1048576 + i * 8,
              i % 100, (i * 23 % 70) / 10, 17200 + i % 500) for i in range(rows)))
    return path


def run(root, rows):
    path = seed(root, rows)
    def page():
        data = reports.summary(root)
        if len(data["history"]["samples"]) != min(rows, 48):
            raise RuntimeError("history bound violated")
        render(data, data["history"])

    report = {"rows": rows, "page": measure(page, 21), "gzip": {}}
    raw = path.read_bytes()
    report["bytes"] = len(raw)
    for level in (1, 6, 9):
        start = process_time()
        compressed = gzip.compress(raw, compresslevel=level, mtime=0)
        elapsed = process_time() - start
        if gzip.decompress(compressed) != raw:
            raise RuntimeError("compression mismatch")
        report["gzip"][level] = {"bytes": len(compressed), "cpu_ms": round(1000 * elapsed, 2)}
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--enforce", action="store_true", help="apply a provisional 250 ms p95 page budget")
    args = parser.parse_args()
    result = {"python": platform.python_version(), "sqlite": sqlite3.sqlite_version, "history": []}
    for n in (1000, 100000):
        with tempfile.TemporaryDirectory() as tmp:
            result["history"].append(run(Path(tmp).resolve(), n))
    print(json.dumps(result, indent=2))
    if args.enforce and any(r["page"]["p95_ms"] > 250 for r in result["history"]):
        raise SystemExit(1)
