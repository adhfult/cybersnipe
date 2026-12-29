"""Linux stability check for repeated status reads and SQLite backup/close cycles."""

import argparse
import gc
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import time
import tracemalloc

from bounty_hunter.core.recovery import snapshot
from bounty_hunter.core.store import Store
from bounty_hunter.maintenance import status


def sample(root):
    gc.collect()
    rss_pages = int(Path("/proc/self/statm").read_text().split()[1])
    files = [p for p in root.rglob("*") if p.is_file()]
    return {
        "fds": len(os.listdir("/proc/self/fd")),
        "rss_bytes": rss_pages * os.sysconf("SC_PAGE_SIZE"),
        "live_python_bytes": tracemalloc.get_traced_memory()[0],
        "files": len(files),
        "disk_bytes": sum(p.stat().st_size for p in files),
    }


def exercise(root):
    database = root / "state/pipeline.db"
    health = status(root)
    if not health["healthy"] or health["database"]["state"] != "current":
        raise RuntimeError("synthetic health check failed")
    with TemporaryDirectory(dir=root) as staging:
        snapshot(database, Path(staging) / "copy.db")


def run(seconds, interval=0.25):
    if not 0 < seconds <= 86400 or not 0 < interval <= 60:
        raise ValueError("duration must be 0–86400 seconds and interval 0–60, both positive")
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        Store(root / "state/pipeline.db").close()
        tracemalloc.start()
        try:
            for _ in range(5):
                exercise(root)
            initial = sample(root)
            highest = initial.copy()
            cycles = 0
            started = time.monotonic()
            cpu = time.process_time()
            deadline = started + seconds
            next_sample = started
            while True:
                exercise(root)
                cycles += 1
                now = time.monotonic()
                if now >= next_sample or now >= deadline:
                    last = sample(root)
                    for key in highest:
                        highest[key] = max(highest[key], last[key])
                    next_sample = now + min(10, seconds / 10)
                if now >= deadline:
                    break
                time.sleep(max(0, min(interval, deadline - time.monotonic())))
            return {
                "schema": 1, "cycles": cycles, "seconds": round(time.monotonic() - started, 3),
                "cpu_seconds": round(time.process_time() - cpu, 3), "interval_seconds": interval,
                "initial": initial, "max_sampled": highest, "final": last,
                "peak_python_bytes": tracemalloc.get_traced_memory()[1],
                "stable": all(last[key] == initial[key] for key in ("fds", "disk_bytes", "files")),
            }
        finally:
            tracemalloc.stop()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seconds", type=float, default=300)
    parser.add_argument("--interval", type=float, default=0.25)
    args = parser.parse_args()
    report = run(args.seconds, args.interval)
    print(json.dumps(report, indent=2))
    if not report["stable"]:
        raise SystemExit("persistent descriptor or disk change")
