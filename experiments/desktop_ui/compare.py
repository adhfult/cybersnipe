"""Interleave fresh Tk and Qt launches. Emit summaries and individual measurements."""
import argparse
import json
import math
from pathlib import Path
import platform
from statistics import median
import subprocess
import sys
from time import perf_counter_ns


def launch(toolkit):
    cmd = [sys.executable, str(Path(__file__).with_name("preview.py")), toolkit, "--measure-start-ns"]
    output = subprocess.check_output([*cmd, str(perf_counter_ns())], timeout=30)
    return json.loads(output)


def stats(samples):
    return {"median": median(samples), "p95": sorted(samples)[math.ceil(0.95 * len(samples)) - 1]}


def compare(runs):
    results = {"tk": [], "qt": []}
    for i in range(runs + 1):
        for toolkit in (results if i % 2 else reversed(results)):
            sample = launch(toolkit)
            if i:
                results[toolkit].append(sample)
    summary = {}
    for name, samples in results.items():
        summary[name] = {
            "version": samples[0]["version"],
            "startup_ms": stats([s["startup_ms"] for s in samples]),
            "switch_ms": stats([t for s in samples for t in s["switch_ms"]]),
        }
        if "peak_mib" in samples[0]:
            summary[name]["peak_mib"] = stats([s["peak_mib"] for s in samples])
    return {"python": platform.python_version(), "system": platform.system(),
            "arch": platform.machine(), "summary": summary, "samples": results}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=int, default=20, help="measured launches per toolkit")
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("--runs must be positive")
    print(json.dumps(compare(args.runs), indent=2))
