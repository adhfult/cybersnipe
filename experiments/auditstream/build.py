"""Build the optional offline comparison in a fresh temporary directory."""

import argparse
import json
from pathlib import Path
import shutil
import statistics
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter

ROOT = Path(__file__).resolve().parent


def compile_local(command, directory):
    times = []
    for _ in range(3):
        start = perf_counter()
        subprocess.run(command, cwd=directory, check=True, stdout=sys.stderr, timeout=180)
        times.append(round((perf_counter() - start) * 1000, 2))
    return {"first_ms": times[0], "repeat_median_ms": statistics.median(times[1:])}


def run(out, compilers, rows, runs):
    versions = {"rust": subprocess.check_output(["rustc", "--version"], text=True).strip()}
    builds = {}
    binaries = [out / "rust"]
    subprocess.run(["rustc", "--test", "main.rs", "-o", out / "rusttest"], cwd=ROOT, check=True)
    subprocess.run([out / "rusttest"], check=True, stdout=sys.stderr)
    builds["rust"] = compile_local(
        ["rustc", "-O", "-C", "target-cpu=native", "-C", "strip=symbols", "main.rs", "-o", binaries[0]], ROOT
    )
    for compiler in compilers:
        version = subprocess.check_output([compiler, "version"], text=True).split()[1]
        if version not in {"0.0.25", "0.0.26"}:
            raise ValueError("this experiment targets Blood 0.0.25 and 0.0.26")
        label = "blood" + version.split(".")[-1]
        if label in versions:
            raise ValueError("duplicate Blood version")
        versions[label] = version
        offline = ["--offline"] if version == "0.0.26" else []
        target = out / label
        subprocess.run([compiler, "test", *offline], cwd=ROOT, check=True, stdout=sys.stderr)
        builds[label] = compile_local([compiler, "build", "--release", *offline, "-o", target], ROOT)
        binaries.append(target)
    report = json.loads(subprocess.check_output([
        sys.executable, ROOT / "compare.py", *binaries, "--rows", str(rows), "--runs", str(runs)
    ], timeout=600))
    report.update(compilers=versions, build=builds)
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--blood", action="append", help="compiler command or absolute executable path")
    parser.add_argument("--rows", type=int, default=100000)
    parser.add_argument("--runs", type=int, default=21)
    args = parser.parse_args()
    paths = [shutil.which(name) for name in args.blood or ["blood"]]
    if None in paths:
        parser.error("Blood compiler unavailable")
    with TemporaryDirectory() as tmp:
        print(json.dumps(run(Path(tmp), paths, args.rows, args.runs), indent=2))
