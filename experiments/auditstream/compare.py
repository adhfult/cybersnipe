"""Check equivalent synthetic outputs before timing local executables on Linux."""

import argparse
import json
import math
from pathlib import Path
import platform
import random
import resource
import shutil
import statistics
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter_ns


def fixtures():
    """Each case contains the raw input, the expected summary and the expected safe rows."""
    valid = b'O,00007,private,canary\nE,3,\xc3\xa9\n'
    safe = b'{"status":"O","ms":7}\n{"status":"E","ms":3}\n'
    yield b"", b"0,0,0,0,0\n", b""
    yield valid, b"2,0,1,10,1\n", safe
    yield valid * 2, b"4,0,2,20,3\n", safe * 2
    yield b"E,1234567,x\nO,+2,x\nE,,t\nO,1,\xff\nO,2,\nO,1,p", b"0,6,0,0,0\n", b""
    yield b"O,7," + b"x"*251 + b"\nE,0," + b"y"*252 + b"\n", b"1,1,0,7,0\n", safe.splitlines(True)[0]
    yield b"x"*131070 + b"\n" + valid, b"2,1,1,10,1\n", safe
    yield b"\n"*65530 + valid, b"2,65530,1,10,1\n", safe
    yield b'E,000000,opaque\nE,999999,opaque\n', b"2,0,2,999999,0\n", (
        b'{"status":"E","ms":0}\n{"status":"E","ms":999999}\n'
    )


def generate(n):
    # Compute expectations from the generator's decisions, without parsing any input.
    rng = random.Random(117)
    rows = []
    redacted = []
    failed = total = changes = 0
    previous = None
    for i in range(n):
        if i % 10 == 0:
            rows.append(rng.choice([b"X,4,text", b"O,5,\xff", b"E,+9,private", b"invalid", b"x"*256]))
            continue
        kind = rng.choice(["O", "E"])
        ms = rng.randrange(1000000)
        note = rng.choice(["private-canary", "café,🔒", "x"*128, "中", 'a"b\\c'])
        rows.append(f"{kind},{ms:06d},{note}".encode())
        redacted.append(json.dumps({"status": kind, "ms": ms}, separators=(",", ":")).encode() + b"\n")
        failed += kind == "E"
        total += ms
        changes += previous is not None and previous != kind
        previous = kind
    accepted = len(redacted)
    summary = f"{accepted},{n-accepted},{failed},{total},{changes}\n".encode()
    return b"\n".join(rows) + b"\n", summary, b"".join(redacted)


def verify(cmd):
    for data, summary, safe in fixtures():
        for mode, expected in [(b"S", summary), (b"R", safe)]:
            if subprocess.check_output(cmd, input=mode + data, timeout=10) != expected:
                raise ValueError(f"incorrect fixture output for {cmd[0]} in {mode!r}")
    for data in (b"", b"?"):
        result = subprocess.run(cmd, input=data, capture_output=True, timeout=10)
        if result.returncode != 2 or result.stdout:
            raise ValueError(f"incorrect mode handling for {cmd[0]}")


def benchmark(commands, root, runs, rows):
    for cmd in commands.values():
        verify(cmd)
    data, summary, safe = generate(rows)
    report = {
        "schema": 1, "machine": platform.machine(), "python": platform.python_version(),
        "runs": runs, "rows": rows, "input_bytes": len(data) + 1, "jsonl_bytes": len(safe),
        "executables_bytes": {k: Path(cmd[0]).stat().st_size for k, cmd in commands.items() if k != "python"},
        "workloads": {},
    }
    for label, mode, expected in [("summary", b"S", summary), ("redaction", b"R", safe)]:
        source = root / "input"
        source.write_bytes(mode + data)
        captures = {name: root / ("output-" + str(i)) for i, name in enumerate(commands)}
        samples = {name: [] for name in commands}
        cpu = {name: [] for name in commands}
        names = list(commands)
        for i in range(runs + 1):
            # Rotate the starting implementation to distribute scheduling effects.
            order = names[i % len(names):] + names[:i % len(names)]
            for name in order:
                with source.open("rb") as stream, captures[name].open("wb") as sink:
                    before = resource.getrusage(resource.RUSAGE_CHILDREN)
                    start = perf_counter_ns()
                    code = subprocess.run(commands[name], stdin=stream, stdout=sink).returncode
                    elapsed = (perf_counter_ns() - start) / 1e6
                    after = resource.getrusage(resource.RUSAGE_CHILDREN)
                if code or captures[name].read_bytes() != expected:
                    raise ValueError(f"invalid {label} output for {name}")
                if i:
                    samples[name].append(elapsed)
                    cpu[name].append(1000 * (after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime))
        results = {}
        for name, times in samples.items():
            stats = {
                "median_ms": round(statistics.median(times), 3),
                "p95_ms": round(sorted(times)[math.ceil(runs * .95) - 1], 3),
                "cpu_median_ms": round(statistics.median(cpu[name]), 3),
            }
            if shutil.which("time"):
                mem = root / "rss"
                with source.open("rb") as stream:
                    subprocess.run(["time", "-f", "%M", "-o", str(mem), *commands[name]],
                                   stdin=stream, stdout=subprocess.DEVNULL, check=True, timeout=30)
                stats["peak_rss_kib"] = int(mem.read_text())
            results[name] = stats
        report["workloads"][label] = results
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binaries", nargs="+", type=Path)
    parser.add_argument("--runs", type=int, default=21)
    parser.add_argument("--rows", type=int, default=100000)
    args = parser.parse_args()
    if args.runs < 1 or not 1 <= args.rows <= 1000000:
        parser.error("expected positive runs and 1–1000000 rows")
    programs = {"python": [sys.executable, "-I", str(Path(__file__).with_name("main.py"))]}
    for binary in args.binaries:
        if binary.name in programs:
            parser.error("choose distinct binary names")
        programs[binary.name] = [str(binary.resolve())]
    with TemporaryDirectory() as directory:
        print(json.dumps(benchmark(programs, Path(directory), args.runs, args.rows), indent=2))
