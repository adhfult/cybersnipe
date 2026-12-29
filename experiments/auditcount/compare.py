"""Linux process benchmark. Pass compiled executable paths as arguments."""

import json
from pathlib import Path
import shutil
import statistics
import subprocess
import sys
import tempfile
import time


def run():
    commands = {"python": [sys.executable, "-I", str(Path(__file__).with_name("main.py"))]}
    for arg in sys.argv[1:]:
        binary = Path(arg).resolve()
        commands[binary.name] = [str(binary)]
    if len(commands) < 2:
        sys.exit("pass at least one compiled binary path")
    fixtures = [(b"", 0), (b"partial", 0), (b"x\r\n\ntrailing", 2),
                (b"x" * 65535 + b"\n\n", 2), (b"\xff\n", 1)]
    with tempfile.TemporaryDirectory() as tmp:
        sample = Path(tmp) / "synthetic"
        with sample.open("wb") as f:
            for _ in range(256):
                f.write((b'{"event":"test"}' + b" " * 47 + b"\n") * 1024)
            f.write(b"partial")
        for name, cmd in commands.items():
            for data, expected in fixtures:
                if subprocess.check_output(cmd, input=data) != f"{expected}\n".encode():
                    raise ValueError(f"fixture failed for {name}")
            stats = {"binary_bytes": Path(cmd[0]).stat().st_size if name != "python" else None}
            with sample.open("rb") as f:
                for key, stream, expected in [("empty", subprocess.DEVNULL, b"0\n"), ("file", f, b"262144\n")]:
                    elapsed = []
                    for i in range(16):
                        f.seek(0)
                        start = time.perf_counter_ns()
                        result = subprocess.check_output(cmd, stdin=stream)
                        if result != expected:
                            raise ValueError(f"count mismatch for {name}")
                        if i:
                            elapsed.append((time.perf_counter_ns() - start) / 1e6)
                    stats[key + "_median_ms"] = round(statistics.median(elapsed), 3)
                if shutil.which("time"):
                    f.seek(0)
                    mem = Path(tmp) / "rss"
                    subprocess.run(["time", "-f", "%M", "-o", str(mem), *cmd],
                                   stdin=f, stdout=subprocess.DEVNULL, check=True)
                    stats["max_rss_kib"] = int(mem.read_text())
            print(name, json.dumps(stats))


if __name__ == "__main__":
    run()
