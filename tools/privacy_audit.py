"""Count potential privacy issues without printing file contents, names or identities."""

from collections import Counter
import json
from pathlib import Path
import re
import subprocess

from tools.export_bundle import FONT, ROOT, check_privacy


def _git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT, stderr=subprocess.DEVNULL)


def _scan(data, python=False):
    if data.startswith(b"wOF2"):
        try:
            check_privacy(FONT, data)
        except ValueError:
            return "unrecognized font"
        return None
    try:
        check_privacy("sample.py" if python else "sample.md", data)
    except ValueError as exc:
        return str(exc)
    if re.search(rb"(?im)^\s*(?:channel_id|chat_id|phone|recipient)\s*[:=]\s*['\"]?[+-]?\d{7,}", data):
        return "possible contact identifier"
    return None


def checkout():
    flags = Counter()
    count = 0
    for raw in _git("ls-files", "-co", "--exclude-standard", "-z").split(b"\0"):
        path = ROOT / raw.decode("utf-8", errors="surrogateescape")
        if not raw or not path.exists():
            continue
        count += 1
        if path.is_symlink() or not path.is_file() or path.resolve() != path:
            flags["unreviewed link or special file"] += 1
            continue
        content = path.read_bytes()
        finding = _scan(content if raw == FONT.encode() else raw + b"\n" + content,
                        path.suffix == ".py")
        if finding:
            flags[finding] += 1
    return {"files": count, "flags": flags}


def history():
    objects = _git("rev-list", "--objects", "--all", "--no-object-names")
    flags, counts = Counter(), Counter()
    with subprocess.Popen(["git", "cat-file", "--batch"], cwd=ROOT, stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as proc:
        for oid in objects.splitlines():
            proc.stdin.write(oid + b"\n")
            proc.stdin.flush()
            _, kind, size = proc.stdout.readline().split()
            data = proc.stdout.read(int(size))
            if proc.stdout.read(1) != b"\n":
                raise ValueError("incomplete Git object")
            if kind == b"commit":
                data = data.partition(b"\n\n")[2]  # Exclude author metadata.
            elif kind != b"blob":
                continue
            counts[kind.decode()] += 1
            finding = _scan(data)
            if finding:
                flags[finding] += 1
        proc.stdin.close()
        if proc.wait():
            raise ValueError("incomplete object scan")
    return {"objects": counts, "flags": flags,
            "shallow": _git("rev-parse", "--is-shallow-repository").strip() == b"true"}


if __name__ == "__main__":
    print(json.dumps({"current": checkout(), "reachable_history": history()}, indent=2))
