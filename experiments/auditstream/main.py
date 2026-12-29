"""Process synthetic audit rows using bounded memory, with no raw notes in output."""

import re
import sys

ROW = re.compile(rb"([OE]),([0-9]{1,6}),(.+)\n")


def run(source, sink):
    mode = source.read(1)
    if mode not in (b"S", b"R"):
        return 2
    rows = rejected = failed = elapsed = changes = 0
    previous = None
    while line := source.readline(257):
        if not line.endswith(b"\n"):
            rejected += 1
            while line and not line.endswith(b"\n"):
                line = source.readline(65536)
            continue
        match = ROW.fullmatch(line) if len(line) <= 256 else None
        if not match:
            rejected += 1
            continue
        kind, number, note = match.groups()
        try:
            note.decode("utf-8")
        except UnicodeDecodeError:
            rejected += 1
            continue
        ms = int(number)
        if mode == b"R":
            sink.write(b'{"status":"%s","ms":%d}\n' % (kind, ms))
            continue
        rows += 1
        failed += kind == b"E"
        elapsed += ms
        changes += previous is not None and kind != previous
        previous = kind
    if mode == b"S":
        sink.write(f"{rows},{rejected},{failed},{elapsed},{changes}\n".encode())
    return 0


if __name__ == "__main__":
    sys.exit(run(sys.stdin.buffer, sys.stdout.buffer))
