"""Count complete lines in a byte stream, ignoring a partial final line."""

import sys

print(sum(block.count(b"\n") for block in iter(lambda: sys.stdin.buffer.read(65536), b"")))
