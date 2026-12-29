"""Bounded, read-only parsing of the local checkpoint chain."""

from hashlib import sha256
import json
import os
import re
import stat

NAME = "security-checkpoints.jsonl"
LIMIT = 8 * 1024 * 1024
_HEX = re.compile("[0-9a-f]{64}")
_FIELDS = ("configuration", "decisions", "schedule")


def _encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode() + b"\n"


def _valid(entry, head, number):
    if not isinstance(entry, dict) or set(entry) != {"v", "n", "at", "previous", *_FIELDS}:
        return False
    if any(type(entry[k]) is not int for k in ("v", "n", "at")):
        return False
    return (entry["v"] == 1 and entry["n"] == number and entry["previous"] == head
            and 0 <= entry["at"] < 253402300800
            and all(isinstance(entry[k], str) and _HEX.fullmatch(entry[k]) for k in _FIELDS))


def _chain(path):
    head, last = "empty", None
    if not os.path.lexists(path):
        return head, last
    if os.name != "posix":
        raise ValueError("POSIX permissions required")
    if path.resolve() != path.absolute() or not path.is_file():
        raise ValueError("invalid checkpoint path")
    with path.open("rb") as handle:
        info = os.fstat(handle.fileno())
        if (info.st_nlink != 1 or info.st_uid != os.getuid() or info.st_mode & 0o077
                or not 0 < info.st_size <= LIMIT or not stat.S_ISREG(info.st_mode)):
            raise ValueError("invalid checkpoint file")
        size = 0
        for number, line in enumerate(iter(lambda: handle.readline(1025), b""), 1):
            size += len(line)
            if len(line) > 1024 or size > LIMIT:
                raise ValueError("invalid checkpoint size")
            try:
                entry = json.loads(line)
            except RecursionError:
                raise ValueError("invalid checkpoint") from None
            if not _valid(entry, head, number) or _encode(entry) != line:
                raise ValueError("broken checkpoint chain")
            head, last = sha256(line).hexdigest(), entry
    return head, last
