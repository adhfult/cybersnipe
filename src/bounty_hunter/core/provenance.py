"""Authenticate snapshot origin with a private per-workspace identity."""

import hashlib
import hmac
import json
import os
from pathlib import Path
import stat
from tempfile import TemporaryDirectory
from time import time_ns

from .. import __version__
from .checkpoint_chain import NAME, _chain

IDENTITY = "backup-identity"
SUFFIX = ".manifest.json"


def _read(path, limit):
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or path.resolve() != path or info.st_nlink != 1
            or not 0 < info.st_size <= limit or
            (os.name == "posix" and (info.st_uid != os.getuid() or info.st_mode & 0o077))):
        raise ValueError("unsafe backup metadata")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        if not os.path.samestat(info, os.fstat(stream.fileno())):
            raise ValueError("backup metadata replaced")
        return stream.read(limit + 1)


def _write(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def _identity(live, *, create=False):
    path = live.absolute().with_name(IDENTITY)
    if create and not os.path.lexists(path):
        with TemporaryDirectory(dir=path.parent) as folder:
            candidate = Path(folder) / IDENTITY
            _write(candidate, os.urandom(32))
            try:
                os.link(candidate, path)
            except FileExistsError:
                pass
    key = _read(path, 32)
    if len(key) != 32:
        raise ValueError("invalid backup identity")
    return key


def _digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def _encode(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def _workspace(key):
    return hmac.digest(key, b"CyberSnipe workspace v1", "sha256").hex()


def manifest(path):
    return path.absolute().with_name(path.name + SUFFIX)


def publish(live, candidate, destination, schema):
    head, _ = _chain(live.absolute().with_name(NAME))
    key = _identity(live, create=True)
    fields = dict(format=1, workspace=_workspace(key), created_ns=time_ns(), schema=schema,
                  version=__version__, checkpoint=head, sha256=_digest(candidate))
    fields["mac"] = hmac.digest(key, _encode(fields), "sha256").hex()
    staged = manifest(candidate)
    _write(staged, _encode(fields))
    receipt = manifest(destination)
    # Publish the DB last. A crash can leave an orphan receipt, never a
    # successful snapshot without its receipt. Do not overwrite either name.
    os.link(staged, receipt)
    try:
        os.link(candidate, destination)
    except BaseException:
        if receipt.exists() and receipt.samefile(staged):
            receipt.unlink()
        raise


def metadata_generation(live, backup):
    def fingerprint(path):
        try:
            info = path.lstat()
        except FileNotFoundError:
            return None
        return (info.st_dev, info.st_ino, info.st_mtime_ns, info.st_ctime_ns, info.st_size, info.st_mode)
    return fingerprint(live.with_name(IDENTITY)), fingerprint(manifest(backup))


def authenticate(live, backup, schema):
    """Return only a decision and timestamp. Never export the workspace identifier."""
    try:
        encoded = _read(manifest(backup), 2048)
    except FileNotFoundError:
        return "unverified_origin", None
    try:
        fields = json.loads(encoded)
    except RecursionError:
        raise ValueError("invalid backup metadata") from None
    if (not isinstance(fields, dict) or encoded != _encode(fields)
            or set(fields) != {"format", "workspace", "created_ns", "schema", "version", "checkpoint", "sha256", "mac"}
            or fields["format"] != 1 or fields["schema"] != schema or type(fields["created_ns"]) is not int
            or not isinstance(fields["mac"], str) or not fields["mac"].isascii()):
        raise ValueError("invalid backup metadata")
    try:
        key = _identity(live)
    except FileNotFoundError:
        return "unverified_origin", None
    if fields["workspace"] != _workspace(key):
        return "workspace_mismatch", None
    tag = fields.pop("mac")
    if (not hmac.compare_digest(tag, hmac.digest(key, _encode(fields), "sha256").hex())
            or fields["sha256"] != _digest(backup)):
        raise ValueError("invalid backup authentication")
    return "verified", fields["created_ns"] / 1_000_000_000
