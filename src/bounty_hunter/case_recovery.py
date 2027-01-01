"""Checksummed, portable observation projects. No workspace state or decisions."""

from hashlib import sha256
import os
from pathlib import Path

from .case_projects import MAX_BYTES, decode_entries, project_text
from .local_cases import private_write


DIGEST_BYTES = 65  # 64 lowercase SHA-256 hex digits and one LF


def encode(entries):
    data = project_text(entries).encode("utf-8")
    return data, (sha256(data).hexdigest() + "\n").encode("ascii")


def checked_entries(data, checksum):
    if len(data) > MAX_BYTES or checksum != (sha256(data).hexdigest() + "\n").encode("ascii"):
        raise ValueError("Checksum mismatch. Keep both files and locate a trusted copy.")
    try:
        return decode_entries(data.decode("utf-8"), project_only=True)
    except UnicodeDecodeError:
        raise ValueError("The project is not UTF-8 text.") from None


def sidecar(path):
    return path.with_name(path.name + ".sha256")


def write_backup(path: Path, entries):
    """Never replace either file. Publish the case data last, after its digest."""
    data, checksum = encode(entries)
    digest = sidecar(path)
    if os.path.lexists(path) or os.path.lexists(digest):
        raise FileExistsError("Choose a new name for both files.")
    private_write(digest, checksum.decode("ascii"))
    created = digest.lstat()
    try:
        private_write(path, data.decode("utf-8"))
    except OSError:
        # A competing writer may have replaced the sidecar since we published it.
        try:
            current = digest.lstat()
            if (os.path.samestat(created, current) and current.st_nlink == 1
                    and current.st_ctime_ns == created.st_ctime_ns
                    and current.st_mtime_ns == created.st_mtime_ns and current.st_size == created.st_size):
                digest.unlink()
        except OSError:
            pass
        raise
    return checksum.decode("ascii").strip()
