"""Safe workspace ``.env`` parsing and loading for direct CLI use.

The desktop GUI stores secrets only in a private workspace ``.env`` file
(mode 0600). Direct CLI commands load that same file before resolving provider
credentials, while existing process environment variables always take
precedence. Systemd units continue to use ``EnvironmentFile``.

Parsing mirrors the GUI helper: comments/blank lines are ignored, an optional
leading ``export `` is stripped, keys must be valid environment names, values
are trimmed and matching single/double quotes are removed with basic escaping.
No command substitution, interpolation, or variable expansion is performed.
"""

from __future__ import annotations

import os
import re
import stat
from pathlib import Path
from typing import MutableMapping, Optional

KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
MAX_ENV_BYTES = 1024 * 1024


def _workspace_path(workspace: Path | str) -> tuple[Path, bool]:
    path = Path(os.path.abspath(str(Path(workspace).expanduser())))
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return path, False
    except OSError as exc:
        raise ValueError("unable to inspect workspace") from exc
    if stat.S_ISLNK(info.st_mode):
        raise ValueError("workspace must not be a symlink")
    if not stat.S_ISDIR(info.st_mode):
        raise ValueError("workspace must be a directory")
    return path, True


def _read_regular_bytes(path: Path, limit: int = MAX_ENV_BYTES) -> bytes:
    try:
        info = os.lstat(path)
    except OSError as exc:
        raise ValueError("unable to inspect .env") from exc
    if stat.S_ISLNK(info.st_mode):
        raise ValueError(".env must not be a symlink")
    if not stat.S_ISREG(info.st_mode):
        raise ValueError(".env must be a regular file")
    if info.st_size > limit:
        raise ValueError(".env is too large")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
    )
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise ValueError("unable to read .env") from exc
    try:
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode) or not os.path.samestat(info, opened):
            raise ValueError("file changed while opening")
        with os.fdopen(fd, "rb") as stream:
            fd = None
            data = stream.read(limit + 1)
    except OSError as exc:
        raise ValueError("unable to read .env") from exc
    finally:
        if fd is not None:
            os.close(fd)
    if len(data) > limit:
        raise ValueError(".env is too large")
    return data


def parse_env_file(text: str) -> dict[str, str]:
    """Parse ``.env`` text into a mapping without executing or expanding values."""
    if not isinstance(text, str):
        raise ValueError(".env text must be a string")
    result: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].lstrip()
        if "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        if not KEY_RE.fullmatch(key):
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            quote = value[0]
            inner = value[1:-1]
            if quote == '"':
                inner = inner.replace('\\"', '"').replace("\\\\", "\\")
            else:
                inner = inner.replace("\\'", "'")
            value = inner
        result[key] = value
    return result


# Backwards-compatible alias matching the GUI helper name.
_parse_env_text = parse_env_file


def read_workspace_env(workspace: Path | str) -> dict[str, str]:
    """Read and parse ``<workspace>/.env`` fail-closed.

    Returns an empty mapping when the workspace or ``.env`` does not exist.
    Raises ``ValueError`` for symlinks, non-regular files, oversized files,
    invalid UTF-8, or an invalid workspace path.
    """
    root, exists = _workspace_path(workspace)
    if not exists:
        return {}
    path = root / ".env"
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return {}
    except OSError as exc:
        raise ValueError("unable to inspect .env") from exc
    if stat.S_ISLNK(info.st_mode):
        raise ValueError(".env must not be a symlink")
    if not stat.S_ISREG(info.st_mode):
        raise ValueError(".env must be a regular file")
    raw = _read_regular_bytes(path, MAX_ENV_BYTES)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("invalid .env encoding") from None
    return parse_env_file(text)


# Alias matching the GUI helper name.
read_env_keys = read_workspace_env


def load_workspace_env(
    workspace: Path | str,
    *,
    environ: Optional[MutableMapping[str, str]] = None,
) -> dict[str, str]:
    """Load workspace ``.env`` into *environ* without overriding existing keys.

    Returns the mapping of keys that were actually added to the environment.
    Existing environment variables always take precedence, including variables
    explicitly set to an empty string.
    """
    values = read_workspace_env(workspace)
    target = os.environ if environ is None else environ
    loaded: dict[str, str] = {}
    for key, value in values.items():
        if key in target:
            continue
        target[key] = value
        loaded[key] = value
    return loaded
