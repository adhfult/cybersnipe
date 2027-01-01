"""Fail-closed Telegram operator steering and notification bridge.

This module is intentionally direct/stdlib-only: it talks to the Telegram Bot
API with ``urllib.request`` and never requires third-party packages.  Inbound
operator messages are untrusted **data/steering** only.  They are authenticated
by exact private owner chat id, queued into the durable :class:`OperatorInbox`,
and never relax a gate, submit a report, or grant authorization.  The
``/resolve`` command records an operator audit decision only.

Outbound messages always pass through strict redaction before they are sent.
The bot token is never included in repr/str, exceptions, state records, or
replies.  State lives under ``<workspace>/state/operator/telegram_state.json``
with private permissions, atomic replacement, path containment, and symlink
rejection.
"""

from __future__ import annotations

import errno
import json
import math
import os
import re
import stat
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Optional, Sequence

from bounty_hunter.autonomy.operator_inbox import (
    OperatorInbox,
    OperatorInboxError,
    ParkedItem,
)
from bounty_hunter.core.redaction import Redactor

DEFAULT_API_BASE = "https://api.telegram.org"
DEFAULT_ALLOWED_UPDATES = ("message",)
DEFAULT_TIMEOUT = 10.0

DEFAULT_ENV_PREFIX = "CYBERSNIPE_TELEGRAM_"
BOT_TOKEN_ENV = "BOT_TOKEN"
OWNER_CHAT_IDS_ENV = "OWNER_CHAT_IDS"
OWNER_CHAT_ID_ENV = "OWNER_CHAT_ID"
API_BASE_ENV = "API_BASE"

MAX_MESSAGE_CHARS = 4096
MAX_NOTIFY_CHARS = MAX_MESSAGE_CHARS * 4
MAX_NOTIFY_ITEMS = 20
MAX_RESPONSE_BYTES = 512 * 1024
MAX_STATE_BYTES = 256 * 1024
MAX_LONG_POLL_TIMEOUT = 30.0
MAX_ERROR_CHARS = 300

_CHAT_ID_RE = re.compile(r"^-?\d{1,20}$")
_METHOD_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,63}$")
_UPDATE_TYPE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,63}$")
_SAFE_ID_RE = re.compile(r"(?:item|steer)_[0-9a-f]{32}")
_SAFE_COMMAND_RE = re.compile(
    r"(?<![\w/])(?:/(?:steer|inbox|resolve|help))(?![A-Za-z0-9_@/-])"
)
_FALLBACK_EXAMPLE_HOST_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_.-])"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"example(?![A-Za-z0-9_-])"
)

_REDACTED = "[REDACTED]"
_RESOLVE_DECISIONS = frozenset({"approve", "deny", "ack"})
_STATE_FIELDS = frozenset(
    {"schema", "offset", "last_update_id", "updated_at", "chats"}
)
_CHAT_STATE_FIELDS = frozenset({"last_update_id", "updated_at"})
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


class TelegramConfigError(ValueError):
    """Safe configuration error; never contains the bot token."""


class TelegramClientError(RuntimeError):
    """Safe Telegram API/transport error; never contains the bot token."""


class TelegramStateError(RuntimeError):
    """Safe durable-state error; never contains the bot token."""


def _utc_now() -> str:
    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


def _scrub_token(text: Any, token: str) -> str:
    value = str(text)
    if not token:
        return value
    variants = {token}
    try:
        encoded = urllib.parse.quote(token, safe="")
    except Exception:
        encoded = token
    if encoded:
        variants.add(encoded)
    for variant in sorted(variants, key=len, reverse=True):
        if variant:
            value = value.replace(variant, _REDACTED)
    return value


def _safe_error_text(text: Any, token: str) -> str:
    raw = _scrub_token(text, token)
    raw = "".join(
        ch if (ch in ("\t",) or (ord(ch) >= 32 and ord(ch) != 127)) else " "
        for ch in raw
    )
    raw = re.sub(r"\s+", " ", raw).strip()
    if len(raw) > MAX_ERROR_CHARS:
        raw = raw[:MAX_ERROR_CHARS].rstrip()
    return raw or "telegram error"


def _validate_chat_id(value: Any) -> str:
    if isinstance(value, bool):
        raise TelegramConfigError("telegram owner chat id is invalid")
    if isinstance(value, int):
        value = str(value)
    if not isinstance(value, str):
        raise TelegramConfigError("telegram owner chat id is invalid")
    candidate = value.strip()
    if not _CHAT_ID_RE.fullmatch(candidate):
        raise TelegramConfigError("telegram owner chat id is invalid")
    return candidate


def _validate_api_base(raw: Any) -> str:
    if not isinstance(raw, str):
        raise TelegramConfigError("telegram api_base is invalid")
    candidate = raw.strip()
    if not candidate:
        raise TelegramConfigError("telegram api_base is invalid")
    if any(ord(ch) <= 32 or ord(ch) == 127 for ch in candidate):
        raise TelegramConfigError("telegram api_base is invalid")
    try:
        parts = urllib.parse.urlsplit(candidate)
        port = parts.port
    except ValueError:
        raise TelegramConfigError("telegram api_base is invalid") from None
    scheme = (parts.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise TelegramConfigError(
            "telegram api_base must be https://api.telegram.org or a loopback origin"
        )
    if parts.username is not None or parts.password is not None:
        raise TelegramConfigError(
            "telegram api_base must be https://api.telegram.org or a loopback origin"
        )
    if parts.query or parts.fragment:
        raise TelegramConfigError(
            "telegram api_base must be https://api.telegram.org or a loopback origin"
        )
    if parts.path not in ("", "/"):
        raise TelegramConfigError(
            "telegram api_base must be https://api.telegram.org or a loopback origin"
        )
    host = (parts.hostname or "").lower()
    if not host:
        raise TelegramConfigError(
            "telegram api_base must be https://api.telegram.org or a loopback origin"
        )
    if host == "api.telegram.org":
        if scheme != "https" or (port is not None and port != 443):
            raise TelegramConfigError(
                "telegram api_base must be https://api.telegram.org or a loopback origin"
            )
        return DEFAULT_API_BASE
    if host in _LOOPBACK_HOSTS:
        if port is not None and not (1 <= port <= 65535):
            raise TelegramConfigError("telegram api_base port is invalid")
        host_part = f"[{host}]" if ":" in host else host
        netloc = f"{host_part}:{port}" if port is not None else host_part
        return f"{scheme}://{netloc}"
    raise TelegramConfigError(
        "telegram api_base must be https://api.telegram.org or a loopback origin"
    )


@dataclass(frozen=True)
class TelegramConfig:
    """Validated Telegram configuration with a masked token representation."""

    bot_token: str
    owner_chat_ids: tuple[str, ...]
    api_base: str = DEFAULT_API_BASE
    timeout: float = DEFAULT_TIMEOUT
    allowed_updates: tuple[str, ...] = DEFAULT_ALLOWED_UPDATES

    def __post_init__(self) -> None:
        token = self.bot_token
        if not isinstance(token, str) or not token:
            raise TelegramConfigError("telegram bot token is required")
        if any(
            ch.isspace() or ord(ch) < 32 or ord(ch) == 127 or ch in "/?#"
            for ch in token
        ):
            raise TelegramConfigError("telegram bot token is invalid")

        raw_owners = self.owner_chat_ids
        if isinstance(raw_owners, str) or not isinstance(raw_owners, (tuple, list)):
            raise TelegramConfigError("telegram owner chat ids must be a sequence")
        owners: list[str] = []
        seen: set[str] = set()
        for entry in raw_owners:
            owner = _validate_chat_id(entry)
            if owner not in seen:
                seen.add(owner)
                owners.append(owner)
        if not owners:
            raise TelegramConfigError("at least one telegram owner chat id is required")

        base = _validate_api_base(self.api_base)

        timeout_raw = self.timeout
        if isinstance(timeout_raw, bool) or not isinstance(timeout_raw, (int, float)):
            raise TelegramConfigError("telegram timeout must be a positive number")
        timeout = float(timeout_raw)
        if not math.isfinite(timeout) or timeout <= 0:
            raise TelegramConfigError("telegram timeout must be a positive number")

        raw_updates = self.allowed_updates
        if isinstance(raw_updates, str) or not isinstance(
            raw_updates, (tuple, list)
        ):
            raise TelegramConfigError("telegram allowed_updates must be a sequence")
        updates: list[str] = []
        for entry in raw_updates:
            if not isinstance(entry, str) or not _UPDATE_TYPE_RE.fullmatch(entry):
                raise TelegramConfigError("telegram allowed_updates is invalid")
            if entry not in updates:
                updates.append(entry)
        if not updates:
            raise TelegramConfigError("telegram allowed_updates must be non-empty")

        object.__setattr__(self, "owner_chat_ids", tuple(owners))
        object.__setattr__(self, "api_base", base)
        object.__setattr__(self, "timeout", timeout)
        object.__setattr__(self, "allowed_updates", tuple(updates))

    def __repr__(self) -> str:
        return (
            "TelegramConfig("
            f"bot_token={_REDACTED!r}, "
            f"owner_chat_ids={self.owner_chat_ids!r}, "
            f"api_base={self.api_base!r}, "
            f"timeout={self.timeout!r}, "
            f"allowed_updates={self.allowed_updates!r})"
        )

    def __str__(self) -> str:
        return self.__repr__()

    @classmethod
    def from_env(
        cls,
        env: Optional[Mapping[str, str]] = None,
        *,
        prefix: str = DEFAULT_ENV_PREFIX,
    ) -> "TelegramConfig":
        if not isinstance(prefix, str) or not prefix:
            raise TelegramConfigError("telegram env prefix is invalid")
        source: Mapping[str, Any] = os.environ if env is None else env

        def read(name: str) -> Optional[str]:
            value = source.get(prefix + name)
            return value if isinstance(value, str) else None

        token = read(BOT_TOKEN_ENV)
        if token is None or not token.strip():
            raise TelegramConfigError("telegram bot token is required")

        owners: list[str] = []
        multi = read(OWNER_CHAT_IDS_ENV)
        if multi is not None and multi.strip():
            owners.extend(part.strip() for part in multi.split(",") if part.strip())
        single = read(OWNER_CHAT_ID_ENV)
        if single is not None and single.strip():
            owners.extend(part.strip() for part in single.split(",") if part.strip())
        if not owners:
            raise TelegramConfigError(
                "at least one telegram owner chat id is required"
            )

        api_base = read(API_BASE_ENV)
        if api_base is None or not api_base.strip():
            api_base = DEFAULT_API_BASE
        return cls(
            bot_token=token,
            owner_chat_ids=tuple(owners),
            api_base=api_base,
        )


def _default_state() -> dict[str, Any]:
    return {
        "schema": 1,
        "offset": 0,
        "last_update_id": 0,
        "updated_at": "",
        "chats": {},
    }


def _is_nonneg_int(value: Any) -> bool:
    return (
        isinstance(value, int)
        and not isinstance(value, bool)
        and value >= 0
    )


def _normalize_state(data: Any) -> dict[str, Any]:
    if not isinstance(data, Mapping):
        raise TelegramStateError("telegram state is invalid")
    if set(data) - _STATE_FIELDS:
        raise TelegramStateError("telegram state is invalid")
    schema = data.get("schema", 1)
    if isinstance(schema, bool) or not isinstance(schema, int) or schema != 1:
        raise TelegramStateError("telegram state schema is unsupported")
    offset = data.get("offset", 0)
    if not _is_nonneg_int(offset):
        raise TelegramStateError("telegram state offset is invalid")
    last_update_id = data.get("last_update_id", offset)
    if not _is_nonneg_int(last_update_id):
        raise TelegramStateError("telegram state last_update_id is invalid")
    if last_update_id != offset:
        raise TelegramStateError("telegram state offset is inconsistent")
    updated_at = data.get("updated_at", "")
    if not isinstance(updated_at, str):
        raise TelegramStateError("telegram state updated_at is invalid")
    raw_chats = data.get("chats", {})
    if not isinstance(raw_chats, Mapping):
        raise TelegramStateError("telegram state chats is invalid")
    chats: dict[str, dict[str, Any]] = {}
    for key, value in raw_chats.items():
        if not isinstance(key, str) or not _CHAT_ID_RE.fullmatch(key):
            raise TelegramStateError("telegram state chats is invalid")
        if not isinstance(value, Mapping) or set(value) - _CHAT_STATE_FIELDS:
            raise TelegramStateError("telegram state chats is invalid")
        chat_offset = value.get("last_update_id", 0)
        if not _is_nonneg_int(chat_offset):
            raise TelegramStateError("telegram state chats is invalid")
        chat_updated = value.get("updated_at", "")
        if not isinstance(chat_updated, str):
            raise TelegramStateError("telegram state chats is invalid")
        chats[key] = {
            "last_update_id": chat_offset,
            "updated_at": chat_updated,
        }
    return {
        "schema": 1,
        "offset": offset,
        "last_update_id": last_update_id,
        "updated_at": updated_at,
        "chats": chats,
    }


class _TelegramStateStore:
    """Private atomic JSON state store under ``state/operator``."""

    def __init__(self, workspace: Path | str) -> None:
        self.workspace = Path(workspace).expanduser().resolve()
        self.root = self.workspace / "state" / "operator"
        self.state_path = self.root / "telegram_state.json"

    def _check_dirs(self, *, create: bool) -> bool:
        if not os.path.lexists(self.workspace):
            if not create:
                return False
            try:
                self.workspace.mkdir(parents=True, mode=0o700)
            except OSError:
                raise TelegramStateError("unable to create telegram state") from None
        try:
            st = os.lstat(self.workspace)
        except OSError:
            raise TelegramStateError("unable to inspect telegram state") from None
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise TelegramStateError("invalid telegram workspace")
        current = self.workspace
        for part in ("state", "operator"):
            current = current / part
            try:
                info = os.lstat(current)
            except FileNotFoundError:
                if not create:
                    return False
                try:
                    os.mkdir(current, 0o700)
                except FileExistsError:
                    pass
                except OSError:
                    raise TelegramStateError(
                        "unable to create telegram state"
                    ) from None
                try:
                    info = os.lstat(current)
                except OSError:
                    raise TelegramStateError(
                        "unable to inspect telegram state"
                    ) from None
            except OSError:
                raise TelegramStateError("unable to inspect telegram state") from None
            if stat.S_ISLNK(info.st_mode):
                raise TelegramStateError("refusing symlink telegram state directory")
            if not stat.S_ISDIR(info.st_mode):
                raise TelegramStateError("invalid telegram state directory")
            try:
                os.chmod(current, 0o700)
            except OSError:
                pass
        return True

    @staticmethod
    def _fsync_dir(directory: Path) -> None:
        try:
            flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
            fd = os.open(str(directory), flags)
        except OSError:
            return
        try:
            os.fsync(fd)
        except OSError:
            pass
        finally:
            os.close(fd)

    def load(self) -> dict[str, Any]:
        if not self._check_dirs(create=False):
            return _default_state()
        if not os.path.lexists(self.state_path):
            return _default_state()
        try:
            info = os.lstat(self.state_path)
        except OSError:
            raise TelegramStateError("unable to inspect telegram state") from None
        if stat.S_ISLNK(info.st_mode):
            raise TelegramStateError("refusing symlink telegram state file")
        if not stat.S_ISREG(info.st_mode):
            raise TelegramStateError("refusing non-regular telegram state file")
        flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_BINARY", 0)
        )
        try:
            fd = os.open(str(self.state_path), flags)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise TelegramStateError("refusing symlink telegram state file") from None
            raise TelegramStateError("unable to read telegram state") from None
        try:
            opened = os.fstat(fd)
            if not stat.S_ISREG(opened.st_mode):
                raise TelegramStateError("refusing non-regular telegram state file")
            if opened.st_size > MAX_STATE_BYTES:
                raise TelegramStateError("telegram state exceeds size limit")
            try:
                if stat.S_IMODE(opened.st_mode) != 0o600:
                    os.fchmod(fd, 0o600)
            except OSError:
                pass
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_STATE_BYTES:
                    raise TelegramStateError("telegram state exceeds size limit")
                chunks.append(chunk)
        except TelegramStateError:
            raise
        except OSError:
            raise TelegramStateError("unable to read telegram state") from None
        finally:
            os.close(fd)
        try:
            decoded = b"".join(chunks).decode("utf-8")
            data = json.loads(decoded)
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise TelegramStateError("telegram state is corrupt") from None
        return _normalize_state(data)

    def save(self, state: Mapping[str, Any]) -> None:
        normalized = _normalize_state(state)
        try:
            encoded = (
                json.dumps(
                    normalized,
                    ensure_ascii=False,
                    sort_keys=True,
                    indent=2,
                    allow_nan=False,
                ).encode("utf-8")
                + b"\n"
            )
        except (TypeError, ValueError):
            raise TelegramStateError("telegram state is not serializable") from None
        if len(encoded) > MAX_STATE_BYTES:
            raise TelegramStateError("telegram state exceeds size limit")
        self._check_dirs(create=True)
        if os.path.lexists(self.state_path):
            try:
                info = os.lstat(self.state_path)
            except OSError:
                raise TelegramStateError("unable to inspect telegram state") from None
            if stat.S_ISLNK(info.st_mode):
                raise TelegramStateError("refusing symlink telegram state file")
            if not stat.S_ISREG(info.st_mode):
                raise TelegramStateError("refusing non-regular telegram state file")
        fd = -1
        tmp_path: Optional[Path] = None
        try:
            try:
                fd, tmp_name = tempfile.mkstemp(
                    prefix=".tmp-", suffix=".json", dir=str(self.root)
                )
            except OSError:
                raise TelegramStateError("unable to write telegram state") from None
            tmp_path = Path(tmp_name)
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
            with os.fdopen(fd, "wb") as handle:
                fd = -1
                handle.write(encoded)
                handle.flush()
                os.fsync(handle.fileno())
            if os.path.lexists(self.state_path):
                try:
                    info = os.lstat(self.state_path)
                except OSError:
                    raise TelegramStateError(
                        "unable to inspect telegram state"
                    ) from None
                if stat.S_ISLNK(info.st_mode):
                    raise TelegramStateError("refusing symlink telegram state file")
                if not stat.S_ISREG(info.st_mode):
                    raise TelegramStateError(
                        "refusing non-regular telegram state file"
                    )
            os.replace(tmp_name, self.state_path)
            tmp_path = None
            try:
                os.chmod(self.state_path, 0o600)
            except OSError:
                pass
            self._fsync_dir(self.root)
        finally:
            if fd != -1:
                try:
                    os.close(fd)
                except OSError:
                    pass
            if tmp_path is not None:
                try:
                    tmp_path.unlink()
                except FileNotFoundError:
                    pass
                except OSError:
                    pass


# ---------------------------------------------------------------------------
# Low-level stdlib Telegram client
# ---------------------------------------------------------------------------


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def _reject(self) -> None:
        raise TelegramClientError("telegram api redirects are not allowed")

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        self._reject()

    def http_error_301(self, req, fp, code, msg, headers):  # type: ignore[no-untyped-def]
        self._reject()

    def http_error_302(self, req, fp, code, msg, headers):  # type: ignore[no-untyped-def]
        self._reject()

    def http_error_303(self, req, fp, code, msg, headers):  # type: ignore[no-untyped-def]
        self._reject()

    def http_error_307(self, req, fp, code, msg, headers):  # type: ignore[no-untyped-def]
        self._reject()

    def http_error_308(self, req, fp, code, msg, headers):  # type: ignore[no-untyped-def]
        self._reject()


def _split_chunks(text: str, limit: int = MAX_MESSAGE_CHARS) -> list[str]:
    if not isinstance(text, str):
        raise TelegramClientError("message text must be a string")
    if limit <= 0:
        raise TelegramClientError("invalid message chunk limit")
    chunks: list[str] = []
    for start in range(0, len(text), limit):
        piece = text[start : start + limit]
        if piece:
            chunks.append(piece)
    return chunks


class TelegramClient:
    """Minimal POST-JSON Telegram Bot API client with no redirect-following."""

    def __init__(
        self,
        config: TelegramConfig,
        *,
        opener: Any = None,
    ) -> None:
        if not isinstance(config, TelegramConfig):
            raise TelegramConfigError("telegram config is required")
        self.config = config
        self._opener = (
            opener
            if opener is not None
            else urllib.request.build_opener(_NoRedirectHandler())
        )

    def _safe(self, text: Any) -> str:
        return _safe_error_text(text, self.config.bot_token)

    def _describe_body(self, raw: bytes) -> str:
        if not raw:
            return ""
        try:
            decoded = raw.decode("utf-8")
            data = json.loads(decoded)
        except (UnicodeDecodeError, json.JSONDecodeError):
            return ""
        if not isinstance(data, Mapping):
            return ""
        description = data.get("description")
        error_code = data.get("error_code")
        parts: list[str] = []
        if error_code is not None:
            parts.append(str(error_code))
        if isinstance(description, str) and description:
            parts.append(description)
        return ": ".join(parts)

    def api_call(self, method: str, payload: Mapping[str, Any]) -> Any:
        return self._api_call(method, payload, timeout=float(self.config.timeout))

    def _api_call(
        self,
        method: str,
        payload: Mapping[str, Any],
        *,
        timeout: float,
    ) -> Any:
        if not isinstance(method, str) or not _METHOD_RE.fullmatch(method):
            raise TelegramClientError("invalid telegram api method")
        if payload is None:
            body: Mapping[str, Any] = {}
        elif isinstance(payload, Mapping):
            body = payload
        else:
            raise TelegramClientError("invalid telegram api payload")
        try:
            encoded = json.dumps(
                dict(body), ensure_ascii=False, allow_nan=False
            ).encode("utf-8")
        except (TypeError, ValueError):
            raise TelegramClientError("invalid telegram api payload") from None

        url = (
            f"{self.config.api_base}/bot{self.config.bot_token}/{method}"
        )
        request = urllib.request.Request(
            url,
            data=encoded,
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "User-Agent": "CyberSnipe-Telegram/1",
            },
            method="POST",
        )
        response = None
        try:
            response = self._opener.open(request, timeout=timeout)
            status = getattr(response, "status", None)
            if status is None:
                getcode = getattr(response, "getcode", None)
                if callable(getcode):
                    try:
                        status = getcode()
                    except Exception:
                        status = None
            raw = response.read(MAX_RESPONSE_BYTES + 1)
            if not isinstance(raw, (bytes, bytearray)):
                raise TelegramClientError("invalid telegram api response")
            raw_bytes = bytes(raw)
            if len(raw_bytes) > MAX_RESPONSE_BYTES:
                raise TelegramClientError("telegram api response too large")
            if isinstance(status, int) and not (200 <= status < 300):
                description = self._describe_body(raw_bytes)
                message = f"telegram api HTTP {status}"
                if description:
                    message += f": {description}"
                raise TelegramClientError(self._safe(message))
        except TelegramClientError:
            raise
        except urllib.error.HTTPError as exc:
            body_bytes = b""
            try:
                body_bytes = exc.read(MAX_RESPONSE_BYTES + 1)
            except Exception:
                body_bytes = b""
            finally:
                try:
                    exc.close()
                except Exception:
                    pass
            description = self._describe_body(body_bytes)
            message = f"telegram api HTTP {exc.code}"
            if description:
                message += f": {description}"
            elif getattr(exc, "reason", None):
                message += f": {exc.reason}"
            raise TelegramClientError(self._safe(message)) from None
        except urllib.error.URLError as exc:
            reason = getattr(exc, "reason", exc)
            raise TelegramClientError(
                self._safe(f"telegram api request failed: {reason}")
            ) from None
        except (TimeoutError, OSError) as exc:
            raise TelegramClientError(
                self._safe(f"telegram api request failed: {exc}")
            ) from None
        except Exception as exc:
            raise TelegramClientError(
                self._safe(
                    f"telegram api request failed: {type(exc).__name__}: {exc}"
                )
            ) from None
        finally:
            if response is not None:
                close = getattr(response, "close", None)
                if callable(close):
                    try:
                        close()
                    except Exception:
                        pass

        try:
            decoded = raw_bytes.decode("utf-8")
            data = json.loads(decoded)
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise TelegramClientError("telegram api returned invalid JSON") from None
        if not isinstance(data, Mapping):
            raise TelegramClientError("telegram api returned an invalid response")
        if data.get("ok") is not True:
            error_code = data.get("error_code")
            description = data.get("description")
            message = "telegram api error"
            if error_code is not None:
                message += f" {error_code}"
            if isinstance(description, str) and description:
                message += f": {description}"
            raise TelegramClientError(self._safe(message))
        return data.get("result")

    def get_me(self) -> Any:
        return self.api_call("getMe", {})

    def get_updates(
        self,
        offset: Optional[int] = None,
        timeout: float = 0,
    ) -> list[dict[str, Any]]:
        payload: dict[str, Any] = {}
        if offset is not None:
            if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
                raise TelegramClientError("invalid telegram update offset")
            payload["offset"] = int(offset)
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
            raise TelegramClientError("invalid telegram poll timeout")
        timeout_value = float(timeout)
        if not math.isfinite(timeout_value) or timeout_value < 0:
            raise TelegramClientError("invalid telegram poll timeout")
        poll_timeout = min(timeout_value, MAX_LONG_POLL_TIMEOUT)
        payload["timeout"] = int(poll_timeout)
        payload["allowed_updates"] = list(self.config.allowed_updates)
        http_timeout = float(self.config.timeout) + poll_timeout
        result = self._api_call("getUpdates", payload, timeout=http_timeout)
        if not isinstance(result, list):
            raise TelegramClientError("invalid telegram updates response")
        updates: list[dict[str, Any]] = []
        for entry in result:
            if isinstance(entry, dict):
                updates.append(entry)
            else:
                updates.append({})
        return updates

    def send_message(self, chat_id: Any, text: str) -> list[Any]:
        if isinstance(chat_id, bool) or not isinstance(chat_id, (str, int)):
            raise TelegramClientError("invalid telegram chat id")
        chat = str(chat_id).strip()
        if not _CHAT_ID_RE.fullmatch(chat):
            raise TelegramClientError("invalid telegram chat id")
        if not isinstance(text, str):
            raise TelegramClientError("message text must be a string")
        if not text.strip():
            raise TelegramClientError("message text must not be empty")
        results: list[Any] = []
        for chunk in _split_chunks(text, MAX_MESSAGE_CHARS):
            results.append(
                self._api_call(
                    "sendMessage",
                    {"chat_id": chat, "text": chunk},
                    timeout=float(self.config.timeout),
                )
            )
        if not results:
            raise TelegramClientError("message text must not be empty")
        return results


HELP_TEXT = (
    "CyberSnipe Telegram operator commands:\n"
    "/steer [case=<id>] [task=<id>] <text> - queue steering for the running hunt\n"
    "<plain text> - queue steering for the running hunt\n"
    "/inbox - list open parked items\n"
    "/resolve <item_id> <approve|deny|ack> [note] - record an operator audit "
    "decision (does not submit or grant authorization)\n"
    "/help - show this help"
)


def _bounded_text(value: Any, limit: int) -> str:
    if value is None:
        return ""
    text = value if isinstance(value, str) else str(value)
    text = "".join(
        ch if (ch in ("\n", "\t") or (ord(ch) >= 32 and ord(ch) != 127)) else " "
        for ch in text
    )
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) > limit:
        text = text[:limit].rstrip()
    return text


def _normalize_runtime_chat_id(value: Any) -> Optional[str]:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        candidate = str(value)
    elif isinstance(value, str):
        candidate = value
    else:
        return None
    if not _CHAT_ID_RE.fullmatch(candidate):
        return None
    return candidate


def _item_field(item: Any, name: str, default: Any = "") -> Any:
    if isinstance(item, Mapping):
        return item.get(name, default)
    return getattr(item, name, default)


class TelegramSteeringBridge:
    """Authenticated Telegram inbound steering + redacted outbound notifier."""

    def __init__(
        self,
        workspace: Path | str,
        config: TelegramConfig,
        *,
        client: Optional[TelegramClient] = None,
        inbox: Optional[OperatorInbox] = None,
        redactor: Any = None,
        now: Optional[Callable[[], Any]] = None,
        sleep: Optional[Callable[[float], None]] = None,
        clock: Optional[Callable[[], float]] = None,
    ) -> None:
        if workspace is None or not str(workspace).strip():
            raise ValueError("workspace is required")
        if not isinstance(config, TelegramConfig):
            raise TelegramConfigError("telegram config is required")
        self.workspace = Path(workspace).expanduser().resolve()
        self.config = config
        self._owner_ids = frozenset(config.owner_chat_ids)
        self.inbox = inbox if inbox is not None else OperatorInbox(self.workspace)
        self.client = client if client is not None else TelegramClient(config)
        self._store = _TelegramStateStore(self.workspace)
        self._now = now if callable(now) else _utc_now
        self._sleep_fn = sleep if callable(sleep) else None
        self._clock = clock if callable(clock) else time.monotonic
        self._lock = threading.RLock()

        if redactor is None:
            self._redact_fn: Optional[Callable[[str], str]] = Redactor(
                extra_terms=(config.bot_token,), strict=True
            ).redact_text
        elif callable(redactor):
            self._redact_fn = redactor
        else:
            candidate = getattr(redactor, "redact_text", None)
            if not callable(candidate):
                candidate = getattr(redactor, "redact", None)
            self._redact_fn = candidate if callable(candidate) else None

    # ---- helpers --------------------------------------------------------

    def _safe(self, text: Any) -> str:
        return _safe_error_text(text, self.config.bot_token)

    def _timestamp(self) -> str:
        try:
            value = self._now()
        except Exception:
            return _utc_now()
        if isinstance(value, datetime):
            if value.tzinfo is None:
                value = value.replace(tzinfo=timezone.utc)
            return (
                value.astimezone(timezone.utc)
                .isoformat(timespec="microseconds")
                .replace("+00:00", "Z")
            )
        if isinstance(value, str) and value:
            return value[:256]
        return _utc_now()

    def _redact_outbound(self, text: str) -> str:
        """Strictly redact reply text fail-closed; preserve our own safe ids."""
        try:
            original = text if isinstance(text, str) else str(text)
            markers: dict[str, str] = {}
            protected = original
            used = set(re.findall(r"\[REDACTED:ID:\d+\]", original))
            counter = 1
            for safe_id in dict.fromkeys(_SAFE_ID_RE.findall(original)):
                while True:
                    marker = f"[REDACTED:ID:{counter}]"
                    counter += 1
                    if marker not in used:
                        break
                used.add(marker)
                markers[marker] = safe_id
                protected = protected.replace(safe_id, marker)
            command_markers: dict[str, str] = {}

            def protect_command(match: re.Match[str]) -> str:
                nonlocal counter
                command = match.group(0)
                existing = command_markers.get(command)
                if existing is not None:
                    return existing
                while True:
                    marker = f"[REDACTED:ID:{counter}]"
                    counter += 1
                    if marker not in used:
                        break
                used.add(marker)
                markers[marker] = command
                command_markers[command] = marker
                return marker

            protected = _SAFE_COMMAND_RE.sub(protect_command, protected)
            if self._redact_fn is None:
                raise RuntimeError("no redactor configured")
            result = self._redact_fn(protected)
            if not isinstance(result, str):
                raise TypeError("redactor returned a non-string")
            for marker, safe_value in markers.items():
                result = result.replace(marker, safe_value)
            result = _FALLBACK_EXAMPLE_HOST_RE.sub(_REDACTED, result)
            result = _scrub_token(result, self.config.bot_token)
            if not result.strip():
                return _REDACTED
            return result
        except Exception:
            return _REDACTED

    def _send_redacted(self, chat_id: str, redacted_text: str) -> bool:
        if not isinstance(redacted_text, str) or not redacted_text.strip():
            return False
        chunks = _split_chunks(redacted_text, MAX_MESSAGE_CHARS)
        if not chunks:
            return False
        try:
            for chunk in chunks:
                self.client.send_message(chat_id, chunk)
        except Exception:
            return False
        return True

    def _send_reply(self, chat_id: str, text: str) -> bool:
        return self._send_redacted(chat_id, self._redact_outbound(text))

    # ---- inbound command handling --------------------------------------

    def _extract_owner_message(
        self, update: Mapping[str, Any]
    ) -> tuple[Optional[Mapping[str, Any]], Optional[str]]:
        message = update.get("message")
        if not isinstance(message, Mapping):
            return None, None
        chat = message.get("chat")
        if not isinstance(chat, Mapping):
            return None, None
        chat_id = _normalize_runtime_chat_id(chat.get("id"))
        if chat_id is None or chat_id not in self._owner_ids:
            return None, None
        chat_type = chat.get("type")
        if chat_type is not None:
            if not isinstance(chat_type, str) or chat_type != "private":
                return None, None
        elif chat_id.startswith("-"):
            return None, None
        if "from" in message and message.get("from") is not None:
            from_obj = message.get("from")
            if not isinstance(from_obj, Mapping):
                return None, None
            from_id = _normalize_runtime_chat_id(from_obj.get("id"))
            if from_id is None or from_id not in self._owner_ids:
                return None, None
        return message, chat_id

    def _handle_steer(self, chat_id: str, arg: str) -> tuple[str, dict[str, Any]]:
        rest = arg.lstrip()
        case_id = ""
        task_id = ""
        while True:
            match = re.match(r"(?i)^(case|task)=(\S+)(?:\s+|$)", rest)
            if not match:
                break
            key = match.group(1).lower()
            value = match.group(2)
            if key == "case":
                case_id = value
            else:
                task_id = value
            rest = rest[match.end() :]
        steer_text = rest.strip()
        if not steer_text:
            return (
                "Usage: /steer [case=<id>] [task=<id>] <text>",
                {"action": "steer", "error": True},
            )
        try:
            message = self.inbox.add_steering(
                steer_text,
                case_id=case_id,
                task_id=task_id,
                source=f"telegram:{chat_id}",
            )
        except OperatorInboxError as exc:
            return (
                f"Error: steering rejected: {exc}",
                {"action": "steer", "error": True},
            )
        except Exception:
            return (
                "Error: steering could not be queued.",
                {"action": "steer", "error": True},
            )
        reply = (
            f"Steering queued: {message.id} "
            f"(case={message.case_id or '*'}, task={message.task_id or '*'})"
        )
        return reply, {"action": "steer", "steering_id": message.id}

    def _handle_resolve(self, chat_id: str, arg: str) -> tuple[str, dict[str, Any]]:
        parts = arg.strip().split(None, 2)
        if len(parts) < 2:
            return (
                "Usage: /resolve <item_id> <approve|deny|ack> [note]",
                {"action": "resolve", "error": True},
            )
        item_id = parts[0]
        decision = parts[1].lower()
        note = parts[2] if len(parts) > 2 else ""
        if decision not in _RESOLVE_DECISIONS:
            return (
                "Error: decision must be approve, deny, or ack.",
                {"action": "resolve", "error": True},
            )
        try:
            resolved = self.inbox.resolve(
                item_id,
                decision,
                note=note,
                actor=f"telegram:{chat_id}",
            )
        except OperatorInboxError as exc:
            return (
                f"Error: resolve rejected: {exc}",
                {"action": "resolve", "error": True},
            )
        except Exception:
            return (
                "Error: resolve failed.",
                {"action": "resolve", "error": True},
            )
        reply = (
            f"Resolved {resolved.id} ({resolved.decision}): "
            "recorded operator decision (does not submit or grant authorization)."
        )
        return reply, {
            "action": "resolve",
            "item_id": resolved.id,
            "decision": resolved.decision,
        }

    def _process_owner_text(
        self, chat_id: str, text: str
    ) -> tuple[str, dict[str, Any]]:
        stripped = text.strip()
        if stripped.startswith("/"):
            pieces = stripped.split(None, 1)
            head = pieces[0]
            arg = pieces[1] if len(pieces) > 1 else ""
            command = head[1:].split("@", 1)[0].lower()
            if command == "steer":
                return self._handle_steer(chat_id, arg)
            if command == "inbox":
                try:
                    return self.format_inbox_summary(), {"action": "inbox"}
                except Exception:
                    return (
                        "Error: unable to read operator inbox.",
                        {"action": "inbox", "error": True},
                    )
            if command == "resolve":
                return self._handle_resolve(chat_id, arg)
            if command == "help":
                return HELP_TEXT, {"action": "help"}
            return HELP_TEXT, {"action": "unknown_command"}

        try:
            message = self.inbox.add_steering(
                text, source=f"telegram:{chat_id}"
            )
        except OperatorInboxError as exc:
            return (
                f"Error: steering rejected: {exc}",
                {"action": "steer", "error": True},
            )
        except Exception:
            return (
                "Error: steering could not be queued.",
                {"action": "steer", "error": True},
            )
        return (
            f"Steering queued: {message.id}",
            {"action": "steer", "steering_id": message.id},
        )

    # ---- summary/notifications -----------------------------------------

    @staticmethod
    def _format_item_line(item: Any) -> str:
        item_id = _bounded_text(_item_field(item, "id"), 80)
        kind = _bounded_text(_item_field(item, "kind", "operator_action"), 32)
        title = _bounded_text(_item_field(item, "title"), 120)
        line = f"- {item_id} [{kind}] {title}"
        scope: list[str] = []
        case_id = _bounded_text(_item_field(item, "case_id"), 64)
        task_id = _bounded_text(_item_field(item, "task_id"), 64)
        if case_id:
            scope.append(f"case={case_id}")
        if task_id:
            scope.append(f"task={task_id}")
        if scope:
            line += " (" + ", ".join(scope) + ")"
        return line

    def format_inbox_summary(self, limit: int = 5) -> str:
        """Build a deterministic, bounded, redacted inbox summary."""
        if isinstance(limit, bool):
            limit_int = 5
        else:
            try:
                limit_int = int(limit)
            except (TypeError, ValueError):
                limit_int = 5
        limit_int = max(0, min(limit_int, MAX_NOTIFY_ITEMS))
        items = self.inbox.list_items(status="open")
        summary = self.inbox.summarize()
        lines = [
            "Inbox open={} resolved={} pending_steering={}".format(
                int(summary.get("open", len(items))),
                int(summary.get("resolved", 0)),
                int(summary.get("pending_steering", 0)),
            )
        ]
        if not items:
            lines.append("No open parked items.")
        elif limit_int > 0:
            shown = items[:limit_int]
            suffix = (
                f" (showing {len(shown)} of {len(items)})"
                if len(items) > len(shown)
                else ""
            )
            lines.append(f"Open parked items{suffix}:")
            lines.extend(self._format_item_line(item) for item in shown)
        else:
            lines.append(f"Open parked items: {len(items)}")
        return self._redact_outbound("\n".join(lines))

    def notify_text(self, text: str) -> bool:
        """Send redacted text to the primary owner chat; safe on all errors."""
        if not isinstance(text, str) or not text.strip():
            return False
        redacted = self._redact_outbound(text)
        if not redacted.strip():
            redacted = _REDACTED
        if len(redacted) > MAX_NOTIFY_CHARS:
            redacted = redacted[:MAX_NOTIFY_CHARS]
        chat_id = self.config.owner_chat_ids[0]
        return self._send_redacted(chat_id, redacted)

    def notify_item(self, item: Any) -> bool:
        if item is None:
            return False
        item_id = _bounded_text(_item_field(item, "id"), 80)
        kind = _bounded_text(_item_field(item, "kind", "operator_action"), 32)
        title = _bounded_text(_item_field(item, "title"), 200)
        lines = [f"Parked item {item_id} [{kind}]"]
        if title:
            lines.append(title)
        action = _bounded_text(_item_field(item, "action_needed"), 200)
        if action:
            lines.append(f"Action: {action}")
        recommendation = _bounded_text(_item_field(item, "recommendation"), 200)
        if recommendation:
            lines.append(f"Recommendation: {recommendation}")
        scope: list[str] = []
        case_id = _bounded_text(_item_field(item, "case_id"), 64)
        task_id = _bounded_text(_item_field(item, "task_id"), 64)
        if case_id:
            scope.append(f"case={case_id}")
        if task_id:
            scope.append(f"task={task_id}")
        if scope:
            lines.append("Scope: " + ", ".join(scope))
        return self.notify_text("\n".join(lines))

    def notify_parked(self, *, limit: int = 5) -> int:
        if isinstance(limit, bool):
            return 0
        try:
            limit_int = int(limit)
        except (TypeError, ValueError):
            return 0
        limit_int = max(0, min(limit_int, MAX_NOTIFY_ITEMS))
        if limit_int == 0:
            return 0
        try:
            items = self.inbox.list_items(status="open")
        except Exception:
            return 0
        sent = 0
        for item in items[:limit_int]:
            if self.notify_item(item):
                sent += 1
        return sent

    # ---- polling and loop ----------------------------------------------

    def _base_result(self, offset: int) -> dict[str, Any]:
        return {
            "ok": True,
            "processed": 0,
            "ignored": 0,
            "discarded": 0,
            "replies": 0,
            "errors": 0,
            "steering_ids": [],
            "resolved_ids": [],
            "offset": offset,
            "last_update_id": offset,
            "updates": 0,
        }

    def _error_result(
        self, message: Any, *, offset: int, **extra: Any
    ) -> dict[str, Any]:
        result = self._base_result(offset)
        result["ok"] = False
        result["error"] = self._safe(message)
        result.update(extra)
        return result

    def _record_state(
        self,
        state: dict[str, Any],
        update_id: int,
        chat_id: Optional[str],
    ) -> None:
        timestamp = self._timestamp()
        state["offset"] = update_id
        state["last_update_id"] = update_id
        state["updated_at"] = timestamp
        if chat_id is not None:
            state["chats"][chat_id] = {
                "last_update_id": update_id,
                "updated_at": timestamp,
            }
        self._store.save(state)

    def poll_once(
        self,
        *,
        timeout: float = 0,
        discard_backlog: bool = False,
    ) -> dict[str, Any]:
        return self._poll_once(
            timeout=timeout,
            discard_backlog=discard_backlog,
            on_message=None,
        )

    def _poll_once(
        self,
        *,
        timeout: float = 0,
        discard_backlog: bool = False,
        on_message: Optional[Callable[[dict[str, Any]], None]] = None,
    ) -> dict[str, Any]:
        with self._lock:
            try:
                state = self._store.load()
            except Exception as exc:
                return self._error_result(
                    f"telegram state error: {exc}", offset=0
                )
            last_saved = int(state["offset"])
            result = self._base_result(last_saved)

            try:
                if discard_backlog:
                    updates = self.client.get_updates(offset=None, timeout=0)
                else:
                    updates = self.client.get_updates(
                        offset=last_saved + 1, timeout=timeout
                    )
            except Exception as exc:
                return self._error_result(
                    f"telegram poll failed: {exc}", offset=last_saved
                )
            if not isinstance(updates, list):
                return self._error_result(
                    "invalid telegram updates response", offset=last_saved
                )
            result["updates"] = len(updates)

            if discard_backlog:
                discarded_ids: list[int] = []
                for entry in updates:
                    if not isinstance(entry, Mapping):
                        continue
                    uid = entry.get("update_id")
                    if _is_nonneg_int(uid):
                        discarded_ids.append(uid)
                new_offset = max([last_saved, *discarded_ids])
                state["offset"] = new_offset
                state["last_update_id"] = new_offset
                state["updated_at"] = self._timestamp()
                try:
                    self._store.save(state)
                except Exception as exc:
                    return self._error_result(
                        f"telegram state error: {exc}", offset=last_saved
                    )
                result["discarded"] = sum(
                    1 for uid in discarded_ids if uid > last_saved
                )
                result["offset"] = new_offset
                result["last_update_id"] = new_offset
                return result

            valid: list[tuple[int, Mapping[str, Any]]] = []
            for entry in updates:
                if not isinstance(entry, Mapping):
                    result["ignored"] += 1
                    continue
                uid = entry.get("update_id")
                if not _is_nonneg_int(uid):
                    result["ignored"] += 1
                    continue
                valid.append((uid, entry))
            valid.sort(key=lambda pair: pair[0])

            for uid, entry in valid:
                if uid <= last_saved:
                    result["ignored"] += 1
                    continue
                message, chat_id = self._extract_owner_message(entry)
                if message is None or chat_id is None:
                    result["ignored"] += 1
                else:
                    text = message.get("text")
                    if not isinstance(text, str) or not text.strip():
                        result["ignored"] += 1
                    else:
                        result["processed"] += 1
                        try:
                            reply, meta = self._process_owner_text(
                                chat_id, text
                            )
                        except Exception:
                            reply = "Error: telegram command failed."
                            meta = {"action": "error", "error": True}
                        steering_id = meta.get("steering_id")
                        if isinstance(steering_id, str) and steering_id:
                            result["steering_ids"].append(steering_id)
                        item_id = meta.get("item_id")
                        if isinstance(item_id, str) and item_id:
                            result["resolved_ids"].append(item_id)
                        redacted_reply = self._redact_outbound(reply)
                        sent = self._send_redacted(chat_id, redacted_reply)
                        if sent:
                            result["replies"] += 1
                        else:
                            result["errors"] += 1
                        if on_message is not None:
                            event = {
                                "update_id": uid,
                                "chat_id": chat_id,
                                "action": meta.get("action", ""),
                                "reply": redacted_reply,
                                "steering_id": steering_id or "",
                                "item_id": item_id or "",
                                "decision": meta.get("decision", ""),
                                "error": bool(meta.get("error", False)),
                                "sent": sent,
                            }
                            try:
                                on_message(event)
                            except Exception:
                                result["errors"] += 1
                try:
                    self._record_state(state, uid, chat_id)
                except Exception as exc:
                    result["ok"] = False
                    result["error"] = self._safe(
                        f"telegram state error: {exc}"
                    )
                    result["offset"] = last_saved
                    result["last_update_id"] = last_saved
                    return result
                last_saved = uid
                result["offset"] = last_saved
                result["last_update_id"] = last_saved
            return result

    def _sleep_between(
        self,
        interval: float,
        stop_event: Optional[threading.Event],
        sleep_func: Optional[Callable[[float], None]] = None,
    ) -> None:
        if interval <= 0:
            return
        sleeper = sleep_func or self._sleep_fn or time.sleep
        if stop_event is None:
            try:
                sleeper(interval)
            except Exception:
                pass
            return
        remaining = interval
        while remaining > 0:
            if stop_event.is_set():
                return
            chunk = min(remaining, 0.25)
            try:
                sleeper(chunk)
            except Exception:
                return
            remaining -= chunk

    def run(
        self,
        *,
        iterations: Optional[int] = None,
        interval: float = 0.0,
        timeout: float = 0,
        stop_event: Optional[threading.Event] = None,
        on_message: Optional[Callable[[dict[str, Any]], None]] = None,
        sleep: Optional[Callable[[float], None]] = None,
        clock: Optional[Callable[[], float]] = None,
    ) -> dict[str, Any]:
        if iterations is not None:
            if isinstance(iterations, bool):
                iterations_int = int(iterations)
            else:
                try:
                    iterations_int = int(iterations)
                except (TypeError, ValueError):
                    iterations_int = 0
            iterations_int = max(0, iterations_int)
        else:
            iterations_int = None
        try:
            interval_value = float(interval)
        except (TypeError, ValueError):
            interval_value = 0.0
        if not math.isfinite(interval_value) or interval_value < 0:
            interval_value = 0.0
        _ = clock  # accepted for test/integration symmetry

        stats: dict[str, Any] = {
            "ok": True,
            "iterations": 0,
            "polls": 0,
            "processed": 0,
            "ignored": 0,
            "discarded": 0,
            "replies": 0,
            "errors": 0,
            "last_offset": 0,
            "stopped": "",
        }
        completed = 0
        while True:
            if stop_event is not None and stop_event.is_set():
                stats["stopped"] = "stop_event"
                break
            if iterations_int is not None and completed >= iterations_int:
                stats["stopped"] = "iterations"
                break
            result = self._poll_once(
                timeout=timeout,
                discard_backlog=False,
                on_message=on_message,
            )
            completed += 1
            stats["iterations"] += 1
            stats["polls"] += 1
            for key in ("processed", "ignored", "discarded", "replies", "errors"):
                value = result.get(key, 0)
                if isinstance(value, int) and not isinstance(value, bool):
                    stats[key] += value
            if result.get("ok") is not True:
                stats["ok"] = False
                stats["errors"] += 1
                if result.get("error"):
                    stats["last_error"] = self._safe(result.get("error"))
            offset = result.get("offset")
            if isinstance(offset, int) and not isinstance(offset, bool):
                stats["last_offset"] = offset
            if stop_event is not None and stop_event.is_set():
                stats["stopped"] = "stop_event"
                break
            if iterations_int is not None and completed >= iterations_int:
                stats["stopped"] = "iterations"
                break
            self._sleep_between(interval_value, stop_event, sleep)
        if not stats["stopped"]:
            stats["stopped"] = (
                "iterations" if iterations_int is not None else "stop_event"
            )
        return stats


__all__ = [
    "API_BASE_ENV",
    "BOT_TOKEN_ENV",
    "DEFAULT_API_BASE",
    "DEFAULT_ENV_PREFIX",
    "HELP_TEXT",
    "OWNER_CHAT_ID_ENV",
    "OWNER_CHAT_IDS_ENV",
    "TelegramClient",
    "TelegramClientError",
    "TelegramConfig",
    "TelegramConfigError",
    "TelegramStateError",
    "TelegramSteeringBridge",
]


