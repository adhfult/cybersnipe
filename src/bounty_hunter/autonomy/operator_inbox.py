"""Durable, local operator handoff inbox and steering queue.

This module is deliberately passive: parking an item records a request for a
human operator, and resolving an item records an operator decision.  Neither
action performs the requested operation, submits a report, or creates an
approval/authorization grant.  ``approve``/``deny`` are audit labels only.

Storage lives under ``<workspace>/state/operator`` with private directories
(0700), private files (0600), atomic JSON writes, strict path containment and
symlink rejection.
"""

from __future__ import annotations

import errno
import json
import math
import os
import re
import secrets
import stat
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, Mapping, Optional

try:  # POSIX
    import fcntl
except ImportError:  # pragma: no cover - Windows fallback
    fcntl = None  # type: ignore[assignment]
    import msvcrt  # type: ignore[import-not-found]


SCHEMA_VERSION = 1

ALLOWED_KINDS = frozenset(
    {
        "operator_action",
        "submit",
        "notify",
        "change_vpn",
        "authorization",
        "scope",
        "credentials",
        "other",
    }
)
ALLOWED_DECISIONS = frozenset({"approve", "deny", "steer", "ack"})
ITEM_STATUSES = frozenset({"open", "resolved"})
STEERING_STATUSES = frozenset({"pending", "consumed"})

MAX_TITLE_CHARS = 200
MAX_BODY_CHARS = 8000
MAX_FIELD_CHARS = 1000
MAX_STEERING_CHARS = 4000
MAX_METADATA_STRING_CHARS = 1000
MAX_METADATA_BYTES = 4096
MAX_FILE_BYTES = 128 * 1024

_ITEM_ID_RE = re.compile(r"^item_[0-9a-f]{32}$")
_STEERING_ID_RE = re.compile(r"^steer_[0-9a-f]{32}$")
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")

_REDACTION = "[REDACTED]"


class OperatorInboxError(ValueError):
    """Raised when an operator inbox operation violates validation or safety rules."""


def _utc_now() -> str:
    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


def _redact_secrets(text: str) -> str:
    """Redact common credential shapes from free text before it is persisted."""
    if not text:
        return ""
    scrubbed = text
    scrubbed = re.sub(
        r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        _REDACTION,
        scrubbed,
        flags=re.DOTALL,
    )
    scrubbed = re.sub(
        r"(?i)\b((?:https?|ftp|socks5?)://)[^/\s:@]+:[^/\s@]+@",
        r"\1" + _REDACTION + "@",
        scrubbed,
    )
    scrubbed = re.sub(
        r"(?i)\b(authorization|proxy-authorization)\b\s*[:=]\s*"
        r"(?:bearer|basic|token|digest)?\s*[^\s,;]+",
        r"\1: " + _REDACTION,
        scrubbed,
    )
    scrubbed = re.sub(
        r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/-]{6,}=*",
        r"\1 " + _REDACTION,
        scrubbed,
    )
    scrubbed = re.sub(
        r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{16,}\b"
        r"|\bgithub_pat_[A-Za-z0-9_]{20,}\b"
        r"|\bglpat-[A-Za-z0-9_-]{16,}\b"
        r"|\bAKIA[0-9A-Z]{16}\b"
        r"|\bAIza[0-9A-Za-z_-]{30,}\b"
        r"|\bxox[baprs]-[0-9A-Za-z-]{10,}\b"
        r"|\bsk-[A-Za-z0-9_-]{8,}\b"
        r"|\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
        _REDACTION,
        scrubbed,
    )
    scrubbed = re.sub(
        r"(?i)\b(aws[_-]?secret[_-]?access[_-]?key|secret[_-]?access[_-]?key|"
        r"api[_-]?key|access[_-]?key|access[_-]?token|refresh[_-]?token|"
        r"auth[_-]?token|id[_-]?token|client[_-]?secret|secret[_-]?key|"
        r"private[_-]?key|token|secret|password|passwd|passphrase|cookie|"
        r"session[_-]?id)\b"
        r"(\s*[:=]\s*)(?:\"[^\"]*\"|'[^']*'|\S+)",
        r"\1\2" + _REDACTION,
        scrubbed,
    )
    return scrubbed


_SENSITIVE_METADATA_KEY_RE = re.compile(
    r"(?i)(?:^|[_-])(api[_-]?key|access[_-]?key|access[_-]?token|"
    r"refresh[_-]?token|auth[_-]?token|id[_-]?token|client[_-]?secret|"
    r"secret[_-]?key|private[_-]?key|token|secret|password|passwd|"
    r"passphrase|cookie|session[_-]?id|authorization|credentials?)(?:$|[_-])"
)


def _clean_text(value: Any, limit: int, *, single_line: bool = False) -> str:
    """Normalize, redact and truncate untrusted text."""
    if value is None:
        return ""
    text = value if isinstance(value, str) else str(value)
    text = text.replace("\r\n", "\n").replace("\r", "\n").replace("\x00", "")
    text = "".join(
        ch for ch in text if ch in ("\n", "\t") or (ord(ch) >= 32 and ord(ch) != 127)
    )
    if single_line:
        text = re.sub(r"\s+", " ", text).strip()
    else:
        text = text.strip()
    text = _redact_secrets(text)
    if len(text) > limit:
        text = text[:limit]
        if single_line:
            text = text.rstrip()
    return text


def _sanitize_metadata(value: Any, *, depth: int = 0) -> Any:
    if depth > 4:
        raise OperatorInboxError("metadata nesting is too deep")
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise OperatorInboxError("metadata numbers must be finite")
        return value
    if isinstance(value, str):
        return _clean_text(value, MAX_METADATA_STRING_CHARS)
    if isinstance(value, Mapping):
        if len(value) > 50:
            raise OperatorInboxError("metadata mapping is too large")
        cleaned: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise OperatorInboxError("metadata keys must be strings")
            safe_key = _clean_text(key, 128, single_line=True)
            if not safe_key:
                raise OperatorInboxError("metadata keys must be non-empty")
            if _SENSITIVE_METADATA_KEY_RE.search(safe_key):
                cleaned[safe_key] = None if item is None else _REDACTION
            else:
                cleaned[safe_key] = _sanitize_metadata(item, depth=depth + 1)
        return cleaned
    if isinstance(value, (list, tuple)):
        if len(value) > 100:
            raise OperatorInboxError("metadata list is too large")
        return [_sanitize_metadata(item, depth=depth + 1) for item in value]
    raise OperatorInboxError("metadata values must be JSON-serializable")


def _metadata_size(metadata: Mapping[str, Any]) -> int:
    try:
        encoded = json.dumps(
            metadata,
            ensure_ascii=False,
            sort_keys=True,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise OperatorInboxError("metadata is not JSON-serializable") from exc
    if len(encoded) > MAX_METADATA_BYTES:
        raise OperatorInboxError("metadata exceeds size limit")
    return len(encoded)


def _validate_item_id(item_id: Any) -> str:
    if not isinstance(item_id, str) or not _ITEM_ID_RE.fullmatch(item_id):
        raise OperatorInboxError("invalid parked item id")
    return item_id


def _validate_steering_id(message_id: Any) -> str:
    if not isinstance(message_id, str) or not _STEERING_ID_RE.fullmatch(message_id):
        raise OperatorInboxError("invalid steering message id")
    return message_id


def _safe_roundtrip_id(value: Any) -> str:
    if not isinstance(value, str) or not _SAFE_ID_RE.fullmatch(value):
        raise OperatorInboxError("invalid id")
    return value


@dataclass
class ParkedItem:
    """A durable item waiting for operator attention or already resolved."""

    id: str
    title: str
    body: str = ""
    kind: str = "operator_action"
    action_needed: str = ""
    recommendation: str = ""
    case_id: str = ""
    task_id: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)
    status: str = "open"
    created_at: str = ""
    decision: str = ""
    resolution_note: str = ""
    resolved_at: str = ""
    actor: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": SCHEMA_VERSION,
            "id": self.id,
            "title": self.title,
            "body": self.body,
            "kind": self.kind,
            "action_needed": self.action_needed,
            "recommendation": self.recommendation,
            "case_id": self.case_id,
            "task_id": self.task_id,
            "metadata": dict(self.metadata),
            "status": self.status,
            "created_at": self.created_at,
            "decision": self.decision,
            "resolution_note": self.resolution_note,
            "resolved_at": self.resolved_at,
            "actor": self.actor,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "ParkedItem":
        if not isinstance(data, Mapping):
            raise OperatorInboxError("parked item must be a mapping")
        schema = data.get("schema", SCHEMA_VERSION)
        if isinstance(schema, bool) or not isinstance(schema, int) or schema != SCHEMA_VERSION:
            raise OperatorInboxError("unsupported parked item schema")
        allowed = {
            "schema",
            "id",
            "title",
            "body",
            "kind",
            "action_needed",
            "recommendation",
            "case_id",
            "task_id",
            "metadata",
            "status",
            "created_at",
            "decision",
            "resolution_note",
            "resolved_at",
            "actor",
        }
        unknown = set(data) - allowed
        if unknown:
            raise OperatorInboxError("parked item has unknown fields")
        item = cls(
            id=_safe_roundtrip_id(data.get("id")),
            title=_require_str(data.get("title"), "title", allow_empty=False),
            body=_require_str(data.get("body", ""), "body"),
            kind=_require_str(data.get("kind", "operator_action"), "kind", allow_empty=False),
            action_needed=_require_str(data.get("action_needed", ""), "action_needed"),
            recommendation=_require_str(data.get("recommendation", ""), "recommendation"),
            case_id=_require_str(data.get("case_id", ""), "case_id"),
            task_id=_require_str(data.get("task_id", ""), "task_id"),
            metadata=_require_mapping(data.get("metadata", {}), "metadata"),
            status=_require_str(data.get("status", "open"), "status", allow_empty=False),
            created_at=_require_str(data.get("created_at", ""), "created_at"),
            decision=_require_str(data.get("decision", ""), "decision"),
            resolution_note=_require_str(data.get("resolution_note", ""), "resolution_note"),
            resolved_at=_require_str(data.get("resolved_at", ""), "resolved_at"),
            actor=_require_str(data.get("actor", ""), "actor"),
        )
        if item.kind not in ALLOWED_KINDS:
            raise OperatorInboxError(f"invalid parked item kind: {item.kind!r}")
        if item.status not in ITEM_STATUSES:
            raise OperatorInboxError(f"invalid parked item status: {item.status!r}")
        if item.status == "open":
            if item.decision or item.resolved_at or item.resolution_note or item.actor:
                raise OperatorInboxError("open parked item cannot carry resolution fields")
        else:
            if item.decision not in ALLOWED_DECISIONS:
                raise OperatorInboxError("resolved parked item has invalid decision")
            if not item.resolved_at:
                raise OperatorInboxError("resolved parked item requires resolved_at")
            if not item.actor:
                raise OperatorInboxError("resolved parked item requires actor")
        return item


@dataclass
class SteeringMessage:
    """A queued operator steering instruction consumed at most once per delivery."""

    id: str
    text: str
    case_id: str = ""
    task_id: str = ""
    source: str = "owner"
    status: str = "pending"
    created_at: str = ""
    consumed_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": SCHEMA_VERSION,
            "id": self.id,
            "text": self.text,
            "case_id": self.case_id,
            "task_id": self.task_id,
            "source": self.source,
            "status": self.status,
            "created_at": self.created_at,
            "consumed_at": self.consumed_at,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "SteeringMessage":
        if not isinstance(data, Mapping):
            raise OperatorInboxError("steering message must be a mapping")
        schema = data.get("schema", SCHEMA_VERSION)
        if isinstance(schema, bool) or not isinstance(schema, int) or schema != SCHEMA_VERSION:
            raise OperatorInboxError("unsupported steering message schema")
        allowed = {
            "schema",
            "id",
            "text",
            "case_id",
            "task_id",
            "source",
            "status",
            "created_at",
            "consumed_at",
        }
        unknown = set(data) - allowed
        if unknown:
            raise OperatorInboxError("steering message has unknown fields")
        message = cls(
            id=_safe_roundtrip_id(data.get("id")),
            text=_require_str(data.get("text"), "text", allow_empty=False),
            case_id=_require_str(data.get("case_id", ""), "case_id"),
            task_id=_require_str(data.get("task_id", ""), "task_id"),
            source=_require_str(data.get("source", "owner"), "source", allow_empty=False),
            status=_require_str(data.get("status", "pending"), "status", allow_empty=False),
            created_at=_require_str(data.get("created_at", ""), "created_at"),
            consumed_at=_require_str(data.get("consumed_at", ""), "consumed_at"),
        )
        if message.status not in STEERING_STATUSES:
            raise OperatorInboxError(f"invalid steering status: {message.status!r}")
        if message.status == "pending" and message.consumed_at:
            raise OperatorInboxError("pending steering message cannot have consumed_at")
        if message.status == "consumed" and not message.consumed_at:
            raise OperatorInboxError("consumed steering message requires consumed_at")
        return message


def _require_str(value: Any, name: str, *, allow_empty: bool = True) -> str:
    if not isinstance(value, str):
        raise OperatorInboxError(f"{name} must be a string")
    if not allow_empty and not value.strip():
        raise OperatorInboxError(f"{name} must be non-empty")
    return value


def _require_mapping(value: Any, name: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise OperatorInboxError(f"{name} must be a mapping")
    return dict(value)


class OperatorInbox:
    """File-backed operator handoff inbox and steering queue for one workspace."""

    def __init__(self, workspace: Path | str) -> None:
        if workspace is None or not str(workspace).strip():
            raise OperatorInboxError("workspace is required")
        self.workspace = Path(workspace).expanduser().resolve()
        self.root = self.workspace / "state" / "operator"
        self.inbox_dir = self.root / "inbox"
        self.steering_dir = self.root / "steering"
        self.lock_path = self.root / "operator.lock"

    # ---- layout, containment and low-level file helpers -----------------

    def _ensure_private_dir(self, parts: tuple[str, ...]) -> Path:
        current = self.workspace
        for part in parts:
            current = current / part
            try:
                st = os.lstat(current)
            except FileNotFoundError:
                try:
                    os.mkdir(current, 0o700)
                except FileExistsError:
                    pass
                st = os.lstat(current)
            if stat.S_ISLNK(st.st_mode):
                raise OperatorInboxError(f"refusing symlink directory: {current}")
            if not stat.S_ISDIR(st.st_mode):
                raise OperatorInboxError(f"expected directory: {current}")
            os.chmod(current, 0o700)
        return current

    def _ensure_layout(self) -> None:
        if not os.path.lexists(self.workspace):
            self.workspace.mkdir(parents=True, mode=0o700)
        if not self.workspace.is_dir():
            raise OperatorInboxError(f"workspace is not a directory: {self.workspace}")
        self._ensure_private_dir(("state",))
        self._ensure_private_dir(("state", "operator"))
        self._ensure_private_dir(("state", "operator", "inbox"))
        self._ensure_private_dir(("state", "operator", "steering"))

    @contextmanager
    def _locked(self) -> Iterator[None]:
        """Serialize mutating operations across threads and processes."""
        self._ensure_layout()
        if os.path.lexists(self.lock_path):
            st = os.lstat(self.lock_path)
            if stat.S_ISLNK(st.st_mode):
                raise OperatorInboxError(f"refusing symlink lock file: {self.lock_path}")
            if not stat.S_ISREG(st.st_mode):
                raise OperatorInboxError(f"expected regular lock file: {self.lock_path}")
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(str(self.lock_path), flags, 0o600)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise OperatorInboxError(
                    f"refusing symlink lock file: {self.lock_path}"
                ) from exc
            raise
        locked = False
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise OperatorInboxError(f"expected regular lock file: {self.lock_path}")
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
            if fcntl is not None:
                fcntl.flock(fd, fcntl.LOCK_EX)
            else:  # pragma: no cover - Windows fallback
                if os.fstat(fd).st_size == 0:
                    os.write(fd, b"\0")
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_LOCK, 1)  # type: ignore[name-defined]
            locked = True
            yield
        finally:
            if locked:
                try:
                    if fcntl is not None:
                        fcntl.flock(fd, fcntl.LOCK_UN)
                    else:  # pragma: no cover - Windows fallback
                        os.lseek(fd, 0, os.SEEK_SET)
                        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)  # type: ignore[name-defined]
                except OSError:
                    pass
            os.close(fd)

    def _assert_contained(self, path: Path) -> None:
        try:
            rel = path.relative_to(self.root)
        except ValueError as exc:
            raise OperatorInboxError("path escapes operator state directory") from exc
        if not rel.parts or any(part in ("", ".", "..") for part in rel.parts):
            raise OperatorInboxError("invalid operator state path")

    def _verify_path(
        self,
        path: Path,
        *,
        expect_exists: bool,
        expect_dir: bool = False,
    ) -> None:
        self._assert_contained(path)
        current = self.workspace
        try:
            rel_parts = path.relative_to(self.workspace).parts
        except ValueError as exc:
            raise OperatorInboxError("path escapes workspace") from exc
        for part in rel_parts[:-1]:
            current = current / part
            try:
                st = os.lstat(current)
            except FileNotFoundError as exc:
                raise OperatorInboxError(f"operator state directory missing: {current}") from exc
            if stat.S_ISLNK(st.st_mode):
                raise OperatorInboxError(f"refusing symlink directory: {current}")
            if not stat.S_ISDIR(st.st_mode):
                raise OperatorInboxError(f"expected directory: {current}")
        if os.path.lexists(path):
            st = os.lstat(path)
            if stat.S_ISLNK(st.st_mode):
                raise OperatorInboxError(f"refusing symlink target: {path.name}")
            if expect_dir:
                if not stat.S_ISDIR(st.st_mode):
                    raise OperatorInboxError(f"expected directory: {path.name}")
            elif not stat.S_ISREG(st.st_mode):
                raise OperatorInboxError(f"refusing non-regular file: {path.name}")
        elif expect_exists:
            raise OperatorInboxError(f"file not found: {path.name}")

    def _read_json(self, path: Path) -> dict[str, Any]:
        self._verify_path(path, expect_exists=True)
        flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_BINARY", 0)
        )
        try:
            fd = os.open(str(path), flags)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise OperatorInboxError(f"refusing symlink file: {path.name}") from exc
            if exc.errno == errno.ENOENT:
                raise OperatorInboxError(f"file not found: {path.name}") from exc
            raise
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise OperatorInboxError(f"refusing non-regular file: {path.name}")
            if st.st_mode & 0o077:
                raise OperatorInboxError(
                    f"record has overly permissive permissions: {path.name}"
                )
            if st.st_size > MAX_FILE_BYTES:
                raise OperatorInboxError(f"record exceeds size limit: {path.name}")
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_FILE_BYTES:
                    raise OperatorInboxError(f"record exceeds size limit: {path.name}")
                chunks.append(chunk)
        finally:
            os.close(fd)
        try:
            decoded = b"".join(chunks).decode("utf-8")
            data = json.loads(decoded)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise OperatorInboxError(f"invalid JSON record: {path.name}") from exc
        if not isinstance(data, dict):
            raise OperatorInboxError(f"record must be a JSON object: {path.name}")
        return data

    def _write_json(self, path: Path, payload: Mapping[str, Any]) -> None:
        self._assert_contained(path)
        self._verify_path(path, expect_exists=False)
        if os.path.lexists(path):
            st = os.lstat(path)
            if stat.S_ISLNK(st.st_mode):
                raise OperatorInboxError(f"refusing symlink file: {path.name}")
        try:
            encoded = (
                json.dumps(
                    payload,
                    ensure_ascii=False,
                    sort_keys=True,
                    indent=2,
                    allow_nan=False,
                ).encode("utf-8")
                + b"\n"
            )
        except (TypeError, ValueError) as exc:
            raise OperatorInboxError("record is not JSON-serializable") from exc
        if len(encoded) > MAX_FILE_BYTES:
            raise OperatorInboxError(f"record exceeds size limit: {path.name}")

        fd = -1
        tmp_path: Optional[Path] = None
        try:
            fd, tmp_name = tempfile.mkstemp(
                prefix=".tmp-", suffix=".json", dir=str(path.parent)
            )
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
            if os.path.lexists(path):
                st = os.lstat(path)
                if stat.S_ISLNK(st.st_mode):
                    raise OperatorInboxError(f"refusing symlink file: {path.name}")
            os.replace(tmp_name, path)
            tmp_path = None
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
            self._fsync_dir(path.parent)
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

    def _new_id(self, prefix: str, directory: Path) -> str:
        for _ in range(16):
            candidate = f"{prefix}_{secrets.token_hex(16)}"
            if not os.path.lexists(directory / f"{candidate}.json"):
                return candidate
        raise OperatorInboxError("unable to allocate a unique safe id")

    def _item_path(self, item_id: str) -> Path:
        _validate_item_id(item_id)
        path = self.inbox_dir / f"{item_id}.json"
        self._assert_contained(path)
        return path

    def _steering_path(self, message_id: str) -> Path:
        _validate_steering_id(message_id)
        path = self.steering_dir / f"{message_id}.json"
        self._assert_contained(path)
        return path

    # ---- parked items ---------------------------------------------------

    def park(
        self,
        *,
        title: str,
        body: str = "",
        kind: str = "operator_action",
        action_needed: str = "",
        recommendation: str = "",
        case_id: str = "",
        task_id: str = "",
        metadata: Optional[Mapping[str, Any]] = None,
    ) -> ParkedItem:
        """Record a new open item for operator attention without acting on it."""
        normalized_kind = _clean_text(kind, 64, single_line=True).lower()
        if normalized_kind not in ALLOWED_KINDS:
            raise OperatorInboxError(f"kind must be one of: {sorted(ALLOWED_KINDS)}")
        clean_title = _clean_text(title, MAX_TITLE_CHARS, single_line=True)
        if not clean_title:
            raise OperatorInboxError("title must be non-empty")
        if metadata is None:
            raw_metadata: Mapping[str, Any] = {}
        elif isinstance(metadata, Mapping):
            raw_metadata = metadata
        else:
            raise OperatorInboxError("metadata must be a mapping")
        clean_metadata = _sanitize_metadata(dict(raw_metadata))
        _metadata_size(clean_metadata)
        with self._locked():
            item_id = self._new_id("item", self.inbox_dir)
            item = ParkedItem(
                id=item_id,
                title=clean_title,
                body=_clean_text(body, MAX_BODY_CHARS),
                kind=normalized_kind,
                action_needed=_clean_text(
                    action_needed, MAX_FIELD_CHARS, single_line=True
                ),
                recommendation=_clean_text(
                    recommendation, MAX_FIELD_CHARS, single_line=True
                ),
                case_id=_clean_text(case_id, MAX_FIELD_CHARS, single_line=True),
                task_id=_clean_text(task_id, MAX_FIELD_CHARS, single_line=True),
                metadata=clean_metadata,
                status="open",
                created_at=_utc_now(),
            )
            self._write_json(self._item_path(item.id), item.to_dict())
        return item

    def list_items(self, status: Optional[str] = None) -> list[ParkedItem]:
        """List parked items newest first, optionally filtered by open/resolved."""
        if status is not None:
            if not isinstance(status, str) or status not in ITEM_STATUSES:
                raise OperatorInboxError(f"status must be one of: {sorted(ITEM_STATUSES)}")
        self._ensure_layout()
        self._verify_path(self.inbox_dir, expect_exists=True, expect_dir=True)
        items: list[ParkedItem] = []
        with os.scandir(self.inbox_dir) as entries:
            for entry in entries:
                name = entry.name
                st = os.lstat(entry.path)
                if stat.S_ISLNK(st.st_mode):
                    raise OperatorInboxError(f"refusing symlink file: {name}")
                if name.startswith("."):
                    continue
                if not name.endswith(".json"):
                    raise OperatorInboxError(f"unexpected file in inbox: {name}")
                item_id = name[:-5]
                if not _ITEM_ID_RE.fullmatch(item_id):
                    raise OperatorInboxError(f"unexpected item filename: {name}")
                if not stat.S_ISREG(st.st_mode):
                    raise OperatorInboxError(f"refusing non-regular file: {name}")
                item = ParkedItem.from_dict(self._read_json(self.inbox_dir / name))
                if item.id != item_id:
                    raise OperatorInboxError(f"item id does not match filename: {name}")
                if status is None or item.status == status:
                    items.append(item)
        items.sort(key=lambda item: (item.created_at, item.id), reverse=True)
        return items

    def get(self, item_id: str) -> ParkedItem:
        """Load one parked item by id."""
        item_id = _validate_item_id(item_id)
        self._ensure_layout()
        path = self._item_path(item_id)
        item = ParkedItem.from_dict(self._read_json(path))
        if item.id != item_id:
            raise OperatorInboxError("item id does not match requested id")
        return item

    def resolve(
        self,
        item_id: str,
        decision: str,
        note: str = "",
        actor: str = "owner",
    ) -> ParkedItem:
        """Record a single-use operator decision for an open item.

        ``approve``/``deny`` are audit labels only: this never submits a report,
        never creates an approval/authorization record, and never performs the
        parked action.
        """
        item_id = _validate_item_id(item_id)
        if not isinstance(decision, str):
            raise OperatorInboxError("decision must be a string")
        normalized_decision = decision.strip().lower()
        if normalized_decision not in ALLOWED_DECISIONS:
            raise OperatorInboxError(
                f"decision must be one of: {sorted(ALLOWED_DECISIONS)}"
            )
        clean_actor = _clean_text(actor, 120, single_line=True)
        if not clean_actor:
            raise OperatorInboxError("actor must be non-empty")
        clean_note = _clean_text(note, MAX_BODY_CHARS)
        with self._locked():
            path = self._item_path(item_id)
            item = ParkedItem.from_dict(self._read_json(path))
            if item.id != item_id:
                raise OperatorInboxError("item id does not match requested id")
            if item.status != "open":
                raise OperatorInboxError(
                    f"parked item {item_id} is already resolved "
                    f"(decision={item.decision!r}); re-resolution is rejected"
                )
            resolved = replace(
                item,
                status="resolved",
                decision=normalized_decision,
                resolution_note=clean_note,
                resolved_at=_utc_now(),
                actor=clean_actor,
            )
            self._write_json(path, resolved.to_dict())
        return resolved

    # ---- steering queue -------------------------------------------------

    def add_steering(
        self,
        text: str,
        *,
        case_id: str = "",
        task_id: str = "",
        source: str = "owner",
    ) -> SteeringMessage:
        """Queue an operator steering instruction for later one-time delivery."""
        clean_text = _clean_text(text, MAX_STEERING_CHARS)
        if not clean_text:
            raise OperatorInboxError("steering text must be non-empty")
        clean_source = _clean_text(source, 120, single_line=True)
        if not clean_source:
            raise OperatorInboxError("steering source must be non-empty")
        with self._locked():
            message_id = self._new_id("steer", self.steering_dir)
            message = SteeringMessage(
                id=message_id,
                text=clean_text,
                case_id=_clean_text(case_id, MAX_FIELD_CHARS, single_line=True),
                task_id=_clean_text(task_id, MAX_FIELD_CHARS, single_line=True),
                source=clean_source,
                status="pending",
                created_at=_utc_now(),
            )
            self._write_json(self._steering_path(message.id), message.to_dict())
        return message

    def _load_steering(self, *, include_consumed: bool) -> list[SteeringMessage]:
        self._ensure_layout()
        self._verify_path(self.steering_dir, expect_exists=True, expect_dir=True)
        messages: list[SteeringMessage] = []
        with os.scandir(self.steering_dir) as entries:
            for entry in entries:
                name = entry.name
                st = os.lstat(entry.path)
                if stat.S_ISLNK(st.st_mode):
                    raise OperatorInboxError(f"refusing symlink file: {name}")
                if name.startswith("."):
                    continue
                if not name.endswith(".json"):
                    raise OperatorInboxError(f"unexpected file in steering queue: {name}")
                message_id = name[:-5]
                if not _STEERING_ID_RE.fullmatch(message_id):
                    raise OperatorInboxError(f"unexpected steering filename: {name}")
                if not stat.S_ISREG(st.st_mode):
                    raise OperatorInboxError(f"refusing non-regular file: {name}")
                message = SteeringMessage.from_dict(
                    self._read_json(self.steering_dir / name)
                )
                if message.id != message_id:
                    raise OperatorInboxError(
                        f"steering id does not match filename: {name}"
                    )
                if include_consumed or message.status == "pending":
                    messages.append(message)
        messages.sort(key=lambda msg: (msg.created_at, msg.id))
        return messages

    def list_steering(
        self, include_consumed: bool = False
    ) -> list[SteeringMessage]:
        """List steering messages; pending only unless consumed history is requested."""
        messages = self._load_steering(include_consumed=include_consumed)
        messages.sort(key=lambda msg: (msg.created_at, msg.id), reverse=True)
        return messages

    @staticmethod
    def _steering_matches(
        message: SteeringMessage,
        case_id: Optional[str],
        task_id: Optional[str],
    ) -> bool:
        # Empty scopes on a message are global wildcards; non-empty scopes must match.
        if case_id is not None and message.case_id and message.case_id != case_id:
            return False
        if task_id is not None and message.task_id and message.task_id != task_id:
            return False
        return True

    def drain_steering(
        self,
        case_id: Optional[str] = None,
        task_id: Optional[str] = None,
    ) -> list[SteeringMessage]:
        """Atomically claim pending matching messages and mark them consumed.

        Matching is FIFO.  A message with an empty case_id/task_id is global and
        matches any requested scope; a non-empty scope must equal the request.
        If both filters are ``None``, all pending messages are drained.
        """
        if case_id is not None and not isinstance(case_id, str):
            raise OperatorInboxError("case_id must be a string or None")
        if task_id is not None and not isinstance(task_id, str):
            raise OperatorInboxError("task_id must be a string or None")
        with self._locked():
            pending = self._load_steering(include_consumed=False)
            selected = [
                message
                for message in pending
                if self._steering_matches(message, case_id, task_id)
            ]
            if not selected:
                return []
            now = _utc_now()
            delivered: list[SteeringMessage] = []
            for message in selected:
                consumed = replace(message, status="consumed", consumed_at=now)
                self._write_json(
                    self._steering_path(consumed.id), consumed.to_dict()
                )
                delivered.append(consumed)
            return delivered

    # ---- status summary -------------------------------------------------

    def summarize(self) -> dict[str, int]:
        """Return open/resolved item counts and pending steering count."""
        items = self.list_items()
        pending_steering = self.list_steering(include_consumed=False)
        return {
            "open": sum(1 for item in items if item.status == "open"),
            "resolved": sum(1 for item in items if item.status == "resolved"),
            "pending_steering": len(pending_steering),
        }


__all__ = [
    "ALLOWED_DECISIONS",
    "ALLOWED_KINDS",
    "MAX_BODY_CHARS",
    "MAX_FIELD_CHARS",
    "MAX_FILE_BYTES",
    "MAX_METADATA_BYTES",
    "MAX_STEERING_CHARS",
    "MAX_TITLE_CHARS",
    "OperatorInbox",
    "OperatorInboxError",
    "ParkedItem",
    "SteeringMessage",
]
