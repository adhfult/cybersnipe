"""Automatic, fail-closed remediation queue wiring for confirmed findings.

This module bridges finding verification / verified fix packets and the
authorization-gated :mod:`bounty_hunter.security.remediation` workflow.  It is
intentionally conservative:

- A per-finding request/result artifact is stored under
  ``<case_dir>/remediation/<finding_id>/`` with symlink-safe, atomic, bounded,
  redacted JSON writes.
- Owner-approved remediation grants are only read from explicit paths inside
  the workspace/case boundary or from conventional grant directories under the
  case and workspace.  Grants for other findings are ignored; an expired,
  malformed, mismatched, or ambiguous grant for the target finding fails closed
  and records a redacted blocker.
- Missing grants or a not-yet-available fix packet only record a pending
  request; they never fail the hunt pipeline and never trigger a workflow run.
- Automatic processing uses ``RemediationWorkflow.run(..., apply=False)``
  (dry-run clone/test/commit) unless the caller explicitly opts in *and* the
  validated grant itself allows pushing.  Opening a PR still additionally
  requires the grant's ``allow_open_pr`` and a GitHub ``https`` repository URL.
- No live target is ever contacted or modified, and no public report is ever
  submitted here.
"""

from __future__ import annotations

import json
import os
import re
import stat
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Optional

from bounty_hunter.security import fix_guard
from bounty_hunter.security import remediation as remediation_module
from bounty_hunter.security.remediation import (
    MAX_GRANT_BYTES,
    RemediationError,
    RemediationGrant,
)
from bounty_hunter.tools.sdk.base import redact_secrets

SCHEMA_VERSION = 1
REMEDIATION_DIRNAME = "remediation"
REQUEST_NAME = "request.json"
RESULT_NAME = "result.json"
REPORT_DIRNAME = "report"
REPORT_FILE_NAME = "remediation-report.json"

MAX_REQUEST_BYTES = 128 * 1024
MAX_RESULT_BYTES = 256 * 1024
MAX_STORED_JSON_BYTES = 512 * 1024
MAX_GRANT_FILES = 100
MAX_REASON_CHARS = 500
MAX_FIELD_CHARS = 500
MAX_LIST_ITEMS = 100

REQUEST_STATUSES = frozenset({"pending", "blocked", "processed"})
GRANT_STATUSES = frozenset(
    {"matched", "missing", "invalid", "expired", "mismatch", "ambiguous"}
)
BLOCKING_GRANT_STATUSES = frozenset({"invalid", "expired", "mismatch", "ambiguous"})

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")


class RemediationQueueError(ValueError):
    """A queue path, request, result, or grant lookup violated safety rules."""


@dataclass(frozen=True)
class GrantMatch:
    """Result of looking up an owner-approved grant for one finding."""

    grant: Optional[RemediationGrant] = None
    status: str = "missing"
    reason: str = ""
    source: str = ""


@dataclass
class RemediationRequest:
    """Durable, redacted remediation request for one finding."""

    request_id: str
    case_id: str
    finding_id: str
    status: str = "pending"
    grant_status: str = "missing"
    blocker: str = ""
    fix_packet: bool = False
    outcome: dict[str, Any] = field(default_factory=dict)
    created_at: str = ""
    updated_at: str = ""
    schema: int = SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "request_id": self.request_id,
            "case_id": self.case_id,
            "finding_id": self.finding_id,
            "status": self.status,
            "grant_status": self.grant_status,
            "blocker": self.blocker,
            "fix_packet": self.fix_packet,
            "outcome": _sanitize_outcome(self.outcome),
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "RemediationRequest":
        if not isinstance(data, Mapping):
            raise RemediationQueueError("remediation request must be a JSON object")
        schema = data.get("schema", SCHEMA_VERSION)
        if type(schema) is not int or schema != SCHEMA_VERSION:
            raise RemediationQueueError("unsupported remediation request schema")
        fid = _validate_id(data.get("finding_id"), "finding_id")
        cid = _validate_id(data.get("case_id"), "case_id")
        status = data.get("status", "pending")
        if status not in REQUEST_STATUSES:
            raise RemediationQueueError("invalid remediation request status")
        grant_status = data.get("grant_status", "missing")
        if grant_status not in GRANT_STATUSES:
            raise RemediationQueueError("invalid remediation grant status")
        request_id = data.get("request_id", f"rem:{cid}:{fid}")
        if not isinstance(request_id, str) or not request_id.strip() or len(request_id) > 256:
            raise RemediationQueueError("invalid remediation request id")
        blocker = _sanitize_reason(data.get("blocker", ""))
        outcome = data.get("outcome", {})
        if not isinstance(outcome, Mapping):
            outcome = {}
        created_at = str(data.get("created_at") or "")
        updated_at = str(data.get("updated_at") or "")
        return cls(
            request_id=request_id,
            case_id=cid,
            finding_id=fid,
            status=str(status),
            grant_status=str(grant_status),
            blocker=blocker,
            fix_packet=data.get("fix_packet") is True,
            outcome=_sanitize_outcome(outcome),
            created_at=created_at,
            updated_at=updated_at,
            schema=SCHEMA_VERSION,
        )


@dataclass
class RemediationProcessResult:
    """Outcome of one queue processing attempt."""

    finding_id: str
    case_id: str
    status: str
    request: RemediationRequest
    grant_status: str = "missing"
    blocker: str = ""
    reason: str = ""
    outcome: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": SCHEMA_VERSION,
            "finding_id": self.finding_id,
            "case_id": self.case_id,
            "status": self.status,
            "grant_status": self.grant_status,
            "blocker": _sanitize_reason(self.blocker),
            "reason": _sanitize_reason(self.reason),
            "outcome": _sanitize_outcome(self.outcome),
        }


def _utc_now() -> str:
    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


def _safe_now(now: Optional[datetime]) -> datetime:
    current = now or datetime.now(timezone.utc)
    if not isinstance(current, datetime) or current.tzinfo is None:
        raise RemediationQueueError("time must be a timezone-aware datetime")
    return current.astimezone(timezone.utc)


def _validate_id(value: Any, name: str) -> str:
    if not isinstance(value, str) or not _ID_RE.fullmatch(value) or value in (".", ".."):
        raise RemediationQueueError(f"invalid {name}")
    return value


def _sanitize_reason(value: Any, limit: int = MAX_REASON_CHARS) -> str:
    """Normalize, redact, and bound untrusted text for persisted blockers/notes."""
    if value is None:
        return ""
    text = value if isinstance(value, str) else str(value)
    text = text.replace("\r", " ").replace("\n", " ").replace("\x00", " ")
    text = "".join(ch for ch in text if ord(ch) >= 32 and ord(ch) != 127)
    text = re.sub(r"\s+", " ", text).strip()
    text = redact_secrets(text)
    text = re.sub(r"(?i)\b(https?://)[^/\s:@]+:[^/\s@]+@", r"\1<redacted>@", text)
    text = re.sub(
        r"(?i)\b(authorization|proxy-authorization)\b\s*[:=]\s*"
        r"(?:bearer|basic|token|digest)?\s*[^\s,;]+",
        r"\1=<redacted>",
        text,
    )
    text = re.sub(r"(?i)\bbearer\s+[A-Za-z0-9._~+/-]{8,}=*", "Bearer <redacted>", text)
    text = re.sub(
        r"(?i)\b(api[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|"
        r"token|secret|client[_-]?secret|password|passwd|private[_-]?key|"
        r"cookie|session[_-]?id)\b\s*[:=]\s*(?:\"[^\"]*\"|'[^']*'|\S+)",
        r"\1=<redacted>",
        text,
    )
    return text[: max(0, int(limit))]


def _sanitize_outcome(value: Any, *, depth: int = 0) -> dict[str, Any]:
    """Bound and redact an outcome mapping before it is persisted."""
    if not isinstance(value, Mapping) or depth > 2:
        return {}
    cleaned: dict[str, Any] = {}
    for raw_key, raw_item in list(value.items())[:50]:
        key = _sanitize_reason(raw_key, 80)
        if not key:
            continue
        if isinstance(raw_item, bool) or raw_item is None:
            cleaned[key] = raw_item
        elif isinstance(raw_item, int) and not isinstance(raw_item, bool):
            cleaned[key] = raw_item
        elif isinstance(raw_item, str):
            cleaned[key] = _sanitize_reason(raw_item, MAX_FIELD_CHARS)
        elif isinstance(raw_item, Mapping):
            if depth < 1:
                cleaned[key] = _sanitize_outcome(raw_item, depth=depth + 1)
        elif isinstance(raw_item, (list, tuple)):
            items: list[Any] = []
            for entry in list(raw_item)[:MAX_LIST_ITEMS]:
                if isinstance(entry, (str, int, bool)) and not isinstance(entry, float):
                    items.append(_sanitize_reason(entry, MAX_FIELD_CHARS))
            cleaned[key] = items
    return cleaned


def _lstat(path: Path) -> Optional[os.stat_result]:
    try:
        return os.lstat(path)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise RemediationQueueError("unable to inspect path") from exc


def _ensure_safe_dir(root: Path, parts: tuple[str, ...]) -> Path:
    root_info = _lstat(root)
    if root_info is None or stat.S_ISLNK(root_info.st_mode) or not stat.S_ISDIR(root_info.st_mode):
        raise RemediationQueueError("refusing unsafe or missing root directory")
    current = root
    for part in parts:
        if (
            not isinstance(part, str)
            or not part
            or part in (".", "..")
            or "/" in part
            or "\\" in part
            or "\x00" in part
        ):
            raise RemediationQueueError("unsafe remediation directory component")
        current = current / part
        info = _lstat(current)
        if info is None:
            try:
                os.mkdir(current, 0o700)
            except FileExistsError:
                pass
            info = _lstat(current)
        if info is None or stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise RemediationQueueError("refusing unsafe remediation directory")
    return current


def _read_bounded_regular(path: Path, max_bytes: int) -> bytes:
    info = _lstat(path)
    if info is None:
        raise RemediationQueueError("file not found")
    if stat.S_ISLNK(info.st_mode):
        raise RemediationQueueError("refusing symlink file")
    if not stat.S_ISREG(info.st_mode):
        raise RemediationQueueError("refusing non-regular file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise RemediationQueueError("cannot open file") from exc
    try:
        fd_info = os.fstat(fd)
        if not stat.S_ISREG(fd_info.st_mode):
            raise RemediationQueueError("refusing non-regular file")
        if fd_info.st_size > max_bytes:
            raise RemediationQueueError("file is too large")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise RemediationQueueError("file is too large")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _read_json(path: Path, max_bytes: int) -> dict[str, Any]:
    data = _read_bounded_regular(path, max_bytes)
    try:
        parsed = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise RemediationQueueError("file is not valid JSON") from exc
    if not isinstance(parsed, dict):
        raise RemediationQueueError("JSON file must be an object")
    return parsed


def _atomic_write_json(path: Path, payload: Mapping[str, Any], *, max_bytes: int) -> None:
    try:
        data = json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    except (TypeError, ValueError) as exc:
        raise RemediationQueueError("payload is not valid JSON") from exc
    encoded = data.encode("utf-8")
    if len(encoded) > max_bytes:
        raise RemediationQueueError("JSON payload exceeds size limit")
    parent = path.parent
    parent_info = _lstat(parent)
    if parent_info is None or stat.S_ISLNK(parent_info.st_mode) or not stat.S_ISDIR(parent_info.st_mode):
        raise RemediationQueueError("refusing unsafe target directory")
    if os.path.lexists(path):
        target_info = _lstat(path)
        if (
            target_info is None
            or stat.S_ISLNK(target_info.st_mode)
            or not stat.S_ISREG(target_info.st_mode)
        ):
            raise RemediationQueueError("refusing unsafe JSON target")
    try:
        fd, tmp_name = tempfile.mkstemp(prefix=".tmp-remediation-", dir=str(parent))
    except OSError as exc:
        raise RemediationQueueError("cannot create temporary file") from exc
    try:
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
        with os.fdopen(fd, "wb") as handle:
            handle.write(encoded)
            handle.flush()
            try:
                os.fsync(handle.fileno())
            except OSError:
                pass
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _allowed_roots(
    workspace: Optional[Path | str], case_dir: Optional[Path | str]
) -> list[Path]:
    roots: list[Path] = []
    for value in (case_dir, workspace):
        if value is None:
            continue
        raw = Path(value).expanduser()
        try:
            resolved = raw.resolve(strict=False)
        except OSError:
            resolved = raw
        if resolved not in roots:
            roots.append(resolved)
    return roots


def _candidate_under_roots(
    candidate: Path | str,
    roots: list[Path],
    *,
    base: Optional[Path] = None,
) -> tuple[Path, Path]:
    raw = Path(candidate).expanduser()
    if not raw.is_absolute() and base is not None:
        raw = base / raw
    absolute = Path(os.path.normpath(os.path.abspath(str(raw))))
    for root in roots:
        root_abs = Path(os.path.normpath(os.path.abspath(str(root))))
        try:
            absolute.relative_to(root_abs)
        except ValueError:
            continue
        return absolute, root_abs
    raise RemediationQueueError("path is outside workspace/case boundary")


def _check_no_symlink_components(path: Path, root: Path, *, must_exist: bool) -> Path:
    try:
        rel = path.relative_to(root)
    except ValueError as exc:
        raise RemediationQueueError("path escapes allowed root") from exc
    if not rel.parts or any(part in ("", ".", "..") for part in rel.parts):
        raise RemediationQueueError("unsafe relative path")
    current = root
    for index, part in enumerate(rel.parts):
        current = current / part
        info = _lstat(current)
        if info is None:
            if must_exist:
                raise RemediationQueueError("path not found")
            return current
        if stat.S_ISLNK(info.st_mode):
            raise RemediationQueueError("refusing symlink path component")
        if index < len(rel.parts) - 1 and not stat.S_ISDIR(info.st_mode):
            raise RemediationQueueError("path component is not a directory")
    return current


def _relative_source_name(path: Path, roots: list[Path]) -> str:
    absolute = Path(os.path.normpath(os.path.abspath(str(path))))
    for root in roots:
        try:
            return absolute.relative_to(root).as_posix()
        except ValueError:
            continue
    return path.name


def _peek_grant_finding_id(path: Path) -> tuple[Optional[str], Optional[str]]:
    """Return (finding_id, error_reason) by safely peeking at a bounded grant."""
    try:
        raw = _read_json(path, MAX_GRANT_BYTES)
    except RemediationQueueError as exc:
        return None, _sanitize_reason(f"invalid remediation grant: {exc}")
    finding_id = raw.get("finding_id")
    if isinstance(finding_id, str):
        return finding_id, None
    return None, "invalid remediation grant: missing finding_id"


def _grant_error_status(exc: RemediationError) -> str:
    message = str(exc).lower()
    if "expired" in message:
        return "expired"
    return "invalid"


def _grant_error_reason(exc: Exception) -> str:
    return _sanitize_reason(f"invalid remediation grant: {exc}")


def _load_and_match_grant_file(
    path: Path,
    finding_id: str,
    *,
    now: Optional[datetime],
) -> tuple[Optional[RemediationGrant], str, str]:
    """Return (grant, status, reason) for a regular grant file already contained."""
    try:
        grant = remediation_module.load_grant_file(path, now=now)
    except RemediationError as exc:
        return None, _grant_error_status(exc), _grant_error_reason(exc)
    except OSError:
        return None, "invalid", "invalid remediation grant: unreadable file"
    except Exception as exc:  # pragma: no cover - defensive fail closed
        return None, "invalid", f"invalid remediation grant: {type(exc).__name__}"
    if grant.finding_id != finding_id:
        return None, "mismatch", "remediation grant finding_id does not match finding"
    try:
        grant.check_expiry(_safe_now(now))
    except RemediationError as exc:
        return None, _grant_error_status(exc), _grant_error_reason(exc)
    return grant, "matched", ""


def find_matching_grant(
    finding_id: str,
    *,
    workspace: Optional[Path | str] = None,
    case_dir: Optional[Path | str] = None,
    grant_path: Optional[Path | str] = None,
    grants_dir: Optional[Path | str] = None,
    now: Optional[datetime] = None,
) -> GrantMatch:
    """Locate and validate an owner-approved remediation grant for a finding.

    Explicit ``grant_path`` and ``grants_dir`` values must be inside the given
    workspace or case directory.  Conventional directories searched when no
    explicit path/dir is provided (or in addition to a conventional lookup):
    ``<case>/remediation/grants``, ``<case>/grants``,
    ``<workspace>/state/remediation/grants``, ``<workspace>/remediation/grants``,
    and ``<workspace>/grants``.
    """
    try:
        fid = _validate_id(finding_id, "finding_id")
    except RemediationQueueError as exc:
        return GrantMatch(status="invalid", reason=str(exc))
    roots = _allowed_roots(workspace, case_dir)
    if not roots:
        return GrantMatch(
            status="invalid",
            reason="remediation grant lookup requires a workspace or case boundary",
        )
    base = roots[0]
    current = _safe_now(now)

    if grant_path is not None:
        try:
            candidate, root = _candidate_under_roots(grant_path, roots, base=base)
            candidate = _check_no_symlink_components(candidate, root, must_exist=False)
        except RemediationQueueError as exc:
            return GrantMatch(
                status="invalid",
                reason=_sanitize_reason(f"invalid remediation grant path: {exc}"),
            )
        info = _lstat(candidate)
        if info is None:
            return GrantMatch(status="missing", reason="remediation grant not found")
        if stat.S_ISLNK(info.st_mode):
            return GrantMatch(status="invalid", reason="remediation grant must not be a symlink")
        if not stat.S_ISREG(info.st_mode):
            return GrantMatch(status="invalid", reason="remediation grant must be a regular file")
        grant, status, reason = _load_and_match_grant_file(candidate, fid, now=current)
        if grant is not None and status == "matched":
            return GrantMatch(
                grant=grant,
                status="matched",
                source=_relative_source_name(candidate, roots),
            )
        return GrantMatch(status=status, reason=reason)

    candidate_dirs: list[Path] = []
    invalid_reasons: list[str] = []
    if grants_dir is not None:
        try:
            candidate, root = _candidate_under_roots(grants_dir, roots, base=base)
            candidate = _check_no_symlink_components(candidate, root, must_exist=False)
        except RemediationQueueError as exc:
            return GrantMatch(
                status="invalid",
                reason=_sanitize_reason(f"invalid remediation grant directory: {exc}"),
            )
        info = _lstat(candidate)
        if info is None:
            return GrantMatch(status="missing", reason="remediation grant directory not found")
        if stat.S_ISLNK(info.st_mode):
            return GrantMatch(status="invalid", reason="remediation grant directory must not be a symlink")
        if not stat.S_ISDIR(info.st_mode):
            return GrantMatch(status="invalid", reason="remediation grant directory is not a directory")
        candidate_dirs.append(candidate)

    conventional: list[Path] = []
    if case_dir is not None:
        case_root = Path(case_dir).expanduser().resolve(strict=False)
        conventional.extend(
            [
                case_root / "remediation" / "grants",
                case_root / "grants",
            ]
        )
    if workspace is not None:
        ws_root = Path(workspace).expanduser().resolve(strict=False)
        conventional.extend(
            [
                ws_root / "state" / "remediation" / "grants",
                ws_root / "remediation" / "grants",
                ws_root / "grants",
            ]
        )
    seen_dirs: set[str] = set()
    for directory in conventional:
        key = os.path.normpath(os.path.abspath(str(directory)))
        if key in seen_dirs:
            continue
        seen_dirs.add(key)
        info = _lstat(directory)
        if info is None:
            continue
        if stat.S_ISLNK(info.st_mode):
            invalid_reasons.append("remediation grant directory must not be a symlink")
            continue
        if not stat.S_ISDIR(info.st_mode):
            invalid_reasons.append("remediation grant path is not a directory")
            continue
        try:
            _candidate_under_roots(directory, roots)
            matched_root = next(
                r
                for r in roots
                if os.path.normpath(os.path.abspath(str(directory))).startswith(
                    os.path.normpath(os.path.abspath(str(r))) + os.sep
                )
            )
            _check_no_symlink_components(directory, matched_root, must_exist=True)
        except (RemediationQueueError, StopIteration):
            invalid_reasons.append("remediation grant directory is outside allowed boundary")
            continue
        candidate_dirs.append(directory)

    matches: list[tuple[RemediationGrant, Path]] = []
    expired_reasons: list[str] = []
    invalid_local: list[str] = invalid_reasons
    seen_files = 0
    for directory in candidate_dirs:
        try:
            names = sorted(os.listdir(directory))
        except OSError:
            invalid_local.append("cannot list remediation grant directory")
            continue
        for name in names:
            if not name.endswith(".json"):
                continue
            if seen_files >= MAX_GRANT_FILES:
                invalid_local.append("too many remediation grant files")
                break
            seen_files += 1
            path = directory / name
            info = _lstat(path)
            if info is None:
                continue
            if stat.S_ISLNK(info.st_mode):
                invalid_local.append("remediation grant must not be a symlink")
                continue
            if not stat.S_ISREG(info.st_mode):
                invalid_local.append("remediation grant must be a regular file")
                continue
            peek_fid, peek_error = _peek_grant_finding_id(path)
            if peek_fid is not None and _ID_RE.fullmatch(peek_fid) and peek_fid != fid:
                continue
            if peek_error and peek_fid is None:
                # A malformed file cannot be attributed to another finding.
                invalid_local.append(peek_error)
                continue
            grant, status, reason = _load_and_match_grant_file(path, fid, now=current)
            if grant is not None and status == "matched":
                matches.append((grant, path))
            elif status == "expired":
                expired_reasons.append(reason)
            elif status == "mismatch":
                # Valid grant explicitly names another finding: ignore.
                continue
            else:
                invalid_local.append(reason or "invalid remediation grant")
        if len(matches) > 1:
            break

    if len(matches) == 1:
        grant, path = matches[0]
        return GrantMatch(
            grant=grant,
            status="matched",
            source=_relative_source_name(path, roots),
        )
    if len(matches) > 1:
        return GrantMatch(
            status="ambiguous",
            reason="multiple matching remediation grants found",
        )
    if expired_reasons:
        return GrantMatch(status="expired", reason=expired_reasons[0])
    if invalid_local:
        return GrantMatch(status="invalid", reason=invalid_local[0])
    return GrantMatch(status="missing", reason="no matching remediation grant")


def _find_fix_packet_state(finding_dir: Path) -> tuple[bool, bool, str]:
    """Return (packet_present, verified, error_reason)."""
    artifacts = (
        finding_dir / fix_guard.FIX_NAME,
        finding_dir / fix_guard.PATCH_NAME,
        finding_dir / fix_guard.TEST_DIR,
    )
    present = any(os.path.lexists(path) for path in artifacts)
    if not present:
        return False, False, ""
    try:
        fix_guard.verify_fix(finding_dir)
    except (fix_guard.FixError, OSError, ValueError) as exc:
        return True, False, _sanitize_reason(f"fix packet invalid: {exc}")
    return True, True, ""


def build_request_for_finding(
    case_dir: Path | str,
    finding_dir: Optional[Path | str] = None,
    *,
    finding_id: Optional[str] = None,
    case_id: str = "",
    status: str = "pending",
    grant_status: str = "missing",
    blocker: str = "",
    fix_packet: bool = False,
    outcome: Optional[Mapping[str, Any]] = None,
    now: Optional[datetime] = None,
) -> RemediationRequest:
    """Build a bounded, redacted remediation request for a finding."""
    cdir = Path(case_dir).expanduser()
    fdir = Path(finding_dir).expanduser() if finding_dir is not None else None
    raw_fid = finding_id or (fdir.name if fdir is not None else "")
    fid = _validate_id(raw_fid, "finding_id")
    raw_cid = case_id or cdir.name
    cid = _validate_id(raw_cid, "case_id")
    if status not in REQUEST_STATUSES:
        raise RemediationQueueError("invalid remediation request status")
    if grant_status not in GRANT_STATUSES:
        raise RemediationQueueError("invalid remediation grant status")
    stamp = _utc_now() if now is None else _safe_now(now).isoformat(timespec="microseconds").replace("+00:00", "Z")
    return RemediationRequest(
        request_id=f"rem:{cid}:{fid}",
        case_id=cid,
        finding_id=fid,
        status=status,
        grant_status=grant_status,
        blocker=_sanitize_reason(blocker),
        fix_packet=bool(fix_packet),
        outcome=_sanitize_outcome(outcome or {}),
        created_at=stamp,
        updated_at=stamp,
        schema=SCHEMA_VERSION,
    )


def apply_opt_in_from_config(config: Any) -> bool:
    """Return True only if an explicit boolean apply opt-in is configured.

    Safe default is False.  Accepted keys under ``pipeline.remediation``:
    ``auto_apply`` (primary), ``apply``, or ``allow_apply``.  A flat
    ``pipeline.remediation_auto_apply`` key is also accepted.  Only literal
    boolean True enables delivery; truthy strings are ignored.
    """
    pipeline = getattr(config, "pipeline", None) if config is not None else None
    if not isinstance(pipeline, Mapping):
        return False
    rem = pipeline.get("remediation")
    if isinstance(rem, Mapping):
        for key in ("auto_apply", "apply", "allow_apply"):
            if rem.get(key) is True:
                return True
    if pipeline.get("remediation_auto_apply") is True:
        return True
    return False


class RemediationQueue:
    """File-backed, idempotent remediation request queue for one case."""

    def __init__(
        self,
        case_dir: Path | str,
        *,
        workspace: Optional[Path | str] = None,
        grant_path: Optional[Path | str] = None,
        grants_dir: Optional[Path | str] = None,
        now: Optional[Callable[[], datetime]] = None,
        workflow_factory: Optional[Callable[[], Any]] = None,
        sandbox_factory: Optional[Callable[[Any], Any]] = None,
    ) -> None:
        raw_case = Path(case_dir).expanduser()
        info = _lstat(raw_case)
        if info is None or stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise RemediationQueueError("case_dir must be an existing non-symlink directory")
        self.case_dir = raw_case.resolve()
        self.case_id = _validate_id(self.case_dir.name, "case_id")
        self.workspace: Optional[Path] = None
        if workspace is not None:
            ws = Path(workspace).expanduser()
            ws_info = _lstat(ws)
            if ws_info is None or stat.S_ISLNK(ws_info.st_mode) or not stat.S_ISDIR(ws_info.st_mode):
                raise RemediationQueueError("workspace must be an existing non-symlink directory")
            self.workspace = ws.resolve()
        self.grant_path = Path(grant_path).expanduser() if grant_path is not None else None
        self.grants_dir = Path(grants_dir).expanduser() if grants_dir is not None else None
        self._now_fn = now or (lambda: datetime.now(timezone.utc))
        self._workflow_factory = workflow_factory
        self._sandbox_factory = sandbox_factory

    @property
    def root(self) -> Path:
        return self.case_dir / REMEDIATION_DIRNAME

    def _finding_root(self, finding_id: str, *, create: bool) -> Path:
        fid = _validate_id(finding_id, "finding_id")
        if not create:
            info = _lstat(self.root)
            if info is None or stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                raise RemediationQueueError("no remediation directory")
            path = self.root / fid
            path_info = _lstat(path)
            if path_info is None or stat.S_ISLNK(path_info.st_mode) or not stat.S_ISDIR(path_info.st_mode):
                raise RemediationQueueError("no remediation finding directory")
            return path
        return _ensure_safe_dir(self.case_dir, (REMEDIATION_DIRNAME, fid))

    def request_path(self, finding_id: str) -> Path:
        return self._finding_root(finding_id, create=True) / REQUEST_NAME

    def result_path(self, finding_id: str) -> Path:
        return self._finding_root(finding_id, create=True) / RESULT_NAME

    def report_dir(self, finding_id: str) -> Path:
        return self._finding_root(finding_id, create=True) / REPORT_DIRNAME

    def load_request(self, finding_id: str) -> Optional[RemediationRequest]:
        fid = _validate_id(finding_id, "finding_id")
        try:
            root = self._finding_root(fid, create=False)
        except RemediationQueueError:
            return None
        path = root / REQUEST_NAME
        info = _lstat(path)
        if info is None:
            return None
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise RemediationQueueError("refusing unsafe remediation request file")
        return RemediationRequest.from_dict(_read_json(path, MAX_REQUEST_BYTES))

    def load_result(self, finding_id: str) -> Optional[dict[str, Any]]:
        fid = _validate_id(finding_id, "finding_id")
        try:
            root = self._finding_root(fid, create=False)
        except RemediationQueueError:
            return None
        path = root / RESULT_NAME
        info = _lstat(path)
        if info is None:
            return None
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise RemediationQueueError("refusing unsafe remediation result file")
        return _read_json(path, MAX_RESULT_BYTES)

    def _save_request(self, request: RemediationRequest) -> RemediationRequest:
        path = self.request_path(request.finding_id)
        existing = self.load_request(request.finding_id)
        if existing is not None:
            old = existing.to_dict()
            new = request.to_dict()
            old.pop("updated_at", None)
            new.pop("updated_at", None)
            old.pop("created_at", None)
            new.pop("created_at", None)
            if old == new:
                return existing
            request.created_at = existing.created_at or request.created_at
        request.updated_at = _utc_now()
        _atomic_write_json(path, request.to_dict(), max_bytes=MAX_REQUEST_BYTES)
        return request

    def _stage_request(
        self,
        finding_id: str,
        *,
        case_id: str,
        status: str,
        grant_status: str,
        blocker: str = "",
        fix_packet: bool = False,
        outcome: Optional[Mapping[str, Any]] = None,
    ) -> RemediationRequest:
        existing = self.load_request(finding_id)
        if existing is not None and existing.status in ("processed", "blocked"):
            return existing
        if existing is None:
            request = build_request_for_finding(
                self.case_dir,
                finding_id=finding_id,
                case_id=case_id,
                status=status,
                grant_status=grant_status,
                blocker=blocker,
                fix_packet=fix_packet,
                outcome=outcome,
                now=self._now_fn(),
            )
        else:
            request = RemediationRequest(
                request_id=existing.request_id,
                case_id=existing.case_id,
                finding_id=existing.finding_id,
                status=status,
                grant_status=grant_status,
                blocker=_sanitize_reason(blocker),
                fix_packet=bool(fix_packet),
                outcome=_sanitize_outcome(outcome or {}),
                created_at=existing.created_at,
                updated_at=existing.updated_at,
                schema=SCHEMA_VERSION,
            )
        return self._save_request(request)

    def _save_result(
        self,
        *,
        finding_id: str,
        case_id: str,
        status: str,
        grant_status: str,
        blocker: str,
        reason: str,
        outcome: Mapping[str, Any],
    ) -> Mapping[str, Any]:
        path = self.result_path(finding_id)
        payload = {
            "schema": SCHEMA_VERSION,
            "finding_id": finding_id,
            "case_id": case_id,
            "status": status,
            "grant_status": grant_status,
            "blocker": _sanitize_reason(blocker),
            "reason": _sanitize_reason(reason),
            "outcome": _sanitize_outcome(outcome),
        }
        existing = None
        if os.path.lexists(path):
            existing = _read_json(path, MAX_RESULT_BYTES)
            comparable_old = {k: v for k, v in existing.items() if k not in ("updated_at", "created_at")}
            if comparable_old == payload:
                return existing
        stamp = _utc_now()
        payload["created_at"] = (existing or {}).get("created_at") or stamp
        payload["updated_at"] = stamp
        _atomic_write_json(path, payload, max_bytes=MAX_RESULT_BYTES)
        return payload

    def find_matching_grant(
        self,
        finding_id: str,
        *,
        grant_path: Optional[Path | str] = None,
        grants_dir: Optional[Path | str] = None,
        now: Optional[datetime] = None,
    ) -> GrantMatch:
        return find_matching_grant(
            finding_id,
            workspace=self.workspace,
            case_dir=self.case_dir,
            grant_path=grant_path if grant_path is not None else self.grant_path,
            grants_dir=grants_dir if grants_dir is not None else self.grants_dir,
            now=now if now is not None else self._now_fn(),
        )

    def _new_workflow(self) -> Any:
        if self._workflow_factory is not None:
            return self._workflow_factory()
        if self._sandbox_factory is not None:
            return remediation_module.RemediationWorkflow(
                sandbox_factory=self._sandbox_factory
            )
        return remediation_module.RemediationWorkflow()

    def _resolve_finding_dir(
        self, finding_dir: Optional[Path | str], finding_id: Optional[str]
    ) -> tuple[Path, str]:
        fid = _validate_id(finding_id or ("F-001" if finding_dir is None else Path(finding_dir).name), "finding_id")
        if finding_dir is None:
            candidate = self.case_dir / "findings" / fid
        else:
            raw = Path(finding_dir).expanduser()
            if not raw.is_absolute():
                raw = self.case_dir / raw
            candidate = Path(os.path.normpath(os.path.abspath(str(raw))))
        try:
            contained = _check_no_symlink_components(candidate, self.case_dir, must_exist=True)
        except RemediationQueueError as exc:
            raise RemediationQueueError("finding directory must be safely contained in case_dir") from exc
        info = _lstat(contained)
        if info is None or stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise RemediationQueueError("finding_dir must be an existing non-symlink directory")
        if contained.name != fid:
            raise RemediationQueueError("finding_id does not match finding directory name")
        return contained, fid

    def _result_from_existing(
        self,
        request: RemediationRequest,
        existing_result: Optional[Mapping[str, Any]],
    ) -> RemediationProcessResult:
        if isinstance(existing_result, Mapping):
            status = str(existing_result.get("status") or request.status)
            grant_status = str(existing_result.get("grant_status") or request.grant_status)
            blocker = _sanitize_reason(existing_result.get("blocker") or request.blocker)
            reason = _sanitize_reason(existing_result.get("reason") or "")
            outcome = _sanitize_outcome(existing_result.get("outcome") or request.outcome)
        else:
            status = request.status
            grant_status = request.grant_status
            blocker = request.blocker
            reason = ""
            outcome = request.outcome
        return RemediationProcessResult(
            finding_id=request.finding_id,
            case_id=request.case_id,
            status=status,
            request=request,
            grant_status=grant_status,
            blocker=blocker,
            reason=reason,
            outcome=outcome,
        )

    def process_finding(
        self,
        finding_dir: Optional[Path | str] = None,
        *,
        finding_id: Optional[str] = None,
        case_id: str = "",
        apply: bool = False,
        grant_path: Optional[Path | str] = None,
        grants_dir: Optional[Path | str] = None,
        now: Optional[datetime] = None,
    ) -> RemediationProcessResult:
        """Create/update the request and process it when grant + fix packet exist.

        This method never raises for workflow/grant failures; those are recorded
        as a redacted ``blocked`` result.  It is idempotent: an existing
        processed/blocked request is returned without rerunning the workflow or
        rewriting artifacts.
        """
        fdir, fid = self._resolve_finding_dir(finding_dir, finding_id)
        cid = _validate_id(case_id or self.case_id, "case_id")

        existing = self.load_request(fid)
        if existing is not None and existing.status in ("processed", "blocked"):
            return self._result_from_existing(existing, self.load_result(fid))

        current_now = _safe_now(now if now is not None else self._now_fn())
        match = self.find_matching_grant(
            fid, grant_path=grant_path, grants_dir=grants_dir, now=current_now
        )
        packet_present, fix_verified, fix_error = _find_fix_packet_state(fdir)

        if match.status in BLOCKING_GRANT_STATUSES or match.status not in GRANT_STATUSES:
            status = match.status if match.status in GRANT_STATUSES else "invalid"
            blocker = _sanitize_reason(match.reason or f"remediation grant {status}")
            request = self._stage_request(
                fid,
                case_id=cid,
                status="blocked",
                grant_status=status,
                blocker=blocker,
                fix_packet=fix_verified,
            )
            self._save_result(
                finding_id=fid,
                case_id=cid,
                status="blocked",
                grant_status=status,
                blocker=blocker,
                reason=blocker,
                outcome={},
            )
            return RemediationProcessResult(
                finding_id=fid,
                case_id=cid,
                status="blocked",
                request=request,
                grant_status=status,
                blocker=blocker,
                reason=blocker,
                outcome={},
            )

        if packet_present and not fix_verified:
            blocker = _sanitize_reason(fix_error or "fix packet invalid")
            request = self._stage_request(
                fid,
                case_id=cid,
                status="blocked",
                grant_status=match.status,
                blocker=blocker,
                fix_packet=False,
            )
            self._save_result(
                finding_id=fid,
                case_id=cid,
                status="blocked",
                grant_status=match.status,
                blocker=blocker,
                reason=blocker,
                outcome={},
            )
            return RemediationProcessResult(
                finding_id=fid,
                case_id=cid,
                status="blocked",
                request=request,
                grant_status=match.status,
                blocker=blocker,
                reason=blocker,
                outcome={},
            )

        if not fix_verified:
            reason = (
                "awaiting verified fix packet"
                if match.status == "matched"
                else "no matching owner-approved remediation grant and fix packet not ready"
            )
            request = self._stage_request(
                fid,
                case_id=cid,
                status="pending",
                grant_status=match.status,
                blocker="",
                fix_packet=False,
            )
            self._save_result(
                finding_id=fid,
                case_id=cid,
                status="pending",
                grant_status=match.status,
                blocker="",
                reason=reason,
                outcome={},
            )
            return RemediationProcessResult(
                finding_id=fid,
                case_id=cid,
                status="pending",
                request=request,
                grant_status=match.status,
                reason=reason,
                outcome={},
            )

        if match.status == "missing" or match.grant is None:
            reason = "no matching owner-approved remediation grant"
            request = self._stage_request(
                fid,
                case_id=cid,
                status="pending",
                grant_status="missing",
                blocker="",
                fix_packet=True,
            )
            self._save_result(
                finding_id=fid,
                case_id=cid,
                status="pending",
                grant_status="missing",
                blocker="",
                reason=reason,
                outcome={},
            )
            return RemediationProcessResult(
                finding_id=fid,
                case_id=cid,
                status="pending",
                request=request,
                grant_status="missing",
                reason=reason,
                outcome={},
            )

        grant = match.grant
        self._stage_request(
            fid,
            case_id=cid,
            status="pending",
            grant_status="matched",
            blocker="",
            fix_packet=True,
        )
        effective_apply = bool(apply is True and grant.allow_push is True)
        report_dir = self.report_dir(fid)
        try:
            workflow = self._new_workflow()
            outcome_obj = workflow.run(
                fdir,
                grant,
                apply=effective_apply,
                output_dir=report_dir,
            )
        except remediation_module.RemediationError as exc:
            blocker = _sanitize_reason(f"remediation {exc.stage} failed: {exc}")
            request = self._mark_terminal(
                fid,
                cid,
                status="blocked",
                grant_status="matched",
                blocker=blocker,
                outcome={},
            )
            self._save_result(
                finding_id=fid,
                case_id=cid,
                status="blocked",
                grant_status="matched",
                blocker=blocker,
                reason=blocker,
                outcome={},
            )
            return RemediationProcessResult(
                finding_id=fid,
                case_id=cid,
                status="blocked",
                request=request,
                grant_status="matched",
                blocker=blocker,
                reason=blocker,
                outcome={},
            )
        except Exception as exc:
            blocker = _sanitize_reason(f"remediation failed: {type(exc).__name__}")
            request = self._mark_terminal(
                fid,
                cid,
                status="blocked",
                grant_status="matched",
                blocker=blocker,
                outcome={},
            )
            self._save_result(
                finding_id=fid,
                case_id=cid,
                status="blocked",
                grant_status="matched",
                blocker=blocker,
                reason=blocker,
                outcome={},
            )
            return RemediationProcessResult(
                finding_id=fid,
                case_id=cid,
                status="blocked",
                request=request,
                grant_status="matched",
                blocker=blocker,
                reason=blocker,
                outcome={},
            )

        summary = _outcome_summary(outcome_obj, report_dir)
        reason = (
            "remediation processed (dry-run)"
            if summary.get("dry_run", True)
            else "remediation processed (applied)"
        )
        request = self._mark_terminal(
            fid,
            cid,
            status="processed",
            grant_status="matched",
            blocker="",
            outcome=summary,
        )
        self._save_result(
            finding_id=fid,
            case_id=cid,
            status="processed",
            grant_status="matched",
            blocker="",
            reason=reason,
            outcome=summary,
        )
        return RemediationProcessResult(
            finding_id=fid,
            case_id=cid,
            status="processed",
            request=request,
            grant_status="matched",
            blocker="",
            reason=reason,
            outcome=summary,
        )

    def _mark_terminal(
        self,
        finding_id: str,
        case_id: str,
        *,
        status: str,
        grant_status: str,
        blocker: str,
        outcome: Mapping[str, Any],
    ) -> RemediationRequest:
        existing = self.load_request(finding_id)
        request = RemediationRequest(
            request_id=existing.request_id if existing else f"rem:{case_id}:{finding_id}",
            case_id=existing.case_id if existing else case_id,
            finding_id=finding_id,
            status=status,
            grant_status=grant_status,
            blocker=_sanitize_reason(blocker),
            fix_packet=True,
            outcome=_sanitize_outcome(outcome),
            created_at=existing.created_at if existing else "",
            updated_at=existing.updated_at if existing else "",
            schema=SCHEMA_VERSION,
        )
        if not request.created_at:
            request.created_at = _utc_now()
        return self._save_request(request)


# Friendly alias for callers that prefer "coordinator" terminology.
RemediationCoordinator = RemediationQueue


def _outcome_summary(outcome: Any, report_dir: Path) -> dict[str, Any]:
    def _text(name: str, limit: int = MAX_FIELD_CHARS) -> str:
        value = getattr(outcome, name, "")
        return _sanitize_reason(value, limit) if isinstance(value, str) else ""

    def _int(name: str) -> int:
        value = getattr(outcome, name, 0)
        return int(value) if isinstance(value, int) and not isinstance(value, bool) else 0

    def _paths(name: str) -> list[str]:
        raw = getattr(outcome, name, ()) or ()
        if not isinstance(raw, (list, tuple)):
            return []
        out: list[str] = []
        for item in list(raw)[:MAX_LIST_ITEMS]:
            if isinstance(item, str) and item:
                out.append(_sanitize_reason(item, MAX_FIELD_CHARS))
        return out

    commit = _text("commit_sha", 64)
    if not _SHA_RE.fullmatch(commit):
        commit = ""
    report_file = report_dir / REPORT_FILE_NAME
    has_report = False
    try:
        report_info = _lstat(report_file)
        has_report = bool(
            report_info is not None
            and stat.S_ISREG(report_info.st_mode)
            and not stat.S_ISLNK(report_info.st_mode)
        )
    except RemediationQueueError:
        has_report = False
    return {
        "dry_run": bool(getattr(outcome, "dry_run", True)),
        "applied": bool(getattr(outcome, "applied", False)),
        "pushed": bool(getattr(outcome, "pushed", False)),
        "pr_ready": bool(getattr(outcome, "pr_ready", False)),
        "pr_url": _text("pr_url"),
        "commit_sha": commit,
        "patch_paths": _paths("patch_paths"),
        "test_paths": _paths("test_paths"),
        "before_exit_code": _int("before_exit_code"),
        "after_exit_code": _int("after_exit_code"),
        "report_path": f"{REPORT_DIRNAME}/{REPORT_FILE_NAME}" if has_report else "",
    }


def process_finding_remediation(
    case_dir: Path | str,
    finding_dir: Optional[Path | str] = None,
    *,
    finding_id: Optional[str] = None,
    case_id: str = "",
    workspace: Optional[Path | str] = None,
    grant_path: Optional[Path | str] = None,
    grants_dir: Optional[Path | str] = None,
    apply: bool = False,
    now: Optional[datetime] = None,
    workflow_factory: Optional[Callable[[], Any]] = None,
    sandbox_factory: Optional[Callable[[Any], Any]] = None,
) -> RemediationProcessResult:
    """Convenience wrapper: enqueue and process remediation for one finding."""
    queue = RemediationQueue(
        case_dir,
        workspace=workspace,
        grant_path=grant_path,
        grants_dir=grants_dir,
        now=(lambda: now) if now is not None else None,
        workflow_factory=workflow_factory,
        sandbox_factory=sandbox_factory,
    )
    return queue.process_finding(
        finding_dir,
        finding_id=finding_id,
        case_id=case_id,
        apply=apply,
        grant_path=grant_path,
        grants_dir=grants_dir,
        now=now,
    )


__all__ = [
    "MAX_REQUEST_BYTES",
    "MAX_RESULT_BYTES",
    "REMEDIATION_DIRNAME",
    "REQUEST_STATUSES",
    "GRANT_STATUSES",
    "RemediationQueueError",
    "GrantMatch",
    "RemediationRequest",
    "RemediationProcessResult",
    "RemediationQueue",
    "RemediationCoordinator",
    "build_request_for_finding",
    "find_matching_grant",
    "process_finding_remediation",
    "apply_opt_in_from_config",
]
