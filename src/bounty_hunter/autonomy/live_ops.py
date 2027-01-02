"""Guided, auditable live-hunting preflight and explicit opt-in/opt-out.

Live hunting stays off by default: ``pipeline.dispatch_enabled`` is false,
``pipeline.cron_paused`` is true, ``pipeline.allow_active_testing_default`` is
false, and the private ``state/scout_dispatch.enabled`` marker is absent.

This module adds explicit operator operations on top of those existing gates:

* :func:`live_preflight` -- read-only, zero network I/O inspection of the
  workspace configuration, dispatch marker consistency, fresh verified
  cash-paying scope, matching owner-approved active-testing grant (when active
  testing is requested), loopback scope-proxy socket on the filesystem, and
  optional local warnings.
* :func:`readiness_guide` / :func:`format_readiness_guide` -- read-only,
  zero-network guided workflow returning preflight summary, ordered actionable
  remediation steps/commands, inspected paths, explicit owner-approval
  reminder, and whether active testing requires a grant. Never enables or
  writes anything.
* :func:`enable_live_hunting` / :func:`disable_live_hunting` -- atomic,
  fail-closed, audited config/marker changes. Enabling requires the operator's
  explicit ``acknowledge_authorized_scope=True`` acknowledgement and a clean
  preflight; with explicit ``create_persistent_approval=True`` it may also write
  the owner's persistent ``BLANKET_APPROVAL.json`` when active testing has no
  grant yet (one-click setup). Disabling restores safe defaults and is
  idempotent.
* :func:`create_persistent_blanket_approval` -- explicit owner action that
  creates the persistent blanket approval file with safe defaults and audit.

This module never contacts a target, never opens or connects to a socket,
never approves public report submission, never creates scopes or proxies, and
never writes secrets to reports, backups, or the audit log.
"""

from __future__ import annotations

import json
import math
import os
import re
import shlex
import shutil
import stat
import urllib.parse
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Mapping

from bounty_hunter.core.config_io import _stdlib_yaml_load, _unique
from bounty_hunter.core.diagnostics import dispatch_marker, dispatch_policy
from bounty_hunter.core.policy import limits
from bounty_hunter.core.settings import load_workspace_config
from bounty_hunter.security import active_grant, proxy_manager, scope_guard

AUDIT_RELATIVE = Path("state") / "autonomy" / "live_enable.json"
BACKUP_DIR_RELATIVE = Path("state") / "autonomy" / "backups"
MARKER_RELATIVE = Path("state") / "scout_dispatch.enabled"
PROXY_STATE_RELATIVE = Path("state") / "researcher-proxies"

MAX_CONFIG_BYTES = 2 * 1024 * 1024
MAX_JSON_BYTES = 1024 * 1024
MAX_MARKER_BYTES = 64
MAX_AUDIT_ACTIONS = 50
MAX_MESSAGE_CHARS = 400
MAX_REMEDIATION_CHARS = 500

DEFAULT_PERSISTENT_MAX_RPS = 0.2
DEFAULT_PERSISTENT_METHODS = ("GET", "HEAD")

OWNER_APPROVAL_REMINDER = (
    "Real-target testing requires your own written authorization and explicit owner "
    "approval for every in-scope target. Active testing also requires a valid "
    "owner_approved: true grant matching the fresh active scope: either an unexpired "
    "grant (<=72h lifetime) or a persistent grant derived from BLANKET_APPROVAL.json "
    "(no expiry; revocable immediately by deleting the file, setting owner_approved: false, "
    "or setting revoked: true / revoked_at). Preflight and this guide never create, renew, "
    "approve, revoke, or bypass authorization. Only an explicit owner action (Go-live "
    "setup or go-live --create-persistent-approval) writes the persistent blanket file. "
    "A green preflight is necessary, not permission by itself."
)

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_PROXY_SCHEMES = frozenset({"http", "https", "socks5", "socks5h"})
_TRUTHY = frozenset({"1", "true", "yes", "on"})


# ---------------------------------------------------------------------------
# Timestamps, text sanitization, and filesystem helpers
# ---------------------------------------------------------------------------

def _is_posix_os() -> bool:
    return getattr(os, "name", "") == "posix"


def _coerce_now(now: Any) -> datetime:
    if now is None:
        return datetime.now(timezone.utc)
    if isinstance(now, str):
        return scope_guard.parse_time(now, "now").astimezone(timezone.utc)
    if isinstance(now, datetime):
        if now.tzinfo is None:
            return now.replace(tzinfo=timezone.utc)
        return now.astimezone(timezone.utc)
    raise ValueError("now must be an ISO-8601 string or a datetime")


def _iso(stamp: datetime) -> str:
    return stamp.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _sanitize_text(value: Any, limit: int = MAX_MESSAGE_CHARS) -> str:
    text = str(value if value is not None else "")
    text = text.replace("\r", " ").replace("\n", " ").replace("\x00", " ")
    text = re.sub(r"\s+", " ", text).strip()
    text = re.sub(
        r"(?i)\b(api[_-]?key|access[_-]?token|refresh[_-]?token|token|secret|password|authorization)\b\s*[:=]\s*\S+",
        r"\1=<redacted>",
        text,
    )
    text = re.sub(r"\bsk-[A-Za-z0-9_-]{8,}\b", "<redacted>", text)
    text = re.sub(r"(?i)\bbearer\s+[A-Za-z0-9._~+/-]{8,}=*", "Bearer <redacted>", text)
    return text[: max(0, int(limit))]


def _lstat(path: Path):
    try:
        return os.lstat(path)
    except FileNotFoundError:
        return None


def _same_open_file(info, opened) -> bool:
    """Confirm an opened descriptor still matches the inspected path."""
    if not stat.S_ISREG(opened.st_mode):
        return False
    if _is_posix_os():
        try:
            return bool(os.path.samestat(info, opened))
        except (AttributeError, OSError, ValueError):
            return False
    dev_left = getattr(info, "st_dev", None)
    dev_right = getattr(opened, "st_dev", None)
    if dev_left not in (None, 0) and dev_right not in (None, 0) and dev_left != dev_right:
        return False
    ino_left = getattr(info, "st_ino", None)
    ino_right = getattr(opened, "st_ino", None)
    if ino_left not in (None, 0) and ino_right not in (None, 0):
        return ino_left == ino_right
    size_left = getattr(info, "st_size", None)
    size_right = getattr(opened, "st_size", None)
    if size_left is not None and size_right is not None:
        return size_left == size_right
    return True


def _apply_fd_mode(fd: int, mode: int) -> None:
    fchmod = getattr(os, "fchmod", None)
    if not callable(fchmod):
        if _is_posix_os():
            raise OSError("unable to secure file permissions: fchmod unavailable")
        return
    try:
        fchmod(fd, mode)
    except (OSError, NotImplementedError):
        if _is_posix_os():
            raise


def _check_dir_chain(root: Path, parts: tuple[str, ...]) -> None:
    """Reject symlink or non-directory components; missing components are allowed."""
    cursor = Path(root)
    for part in parts:
        cursor = cursor / part
        info = _lstat(cursor)
        if info is None:
            return
        if stat.S_ISLNK(info.st_mode):
            raise ValueError("private directory must not be a symlink")
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError("private path must be a directory")


def _ensure_private_chain(root: Path, *parts: str, mode: int = 0o700) -> Path:
    """Create private directories under *root*, refusing any symlink component."""
    cursor = Path(root)
    root_info = _lstat(cursor)
    if root_info is None or stat.S_ISLNK(root_info.st_mode) or not stat.S_ISDIR(root_info.st_mode):
        raise ValueError("workspace must be a real directory")
    for part in parts:
        cursor = cursor / part
        info = _lstat(cursor)
        if info is None:
            try:
                os.mkdir(cursor, mode)
            except FileExistsError:
                pass
            except OSError as exc:
                raise ValueError("unable to create private directory") from exc
            info = _lstat(cursor)
        if info is None:
            raise ValueError("unable to inspect private directory")
        if stat.S_ISLNK(info.st_mode):
            raise ValueError("private directory must not be a symlink")
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError("private path must be a directory")
        try:
            os.chmod(cursor, mode)
        except (OSError, NotImplementedError, AttributeError) as exc:
            if _is_posix_os():
                raise ValueError("unable to secure private directory permissions") from exc
    return cursor


def _read_regular_bytes(path: Path, limit: int = MAX_JSON_BYTES) -> bytes:
    path = Path(path)
    try:
        info = os.lstat(path)
    except OSError as exc:
        raise ValueError("unable to inspect file") from exc
    if stat.S_ISLNK(info.st_mode):
        raise ValueError("refusing symlink file")
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("refusing non-regular file")
    if info.st_size > limit:
        raise ValueError("file is too large")
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
    )
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise ValueError("unable to read file") from exc
    try:
        opened = os.fstat(fd)
        if not _same_open_file(info, opened):
            raise ValueError("file changed while opening")
        with os.fdopen(fd, "rb") as stream:
            fd = None
            data = stream.read(limit + 1)
    except OSError as exc:
        raise ValueError("unable to read file") from exc
    finally:
        if fd is not None:
            os.close(fd)
    if len(data) > limit:
        raise ValueError("file is too large")
    return data


def _atomic_write_private(
    path: Path,
    data: bytes,
    mode: int = 0o600,
    *,
    exclusive: bool = False,
) -> None:
    """Write a private regular file atomically, refusing symlink destinations.

    With ``exclusive=True`` the destination must not already exist: it is
    reserved with ``O_CREAT|O_EXCL`` before the atomic replace so concurrent
    creators fail closed instead of overwriting an existing approval file.
    """
    path = Path(path)
    info = _lstat(path)
    if info is not None:
        if exclusive:
            raise ValueError("refusing to overwrite existing file")
        if stat.S_ISLNK(info.st_mode):
            raise ValueError("refusing symlink destination")
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("refusing non-regular destination")
    parent_info = _lstat(path.parent)
    if parent_info is not None and stat.S_ISLNK(parent_info.st_mode):
        raise ValueError("refusing symlink directory")

    reserved_info = None
    if exclusive:
        reserve_flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_BINARY", 0)
        )
        try:
            reserve_fd = os.open(path, reserve_flags, mode)
        except FileExistsError as exc:
            raise ValueError("refusing to overwrite existing file") from exc
        try:
            reserved_info = os.fstat(reserve_fd)
            _apply_fd_mode(reserve_fd, mode)
        except Exception:
            try:
                os.close(reserve_fd)
            except OSError:
                pass
            try:
                current = _lstat(path)
                if (
                    reserved_info is not None
                    and current is not None
                    and _same_open_file(reserved_info, current)
                ):
                    os.unlink(path)
            except OSError:
                pass
            raise
        os.close(reserve_fd)

    token = os.urandom(8).hex()
    temp = path.with_name(f".{path.name}.tmp-{token}")
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_BINARY", 0)
    )
    fd = None
    try:
        fd = os.open(temp, flags, mode)
        _apply_fd_mode(fd, mode)
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError("short write")
            view = view[written:]
        os.close(fd)
        fd = None
        latest = _lstat(path)
        if exclusive:
            if (
                latest is None
                or reserved_info is None
                or not _same_open_file(reserved_info, latest)
            ):
                raise ValueError("destination changed while creating file")
        elif latest is not None:
            if stat.S_ISLNK(latest.st_mode):
                raise ValueError("refusing symlink destination")
            if not stat.S_ISREG(latest.st_mode):
                raise ValueError("refusing non-regular destination")
        os.replace(temp, path)
    except Exception:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(temp)
        except OSError:
            pass
        if exclusive and reserved_info is not None:
            try:
                current = _lstat(path)
                if current is not None and _same_open_file(reserved_info, current):
                    os.unlink(path)
            except OSError:
                pass
        raise


def _write_json_private(path: Path, data: Any) -> None:
    payload = (json.dumps(data, indent=2, sort_keys=False, allow_nan=False) + "\n").encode("utf-8")
    _atomic_write_private(path, payload, 0o600)


def _remove_regular_file(path: Path) -> bool:
    info = _lstat(path)
    if info is None:
        return False
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise ValueError("refusing invalid file")
    os.unlink(path)
    return True


# ---------------------------------------------------------------------------
# Preflight report, guidance, and formatting
# ---------------------------------------------------------------------------

def _preflight_command(
    root: Path,
    *,
    scope_path: Path | str | None = None,
    grant_path: Path | str | None = None,
) -> str:
    command = f"bounty-hunter live-preflight --workspace {shlex.quote(str(root))}"
    if scope_path is not None:
        command += f" --scope-path {shlex.quote(str(scope_path))}"
    if grant_path is not None:
        command += f" --grant-path {shlex.quote(str(grant_path))}"
    return command


def _guidance_entries(checks: list[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Build ordered, JSON-safe guidance from failed checks plus the ack reminder."""
    rank = {"blocker": 0, "warning": 1, "info": 2}
    failed: list[tuple[int, int, Mapping[str, Any]]] = []
    for index, check in enumerate(checks):
        if not isinstance(check, Mapping) or bool(check.get("ok")):
            continue
        severity = str(check.get("severity", "info"))
        failed.append((rank.get(severity, 3), index, check))
    failed.sort(key=lambda item: (item[0], item[1]))

    entries: list[dict[str, Any]] = []
    for _rank, _index, check in failed:
        name = str(check.get("name", "")).strip()
        severity = str(check.get("severity", "info"))
        action = _sanitize_text(check.get("remediation") or "", MAX_REMEDIATION_CHARS)
        if not action or action == "No action required.":
            action = _sanitize_text(
                f"Resolve {name or 'this check'} and rerun live-preflight.",
                MAX_REMEDIATION_CHARS,
            )
        entries.append(
            {
                "priority": severity,
                "severity": severity,
                "check": name,
                "action": action,
            }
        )

    ack = next(
        (
            check
            for check in checks
            if isinstance(check, Mapping)
            and check.get("name") == "authorization_acknowledgement"
        ),
        None,
    )
    ack_action = _sanitize_text(
        ack.get("remediation") if isinstance(ack, Mapping) else "",
        MAX_REMEDIATION_CHARS,
    )
    if not ack_action or ack_action == "No action required.":
        ack_action = _sanitize_text(
            "Confirm written authorization/owner approval for every live target before "
            "enabling live hunting.",
            MAX_REMEDIATION_CHARS,
        )
    entries.append(
        {
            "priority": "acknowledgement",
            "severity": "info",
            "check": "authorization_acknowledgement",
            "action": ack_action,
        }
    )
    return entries


def _normalize_guidance_entries(items: Any) -> list[dict[str, Any]]:
    if not isinstance(items, list):
        return []
    normalized: list[dict[str, Any]] = []
    for item in items[:50]:
        if isinstance(item, Mapping):
            action = _sanitize_text(
                item.get("action", item.get("remediation", "")),
                MAX_REMEDIATION_CHARS,
            )
            if not action:
                continue
            normalized.append(
                {
                    "priority": _sanitize_text(
                        item.get("priority", item.get("severity", "info")), 40
                    ),
                    "severity": _sanitize_text(
                        item.get("severity", "info"), 40
                    ),
                    "check": _sanitize_text(item.get("check", ""), 120),
                    "action": action,
                }
            )
        else:
            action = _sanitize_text(item, MAX_REMEDIATION_CHARS)
            if action:
                normalized.append(
                    {
                        "priority": "info",
                        "severity": "info",
                        "check": "",
                        "action": action,
                    }
                )
    return normalized


@dataclass
class LivePreflightReport:
    """Read-only preflight result; JSON-safe and free of secrets."""

    ready: bool
    checks: list[dict[str, Any]]
    blockers: list[str]
    warnings: list[str]
    checked_at: str
    next_steps: list[dict[str, Any]] = field(default_factory=list)

    @property
    def guidance(self) -> list[dict[str, Any]]:
        return self.next_steps

    def to_dict(self) -> dict[str, Any]:
        checks_out = [
            {
                "name": str(check.get("name", "")),
                "ok": bool(check.get("ok")),
                "severity": str(check.get("severity", "info")),
                "detail": str(check.get("detail", "")),
                "message": str(check.get("message", check.get("detail", ""))),
                "remediation": str(check.get("remediation", "")),
            }
            for check in self.checks
            if isinstance(check, Mapping)
        ]
        steps = _normalize_guidance_entries(self.next_steps)
        if not steps:
            steps = _guidance_entries(checks_out)
        return {
            "ready": bool(self.ready),
            "checked_at": str(self.checked_at),
            "timestamp": str(self.checked_at),
            "checks": checks_out,
            "blockers": [str(item) for item in self.blockers],
            "warnings": [str(item) for item in self.warnings],
            "next_steps": steps,
            "guidance": [dict(step) for step in steps],
            "acknowledgement_required": True,
        }

    def format_text(self) -> str:
        return format_preflight(self)


def format_preflight(report: LivePreflightReport | Mapping[str, Any]) -> str:
    """Render a readable CLI preflight report with blockers and remediation commands."""
    if isinstance(report, LivePreflightReport):
        data = report.to_dict()
    elif isinstance(report, Mapping):
        data = dict(report)
    else:
        raise TypeError("format_preflight expects a LivePreflightReport or mapping")
    ready = bool(data.get("ready"))
    lines = [
        f"Live hunting preflight: {'READY' if ready else 'NOT READY'}",
        f"Checked at: {_sanitize_text(data.get('checked_at', ''), 80)}",
        f"Checks ({len(data.get('checks') or [])}):",
    ]
    checks = data.get("checks") or []
    for check in checks:
        if not isinstance(check, Mapping):
            continue
        name = _sanitize_text(check.get("name", "?"), 120)
        ok = bool(check.get("ok"))
        severity = str(check.get("severity", "info"))
        detail = _sanitize_text(
            check.get("detail") or check.get("message") or "", MAX_MESSAGE_CHARS
        )
        if ok:
            tag = "PASS"
        elif severity == "blocker":
            tag = "BLOCKED"
        elif severity == "warning":
            tag = "WARN"
        else:
            tag = "INFO"
        lines.append(f"  [{tag}] {name}: {detail}")
        remediation = _sanitize_text(
            check.get("remediation") or "", MAX_REMEDIATION_CHARS
        )
        if not ok and remediation:
            lines.append(f"         fix: {remediation}")
        elif ok and remediation and remediation != "No action required.":
            lines.append(f"         next: {remediation}")
    blockers = [
        _sanitize_text(item, MAX_MESSAGE_CHARS)
        for item in (data.get("blockers") or [])
    ]
    warnings = [
        _sanitize_text(item, MAX_MESSAGE_CHARS)
        for item in (data.get("warnings") or [])
    ]
    if blockers:
        lines.append(f"Blockers ({len(blockers)}):")
        lines.extend(f"  - {item}" for item in blockers)
    if warnings:
        lines.append(f"Warnings ({len(warnings)}):")
        lines.extend(f"  - {item}" for item in warnings)
    steps = _normalize_guidance_entries(
        data.get("next_steps") or data.get("guidance")
    )
    if not steps and isinstance(checks, list):
        steps = _guidance_entries(checks)
    if steps:
        lines.append(f"Next steps ({len(steps)}):")
        for index, step in enumerate(steps, 1):
            action = str(step.get("action") or "").strip()
            if not action:
                continue
            tag = str(step.get("priority") or step.get("severity") or "info")
            check_name = str(step.get("check") or "").strip()
            prefix = f"  {index}. [{tag}]"
            if check_name:
                prefix += f" {check_name}:"
            lines.append(f"{prefix} {action}")
    if ready:
        lines.append(
            "Result: ready to enable live hunting after explicit operator acknowledgement "
            "(acknowledge_authorized_scope=True)."
        )
    else:
        lines.append("Result: blocked; fix the blockers above. Preflight made no changes.")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Workspace config, marker, backup, and audit helpers
# ---------------------------------------------------------------------------

def _pipeline_config_path(root: Path) -> Path:
    config_dir = root / "config"
    info = _lstat(config_dir)
    if info is None or stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise ValueError("config directory is missing or invalid")
    yaml_path = config_dir / "pipeline.yaml"
    json_path = config_dir / "pipeline.json"
    yaml_exists = os.path.lexists(yaml_path)
    json_exists = os.path.lexists(json_path)
    if yaml_exists and json_exists:
        raise ValueError("ambiguous pipeline settings")
    path = yaml_path if yaml_exists else json_path if json_exists else None
    if path is None:
        raise ValueError("workspace is not initialized: missing config/pipeline.yaml or .json")
    file_info = os.lstat(path)
    if stat.S_ISLNK(file_info.st_mode):
        raise ValueError("refusing symlink pipeline configuration")
    if not stat.S_ISREG(file_info.st_mode):
        raise ValueError("pipeline configuration must be a regular file")
    return path


def _yaml_comment_index(text: str) -> int | None:
    in_single = False
    in_double = False
    for idx, ch in enumerate(text):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or text[idx - 1].isspace():
                return idx
    return None


def _parse_yaml_text(text: str) -> Any:
    try:
        import yaml  # type: ignore[import-untyped]
    except ImportError:
        return _stdlib_yaml_load(text)

    class _StrictLoader(yaml.SafeLoader):
        def construct_mapping(self, node, deep=False):
            return _unique(self.construct_pairs(node, deep=deep))

    data = yaml.load(text, Loader=_StrictLoader)
    return {} if data is None else data


def _split_line_ending(raw: str) -> tuple[str, str]:
    if raw.endswith("\r\n"):
        return raw[:-2], "\r\n"
    if raw.endswith("\n"):
        return raw[:-1], "\n"
    return raw, ""


def _replace_yaml_pipeline_flags(text: str, updates: Mapping[str, bool]) -> str | None:
    lines = text.splitlines(keepends=True)
    pipeline_idx: int | None = None
    for idx, raw in enumerate(lines):
        body, _ending = _split_line_ending(raw)
        if not body.strip() or body.lstrip().startswith("#"):
            continue
        if body[0].isspace():
            continue
        match = re.match(r"^pipeline\s*:\s*(.*)$", body)
        if match:
            rest = match.group(1)
            comment_idx = _yaml_comment_index(rest)
            value_part = rest[:comment_idx] if comment_idx is not None else rest
            if value_part.strip():
                return None  # inline mapping: use safe rewrite fallback
            pipeline_idx = idx
            break
    if pipeline_idx is None:
        return None

    block_end = len(lines)
    for idx in range(pipeline_idx + 1, len(lines)):
        body, _ending = _split_line_ending(lines[idx])
        if not body.strip() or body.lstrip().startswith("#"):
            continue
        if not body[0].isspace():
            block_end = idx
            break

    child_indent: int | None = None
    found: set[str] = set()
    for key, enabled in updates.items():
        target = "true" if enabled else "false"
        for idx in range(pipeline_idx + 1, block_end):
            body, ending = _split_line_ending(lines[idx])
            if not body.strip() or body.lstrip().startswith("#"):
                continue
            indent = len(body) - len(body.lstrip(" "))
            if child_indent is None:
                child_indent = indent
            if indent != child_indent:
                continue
            match = re.match(r"^(\s*)" + re.escape(key) + r"(\s*:\s*)(.*)$", body)
            if not match:
                continue
            prefix = match.group(1) + key + match.group(2)
            raw_value = match.group(3)
            comment_idx = _yaml_comment_index(raw_value)
            if comment_idx is None:
                new_raw_value = target
            else:
                before = raw_value[:comment_idx]
                after = raw_value[comment_idx:]
                lead = before[: len(before) - len(before.lstrip())]
                trail = before[len(before.rstrip()) :]
                new_raw_value = f"{lead}{target}{trail}{after}"
            lines[idx] = prefix + new_raw_value + ending
            found.add(key)
            break

    missing = [key for key in updates if key not in found]
    if missing:
        indent = child_indent if child_indent is not None else 2
        if not lines[pipeline_idx].endswith(("\n", "\r")):
            lines[pipeline_idx] += "\n"
        inserted = [
            f"{' ' * indent}{key}: {'true' if updates[key] else 'false'}\n"
            for key in missing
        ]
        lines[pipeline_idx + 1 : pipeline_idx + 1] = inserted
    return "".join(lines)


def _safe_rewrite_pipeline_text(text: str, updates: Mapping[str, bool], *, suffix: str) -> str:
    if suffix == ".json":
        data = json.loads(text, object_pairs_hook=_unique)
        if not isinstance(data, dict):
            raise ValueError("pipeline configuration must be a mapping")
        pipeline = data.get("pipeline")
        if not isinstance(pipeline, dict):
            raise ValueError("pipeline configuration is missing a pipeline mapping")
        for key, enabled in updates.items():
            pipeline[key] = bool(enabled)
        return json.dumps(data, indent=2) + "\n"

    data = _parse_yaml_text(text)
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise ValueError("pipeline configuration must be a mapping")
    pipeline = data.get("pipeline")
    if not isinstance(pipeline, dict):
        raise ValueError("pipeline configuration is missing a pipeline mapping")
    for key, enabled in updates.items():
        pipeline[key] = bool(enabled)
    try:
        import yaml  # type: ignore[import-untyped]
    except ImportError as exc:
        raise ValueError("YAML writer unavailable") from exc
    return yaml.safe_dump(
        data,
        sort_keys=False,
        default_flow_style=False,
        allow_unicode=True,
    )


def _verify_pipeline_text(text: str, updates: Mapping[str, bool], *, suffix: str) -> bool:
    try:
        data = (
            json.loads(text, object_pairs_hook=_unique)
            if suffix == ".json"
            else _parse_yaml_text(text)
        )
    except Exception:
        return False
    if not isinstance(data, dict):
        return False
    pipeline = data.get("pipeline")
    if not isinstance(pipeline, dict):
        return False
    for key, enabled in updates.items():
        expected = True if enabled else False
        if pipeline.get(key) is not expected:
            return False
    return True


def _updated_pipeline_text(text: str, updates: Mapping[str, bool], *, suffix: str) -> str:
    candidate: str | None = None
    if suffix != ".json":
        try:
            candidate = _replace_yaml_pipeline_flags(text, updates)
        except Exception:
            candidate = None
        if candidate is not None and _verify_pipeline_text(candidate, updates, suffix=suffix):
            return candidate
    candidate = _safe_rewrite_pipeline_text(text, updates, suffix=suffix)
    if not _verify_pipeline_text(candidate, updates, suffix=suffix):
        raise ValueError("pipeline configuration verification failed")
    return candidate


def _audit_path(root: Path) -> Path:
    return Path(root) / AUDIT_RELATIVE


def _check_audit_destination(root: Path) -> None:
    _check_dir_chain(root, ("state",))
    _check_dir_chain(root, ("state", "autonomy"))
    _check_dir_chain(root, ("state", "autonomy", "backups"))
    audit = _audit_path(root)
    info = _lstat(audit)
    if info is not None and (stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode)):
        raise ValueError("refusing invalid audit file")


def _read_audit_document(root: Path) -> dict[str, Any] | None:
    try:
        _check_dir_chain(root, ("state",))
        _check_dir_chain(root, ("state", "autonomy"))
    except ValueError:
        return None
    path = _audit_path(root)
    info = _lstat(path)
    if info is None:
        return None
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        return None
    try:
        raw = _read_regular_bytes(path, MAX_JSON_BYTES)
        data = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    if not isinstance(data.get("actions"), list):
        return None
    return data


def _append_audit(root: Path, entry: dict[str, Any], *, now: datetime) -> Path:
    audit_path = _audit_path(root)
    _ensure_private_chain(root, "state", "autonomy", mode=0o700)
    existing_actions: list[Any] = []
    existing = _lstat(audit_path)
    if existing is not None:
        if stat.S_ISLNK(existing.st_mode) or not stat.S_ISREG(existing.st_mode):
            raise ValueError("refusing invalid audit file")
        raw = _read_regular_bytes(audit_path, MAX_JSON_BYTES)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise ValueError("existing audit file is invalid") from exc
        if not isinstance(data, dict) or not isinstance(data.get("actions"), list):
            raise ValueError("existing audit file is invalid")
        existing_actions = list(data["actions"])
    existing_actions.append(entry)
    existing_actions = existing_actions[-MAX_AUDIT_ACTIONS:]
    document = {
        "version": 1,
        "updated_at": _iso(now),
        "last_action": entry.get("action"),
        "last_action_at": entry.get("at"),
        "actions": existing_actions,
    }
    _write_json_private(audit_path, document)
    return audit_path


def _write_config_backup(root: Path, original: bytes, suffix: str, *, now: datetime) -> Path:
    directory = _ensure_private_chain(
        root, *BACKUP_DIR_RELATIVE.parts, mode=0o700
    )
    stamp = now.strftime("%Y%m%dT%H%M%SZ")
    token = os.urandom(4).hex()
    path = directory / f"pipeline-{stamp}-{token}{suffix}"
    _atomic_write_private(path, original, 0o600)
    return path


def _preflight_summary(report: LivePreflightReport) -> dict[str, Any]:
    return {
        "ready": bool(report.ready),
        "blocker_count": len(report.blockers),
        "warning_count": len(report.warnings),
        "blockers": [_sanitize_text(item, 240) for item in report.blockers[:20]],
        "warnings": [_sanitize_text(item, 240) for item in report.warnings[:20]],
        "checks": [
            {
                "name": str(check.get("name", "")),
                "ok": bool(check.get("ok")),
                "severity": str(check.get("severity", "info")),
            }
            for check in report.checks
            if isinstance(check, Mapping)
        ],
    }


def _marker_path(root: Path) -> Path:
    return Path(root) / MARKER_RELATIVE


def _check_state_and_marker(root: Path) -> None:
    _check_dir_chain(root, ("state",))
    marker = _marker_path(root)
    info = _lstat(marker)
    if info is not None:
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            raise ValueError("refusing invalid dispatch marker")
        if info.st_size > MAX_MARKER_BYTES:
            raise ValueError("refusing invalid dispatch marker")


def _write_marker(root: Path) -> None:
    _ensure_private_chain(root, "state", mode=0o700)
    marker = _marker_path(root)
    info = _lstat(marker)
    if info is not None and (stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode)):
        raise ValueError("refusing invalid dispatch marker")
    _atomic_write_private(marker, b"enabled\n", 0o600)


def _remove_marker_safe(root: Path) -> bool:
    _check_dir_chain(root, ("state",))
    marker = _marker_path(root)
    info = _lstat(marker)
    if info is None:
        return False
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise ValueError("refusing invalid dispatch marker")
    os.unlink(marker)
    return True


# ---------------------------------------------------------------------------
# Scope and active-testing grant validation (read-only)
# ---------------------------------------------------------------------------

def _resolve_input_path(root: Path, raw: Path | str) -> Path:
    path = Path(raw).expanduser()
    if not path.is_absolute():
        path = Path(root) / path
    return path


def _discover_scope_path(root: Path, scope_path: Path | str | None) -> Path:
    if scope_path is not None:
        return _resolve_input_path(root, scope_path)

    candidates: list[Path] = []
    cases_dir = root / "cases"
    cases_info = _lstat(cases_dir)
    if cases_info is not None:
        if stat.S_ISLNK(cases_info.st_mode) or not stat.S_ISDIR(cases_info.st_mode):
            raise ValueError("cases directory must be a real directory")
        try:
            entries = sorted(cases_dir.iterdir(), key=lambda item: item.name)
        except OSError as exc:
            raise ValueError("unable to inspect cases directory") from exc
        for entry in entries:
            entry_info = _lstat(entry)
            if entry_info is None:
                continue
            if stat.S_ISLNK(entry_info.st_mode):
                raise ValueError("refusing symlink case directory")
            if not stat.S_ISDIR(entry_info.st_mode):
                continue
            researcher_scope = entry / "researcher-scope.json"
            scout_scope = entry / "scope.json"
            if os.path.lexists(researcher_scope):
                candidates.append(researcher_scope)
            elif os.path.lexists(scout_scope):
                candidates.append(scout_scope)

    for name in ("researcher-scope.json", "scope.json"):
        candidate = root / name
        if os.path.lexists(candidate):
            candidates.append(candidate)
            break

    if not candidates:
        raise ValueError("no scope.json found under cases/<case>/ or the workspace root")
    if len(candidates) > 1:
        raise ValueError(f"ambiguous scope files found ({len(candidates)}); pass scope_path explicitly")
    return candidates[0]


def _selected_case_id(root: Path, selected_path: Path | None) -> str | None:
    if selected_path is None:
        return None
    try:
        rel = selected_path.relative_to(root / "cases")
    except ValueError:
        return None
    if len(rel.parts) >= 2:
        return rel.parts[0]
    return None


def _select_and_validate_scope(
    root: Path,
    *,
    scope_path: Path | str | None,
    now: datetime,
    require_active_testing: bool = False,
) -> dict[str, Any]:
    info: dict[str, Any] = {
        "ok": False,
        "scope": None,
        "path": None,
        "program_key": None,
        "case_id": None,
        "detail": "",
        "remediation": "",
    }
    try:
        path = _discover_scope_path(root, scope_path)
    except ValueError as exc:
        detail = _sanitize_text(exc)
        info["detail"] = detail
        low = detail.lower()
        if scope_path is not None:
            info["path"] = _resolve_input_path(root, scope_path)
        if "ambiguous" in low:
            info["remediation"] = (
                f"Keep exactly one scope file under {root}/cases/<case>/ or pass "
                f"scope_path explicitly; only use a scope backed by written authorization, "
                f"then rerun: {_preflight_command(root, scope_path=scope_path)}"
            )
        elif "no scope.json" in low:
            default_scope = root / "cases" / "<case>" / "scope.json"
            requested = scope_path or default_scope
            info["remediation"] = (
                f"Obtain written authorization and create one verified scope at "
                f"{default_scope} (verified_at within 24h), or pass a scope_path; "
                f"rerun: {_preflight_command(root, scope_path=requested)}"
            )
        else:
            info["remediation"] = (
                f"Fix the cases/scope layout (real dirs, no symlinks) and create one verified "
                f"scope for an authorized program at {root}/cases/<case>/scope.json; "
                f"rerun: {_preflight_command(root, scope_path=scope_path)}"
            )
        return info
    info["path"] = path
    info["case_id"] = _selected_case_id(root, path)
    try:
        file_info = _lstat(path)
        if file_info is None:
            raise ValueError("scope file not found")
        if stat.S_ISLNK(file_info.st_mode):
            raise ValueError("refusing symlink scope file")
        if not stat.S_ISREG(file_info.st_mode):
            raise ValueError("scope file must be a regular file")
        raw = _read_regular_bytes(path, MAX_JSON_BYTES)
        try:
            scope = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise ValueError("scope file is not valid JSON") from exc
        if not isinstance(scope, dict):
            raise ValueError("scope file must contain a JSON object")
        scope_guard.validate_scope(scope)
        verified = scope_guard.check_fresh(scope, now=now)
        key = scope_guard.program_key(scope)
        scope_active = scope.get("allow_active_testing") is True
        if require_active_testing and not scope_active:
            raise ValueError(
                "active testing requested but scope is source-only (allow_active_testing is false)"
            )
        if scope_active:
            if scope.get("status") != "active":
                raise ValueError("active testing scope status is not active")
            scope_guard.cash_eligible(scope)
            scope_guard.eligible_assets(scope)
            scope_kind = "active-testing"
        else:
            # Source-only researcher scopes intentionally omit cash fields and eligible
            # assets. If payability fields are present, they must still be truthful.
            if "cash_paying" in scope and scope.get("cash_paying") is not True:
                raise ValueError("program is not verified as cash-paying")
            if "cash_bounty_verified" in scope and scope.get("cash_bounty_verified") is not True:
                raise ValueError("cash bounty eligibility is not verified")
            if "policy_evidence" in scope:
                evidence = scope.get("policy_evidence")
                if not isinstance(evidence, str) or not evidence.strip():
                    raise ValueError("program policy evidence is missing")
            scope_kind = "source-only"
        info["ok"] = True
        info["scope"] = scope
        info["program_key"] = key
        info["detail"] = (
            f"valid fresh {scope_kind} scope for {key} "
            f"(status={scope.get('status')}, verified={_iso(verified)})"
        )
        info["remediation"] = "No action required."
        return info
    except ValueError as exc:
        detail = _sanitize_text(exc)
        info["detail"] = detail
        low = detail.lower()
        scope_file = info.get("path") or (root / "cases" / "<case>" / "scope.json")
        scope_text = str(scope_file)
        command = _preflight_command(root, scope_path=scope_file)
        if "stale" in low:
            info["remediation"] = (
                f"Scope at {scope_text} is stale: re-verify policy and update verified_at "
                f"within 24h (only with written authorization), then rerun: {command}"
            )
        elif "ended" in low or "expired" in low:
            info["remediation"] = (
                f"Scope window at {scope_text} ended: obtain renewed written authorization, "
                f"update ends_at, then rerun: {command}"
            )
        elif "not found" in low:
            info["remediation"] = (
                f"Scope file not found at {scope_text}: obtain written authorization and "
                f"write a verified scope there (verified_at within 24h), then rerun: {command}"
            )
        elif "source-only" in low:
            info["remediation"] = (
                f"{scope_text} is source-only: obtain owner approval and an active scope "
                f"(allow_active_testing=true) plus owner-approved grant, or disable active "
                f"testing; rerun: {command}"
            )
        elif "cash" in low or "bounty" in low or "policy" in low or "eligible" in low:
            info["remediation"] = (
                f"Only test verified cash-paying programs with policy evidence and exact "
                f"eligible assets: re-verify policy and fix {scope_text}, then rerun: {command}"
            )
        else:
            info["remediation"] = (
                f"Re-verify policy and write a fresh {scope_text} with verified_at within 24h "
                f"(only with written authorization), then rerun: {command}"
            )
        return info
    except Exception:
        info["detail"] = "scope could not be read or validated"
        info["remediation"] = (
            f"Check file ownership/permissions and validate the scope file manually, then "
            f"rerun: bounty-hunter doctor --workspace {root}"
        )
        return info


def _validate_explicit_grant_document(
    raw: Any,
    *,
    program_key: str,
    now: datetime,
    workspace: Path | None = None,
) -> dict[str, Any]:
    """Validate a grant document from an explicit path, mirroring active_grant.load_grant."""
    if not isinstance(raw, dict):
        raise ValueError("grant must be a JSON object")
    plat, handle = active_grant.parse_program_key(program_key)
    expected_key = f"{plat}:{handle}"

    raw_plat = raw.get("platform")
    if raw_plat is not None:
        if not isinstance(raw_plat, str) or raw_plat.strip().lower() != plat:
            raise ValueError(f"grant platform does not match {plat!r}")
    elif plat != "hackerone":
        raise ValueError(f"non-hackerone grant must declare platform={plat!r}")
    raw_key = raw.get("program_key")
    if raw_key is not None:
        if not isinstance(raw_key, str) or raw_key.strip().lower() != expected_key:
            raise ValueError(f"grant program_key does not match {expected_key!r}")
    granted_program = raw.get("program")
    if not isinstance(granted_program, str) or not granted_program.strip():
        raise ValueError("grant.program must name the program it authorizes")
    if granted_program.strip().lower() not in (handle, expected_key):
        raise ValueError(f"grant is for {granted_program!r}, not {expected_key!r}")
    if raw.get("owner_approved") is not True:
        raise ValueError("grant must carry owner_approved: true")
    evidence = raw.get("policy_evidence")
    if not isinstance(evidence, str) or not evidence.strip():
        raise ValueError("grant must quote the policy sentence that authorizes testing")

    has_persistent_marker = (
        raw.get("persistent") is True
        or raw.get("approval_source") is not None
        or raw.get("blanket_approval") is not None
    )
    expires_at = None
    persistent = False
    if "expires_at" in raw:
        if has_persistent_marker:
            raise ValueError(
                "grant cannot mix expires_at with persistent/blanket approval markers"
            )
        blanket_workspace = workspace if workspace is not None else Path(".")
        if active_grant.blanket_approval_present(blanket_workspace):
            raise ValueError(
                "BLANKET_APPROVAL.json is active; expiring grant fallback is disabled"
            )
        granted_at = scope_guard.parse_time(raw.get("granted_at"), "grant.granted_at")
        expires_at = scope_guard.parse_time(raw.get("expires_at"), "grant.expires_at")
        if expires_at <= granted_at:
            raise ValueError("grant expiry must be after it was granted")
        if expires_at - granted_at > active_grant.MAX_GRANT_AGE:
            raise ValueError("grant lifetime exceeds the 72h maximum")
        if not now < expires_at:
            raise ValueError("grant expired")
        if granted_at - now > timedelta(minutes=5):
            raise ValueError("grant is dated in the future")
    else:
        persistent = True
        granted_at = scope_guard.parse_time(raw.get("granted_at"), "grant.granted_at")
        if granted_at - now > timedelta(minutes=5):
            raise ValueError("grant is dated in the future")
        if raw.get("persistent") is not True:
            raise ValueError("persistent grant must carry persistent: true")
        if (
            raw.get("approval_source") != active_grant.BLANKET_APPROVAL_NAME
            and raw.get("blanket_approval") != active_grant.BLANKET_APPROVAL_NAME
        ):
            raise ValueError(
                f"persistent grant must reference {active_grant.BLANKET_APPROVAL_NAME}"
            )

    in_scope = raw.get("in_scope")
    if not isinstance(in_scope, list) or not in_scope:
        raise ValueError("grant.in_scope must name at least one host")
    hosts: list[str] = []
    for host in in_scope:
        if not isinstance(host, str) or not host.strip() or " " in host:
            raise ValueError("grant.in_scope entries must be bare hostnames")
        if "://" in host:
            raise ValueError("in_scope takes hostnames, not URLs")
        hosts.append(host.strip().lower())

    assets_raw = raw.get("eligible_http_assets")
    if not isinstance(assets_raw, list) or not assets_raw:
        raise ValueError("grant.eligible_http_assets must name at least one exact asset")
    assets: list[dict[str, Any]] = []
    for item in assets_raw:
        if not isinstance(item, dict):
            raise ValueError("each eligible asset must be an object")
        origin = active_grant._validate_origin(item.get("origin"))
        paths = item.get("paths")
        if not isinstance(paths, list) or not paths:
            raise ValueError(f"asset {origin} must name at least one path prefix")
        paths = [active_grant._validate_path_prefix(value) for value in paths]
        excluded = item.get("excluded_paths") or []
        if not isinstance(excluded, list):
            raise ValueError(f"asset {origin} excluded_paths must be a list")
        excluded = [active_grant._validate_path_prefix(value) for value in excluded]
        assets.append(
            {
                "origin": origin,
                "paths": paths,
                "excluded_paths": excluded,
                "bounty_eligible": item.get("bounty_eligible") is True,
                "methods": active_grant._validate_methods(item.get("methods")),
            }
        )
    if not any(asset["bounty_eligible"] for asset in assets):
        raise ValueError("at least one eligible asset must be marked bounty_eligible")

    rate_limits = raw.get("rate_limits")
    if rate_limits is not None and not isinstance(rate_limits, dict):
        raise ValueError("grant.rate_limits must be an object")
    rate_limits = rate_limits if isinstance(rate_limits, dict) else {}
    for key in ("requests_per_second", "min_interval_seconds"):
        if key in rate_limits:
            value = rate_limits[key]
            if (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or not math.isfinite(value)
                or value <= 0
            ):
                raise ValueError(f"grant rate limit {key} must be positive and finite")

    if persistent:
        blanket_workspace = workspace if workspace is not None else Path(".")
        try:
            checked = active_grant.validate_persistent_grant(
                raw,
                workspace=blanket_workspace,
                program_key=expected_key,
                now=now,
                assets=assets,
            )
        except active_grant.GrantError as exc:
            raise ValueError(str(exc)) from exc
        rate_limits = dict(checked["rate_limits"])

    result = {
        "platform": plat,
        "program_key": expected_key,
        "program": granted_program.strip(),
        "owner_approved": True,
        "policy_evidence": evidence.strip(),
        "granted_at": granted_at.isoformat(),
        "in_scope": hosts,
        "eligible_http_assets": assets,
        "rate_limits": dict(rate_limits),
        "notes": raw.get("notes") if isinstance(raw.get("notes"), str) else "",
    }
    if persistent:
        result.update(
            {
                "persistent": True,
                "approval_source": active_grant.BLANKET_APPROVAL_NAME,
                "blanket_approval": active_grant.BLANKET_APPROVAL_NAME,
            }
        )
    else:
        result["expires_at"] = expires_at.isoformat()
    return result


def _check_grant_matches_scope(scope: dict[str, Any], grant: Mapping[str, Any], *, now: datetime) -> None:
    if grant.get("owner_approved") is not True:
        raise ValueError("grant must carry owner_approved: true")
    scope_key = scope_guard.program_key(scope)
    if grant.get("program_key") != scope_key:
        raise ValueError(
            f"grant program_key {grant.get('program_key')!r} does not match scope {scope_key!r}"
        )
    if scope.get("status") != "active" or scope.get("allow_active_testing") is not True:
        raise ValueError("scope does not allow active testing")
    scope_guard.cash_eligible(scope)
    scope_guard.min_interval(scope, now=now)
    scope_assets = scope_guard.eligible_assets(scope)

    scope_hosts = scope.get("in_scope") or []
    for host in grant.get("in_scope") or []:
        if not any(scope_guard.matches(host, pattern) for pattern in scope_hosts):
            raise ValueError(f"grant host {host!r} is not covered by scope.in_scope")

    for grant_asset in grant.get("eligible_http_assets") or []:
        origin = grant_asset.get("origin")
        candidates = [asset for asset in scope_assets if asset["origin"] == origin]
        if not candidates:
            raise ValueError(f"grant asset origin {origin!r} is not in scope eligible_http_assets")
        allowed_methods: set[str] = set()
        for asset in candidates:
            methods = asset.get("methods") or ["GET", "HEAD"]
            allowed_methods.update(str(method).upper() for method in methods)
        for method in grant_asset.get("methods") or ["GET", "HEAD"]:
            if str(method).upper() not in allowed_methods:
                raise ValueError(f"grant method {method!r} is not permitted by the scope")
        for prefix in grant_asset.get("paths") or []:
            if not any(
                any(prefix.startswith(scope_prefix) for scope_prefix in asset["paths"])
                for asset in candidates
            ):
                raise ValueError(f"grant path prefix {prefix!r} is not covered by scope eligible assets")
            if any(
                prefix.startswith(excluded)
                for asset in candidates
                for excluded in asset.get("excluded_paths") or []
            ):
                raise ValueError(f"grant path prefix {prefix!r} falls in an excluded scope path")


def _load_valid_grant(
    root: Path,
    *,
    scope: dict[str, Any],
    program_key: str,
    grant_path: Path | str | None,
    now: datetime,
) -> dict[str, Any]:
    if grant_path is not None:
        path = _resolve_input_path(root, grant_path)
        info = _lstat(path)
        if info is None:
            raise ValueError("grant file not found")
        if stat.S_ISLNK(info.st_mode):
            raise ValueError("refusing symlink grant file")
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("grant file must be a regular file")
        raw = _read_regular_bytes(path, MAX_JSON_BYTES)
        try:
            document = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise ValueError("grant file is not valid JSON") from exc
        grant = _validate_explicit_grant_document(
            document, program_key=program_key, now=now, workspace=root
        )
    else:
        canonical = active_grant.grant_path_for(program_key, workspace=root)
        candidates = [canonical]
        plat, handle = active_grant.parse_program_key(program_key)
        if plat == "hackerone":
            candidates.append(root / active_grant.GRANT_DIR / f"{handle}.json")
        existing = [candidate for candidate in candidates if os.path.lexists(candidate)]
        for candidate in existing:
            info = _lstat(candidate)
            if info is not None and (
                stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode)
            ):
                raise ValueError("refusing invalid active-testing grant file")
        if existing:
            grant = active_grant.load_grant(program_key, workspace=root, now=now)
        elif active_grant.blanket_approval_present(root):
            # Persistent blanket approval covers new live targets without a per-program
            # grant file: derive an in-memory grant from the fresh active scope, then
            # revalidate it against the live blanket file.
            blanket = active_grant.load_blanket_approval(workspace=root, now=now)
            grant = active_grant.grant_from_scope(scope, blanket, now=now)
            try:
                checked = active_grant.validate_persistent_grant(
                    grant,
                    workspace=root,
                    program_key=program_key,
                    now=now,
                    assets=grant.get("eligible_http_assets"),
                )
            except active_grant.GrantError as exc:
                raise ValueError(str(exc)) from exc
            grant["rate_limits"] = dict(checked["rate_limits"])
        else:
            grant = active_grant.load_grant(program_key, workspace=root, now=now)
    _check_grant_matches_scope(scope, grant, now=now)
    return grant


def _scope_proxy_candidates(scope_info: Mapping[str, Any], root: Path) -> list[Path]:
    state_dir = root / PROXY_STATE_RELATIVE
    case_id = scope_info.get("case_id")
    if case_id:
        return [proxy_manager.socket_for(str(case_id), state_dir)]
    run_dir = state_dir / "run"
    found: list[Path] = []
    info = _lstat(run_dir)
    if info is None:
        return []
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise ValueError("proxy run directory must be a real directory")
    try:
        entries = sorted(run_dir.iterdir(), key=lambda item: item.name)
    except OSError as exc:
        raise ValueError("unable to inspect proxy run directory") from exc
    for entry in entries:
        entry_info = _lstat(entry)
        if entry_info is None or stat.S_ISLNK(entry_info.st_mode) or not stat.S_ISDIR(entry_info.st_mode):
            continue
        socket_path = entry / proxy_manager.PROXY_SOCKET_NAME
        if proxy_manager.verify_exclusive_socket_dir(socket_path):
            found.append(socket_path)
    return found


def _is_loopback_proxy_url(value: Any) -> bool:
    if not isinstance(value, str) or not value.strip():
        return False
    raw = value.strip()
    if any(ch.isspace() for ch in raw):
        return False
    parsed = urllib.parse.urlsplit(raw)
    if parsed.scheme not in _PROXY_SCHEMES:
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    if (parsed.hostname or "").lower() not in _LOOPBACK_HOSTS:
        return False
    try:
        port = parsed.port
    except ValueError:
        return False
    if not port:
        return False
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        return False
    return True


def _iter_config_values(value: Any, key: str, path: tuple[str, ...] = ()):
    if isinstance(value, Mapping):
        for child_key, child_value in value.items():
            child_path = path + (str(child_key),)
            if str(child_key) == key:
                yield child_path, child_value
            else:
                yield from _iter_config_values(child_value, key, child_path)
    elif isinstance(value, list):
        for index, child_value in enumerate(value):
            yield from _iter_config_values(child_value, key, path + (str(index),))


# ---------------------------------------------------------------------------
# Preflight
# ---------------------------------------------------------------------------

def _build_preflight(
    root: Path,
    *,
    now: datetime,
    scope_path: Path | str | None = None,
    grant_path: Path | str | None = None,
    require_active_testing: bool | None = None,
) -> LivePreflightReport:
    checks: list[dict[str, Any]] = []
    blockers: list[str] = []
    warnings: list[str] = []

    def add(
        name: str,
        ok: bool,
        severity: str,
        detail: Any,
        remediation: Any = "No action required.",
    ) -> None:
        safe_detail = _sanitize_text(detail)
        safe_remediation = _sanitize_text(remediation, MAX_REMEDIATION_CHARS)
        if not ok and (
            not safe_remediation or safe_remediation == "No action required."
        ):
            safe_remediation = _sanitize_text(
                f"Resolve {name} above, then rerun: {_preflight_command(root)}",
                MAX_REMEDIATION_CHARS,
            )
        checks.append(
            {
                "name": name,
                "ok": bool(ok),
                "severity": severity,
                "detail": safe_detail,
                "message": safe_detail,
                "remediation": safe_remediation,
            }
        )
        if not ok:
            if severity == "blocker":
                blockers.append(f"{name}: {safe_detail}")
            elif severity == "warning":
                warnings.append(f"{name}: {safe_detail}")

    # 1. Workspace root and state directory safety.
    workspace_ok = False
    try:
        root_info = _lstat(root)
        if root_info is None:
            raise ValueError("workspace directory does not exist")
        if stat.S_ISLNK(root_info.st_mode):
            raise ValueError("workspace must not be a symlink")
        if not stat.S_ISDIR(root_info.st_mode):
            raise ValueError("workspace path must be a directory")
        workspace_ok = True
        add("workspace", True, "blocker", "workspace is an existing real directory")
    except ValueError as exc:
        add(
            "workspace",
            False,
            "blocker",
            exc,
            f"Create or select a real workspace directory (not a symlink or file), then "
            f"initialize it with: bounty-hunter setup --workspace {root}",
        )

    try:
        if not workspace_ok:
            raise ValueError("workspace is not usable")
        state_info = _lstat(root / "state")
        if state_info is None:
            add("state_directory", True, "blocker", "state directory does not exist yet")
        elif stat.S_ISLNK(state_info.st_mode):
            raise ValueError("state directory must not be a symlink")
        elif not stat.S_ISDIR(state_info.st_mode):
            raise ValueError("state path must be a directory")
        else:
            add("state_directory", True, "blocker", "state directory is a real directory")
    except ValueError as exc:
        add(
            "state_directory",
            False,
            "blocker",
            exc,
            f"Inspect {root}/state with: ls -ld {root}/state; replace a symlink or "
            f"non-directory with a real private directory (or rerun bounty-hunter setup "
            f"--workspace {root})",
        )

    # 2. Workspace configuration and flags.
    cfg = None
    pipe: dict[str, Any] = {}
    flags: dict[str, bool | None] = {
        "dispatch_enabled": None,
        "cron_paused": None,
        "allow_active_testing_default": None,
    }
    autonomy: dict[str, Any] = {}
    config_ok = False
    if workspace_ok:
        try:
            cfg = load_workspace_config(root, allow_example_fallback=False)
            loaded_pipeline = cfg.pipeline.get("pipeline") if isinstance(cfg.pipeline, Mapping) else None
            if not isinstance(loaded_pipeline, dict):
                raise ValueError("workspace pipeline configuration is missing the pipeline mapping")
            pipe = loaded_pipeline
            for key in flags:
                value = pipe.get(key)
                if type(value) is not bool:
                    raise ValueError(f"pipeline.{key} must be boolean")
                flags[key] = value
            try:
                limits(cfg)
            except ValueError as exc:
                raise ValueError(_sanitize_text(exc)) from exc
            raw_autonomy = cfg.pipeline.get("autonomy", {})
            if raw_autonomy is None:
                raw_autonomy = {}
            if not isinstance(raw_autonomy, (dict, Mapping)):
                raise ValueError("autonomy configuration must be a mapping")
            autonomy = dict(raw_autonomy)
            config_ok = True
            add(
                "config",
                True,
                "blocker",
                "config valid: "
                f"dispatch_enabled={str(flags['dispatch_enabled']).lower()}, "
                f"cron_paused={str(flags['cron_paused']).lower()}, "
                f"allow_active_testing_default={str(flags['allow_active_testing_default']).lower()}",
            )
        except Exception as exc:
            detail = str(exc) if isinstance(exc, ValueError) else "configuration could not be loaded or is invalid"
            # Parser exceptions can include raw configuration lines; never echo them.
            if not isinstance(exc, ValueError):
                detail = "configuration could not be loaded or is invalid"
            add(
                "config",
                False,
                "blocker",
                detail,
                f"Initialize the workspace with: bounty-hunter setup --workspace {root}; or "
                f"fix boolean pipeline flags (dispatch_enabled, cron_paused, "
                f"allow_active_testing_default) in existing {root}/config/pipeline.yaml or "
                f".json, then verify: bounty-hunter doctor --workspace {root}",
            )
    else:
        add(
            "config",
            False,
            "blocker",
            "workspace is not valid",
            f"Run: bounty-hunter setup --workspace {root}",
        )

    if config_ok:
        aut_ok = True
        add(
            "autonomy_config",
            aut_ok,
            "blocker",
            "autonomy config loaded: "
            f"enabled={str(bool(autonomy.get('enabled', False))).lower()}, "
            f"schedules_paused={str(bool(autonomy.get('schedules_paused', True))).lower()}, "
            f"operator_inbox_enabled={str(bool(autonomy.get('operator_inbox_enabled', True))).lower()}, "
            f"redacted_livestream={str(bool(autonomy.get('redacted_livestream', False))).lower()}",
        )

        if autonomy.get("operator_inbox_enabled", True) is False:
            add(
                "operator_inbox",
                False,
                "warning",
                "autonomy.operator_inbox_enabled is false; parked human-approval items may not be recorded",
                f"Set autonomy.operator_inbox_enabled: true in "
                f"{root}/config/pipeline.yaml (or .json), then rerun: "
                f"{_preflight_command(root)}",
            )
        else:
            add("operator_inbox", True, "warning", "operator inbox is enabled for parked human-approval items")

        env_redact = os.environ.get("BOUNTY_REDACTED_LIVESTREAM", "").strip().lower() in _TRUTHY
        if autonomy.get("redacted_livestream", False) is not True and not env_redact:
            add(
                "livestream_redaction",
                False,
                "warning",
                "autonomy.redacted_livestream is not enabled; operator-facing logs may expose target details",
                f"Set autonomy.redacted_livestream: true in "
                f"{root}/config/pipeline.yaml (or .json), or export "
                f"BOUNTY_REDACTED_LIVESTREAM=true, then rerun: {_preflight_command(root)}",
            )
        else:
            add("livestream_redaction", True, "warning", "redacted livestream/export output is enabled")

    # 3. Dispatch marker consistency (read-only).
    marker = "Unknown"
    if workspace_ok:
        try:
            marker = dispatch_marker(root)
        except Exception:
            marker = "Unknown"
    if not workspace_ok:
        add(
            "marker_consistency",
            False,
            "blocker",
            "workspace is not valid",
            f"Run: bounty-hunter setup --workspace {root}",
        )
    elif marker == "Unknown":
        add(
            "marker_consistency",
            False,
            "blocker",
            "dispatch marker state is unknown (non-regular file, symlink, or unsafe state directory)",
            f"Inspect {root}/state/scout_dispatch.enabled with: ls -l "
            f"{root}/state/scout_dispatch.enabled; if it is a symlink or non-regular file, "
            f"replace it manually without following links, then rerun: "
            f"{_preflight_command(root)}",
        )
    elif not config_ok or flags["dispatch_enabled"] is None:
        add(
            "marker_consistency",
            False,
            "blocker",
            "dispatch marker cannot be reconciled because config is invalid",
            f"Fix the config blocker first, then verify with: bounty-hunter doctor "
            f"--workspace {root}; then rerun: {_preflight_command(root)}",
        )
    else:
        switch = "Disabled" if marker == "Absent" else marker
        declared = "Enabled" if flags["dispatch_enabled"] is True else "Disabled"
        if declared == switch:
            add(
                "marker_consistency",
                True,
                "blocker",
                f"marker consistent (config dispatch={declared}, marker={marker})",
            )
        else:
            add(
                "marker_consistency",
                False,
                "blocker",
                f"marker/config mismatch (config dispatch={declared}, marker={marker}); fail closed",
                f"Reconcile with: bounty-hunter live-off --workspace {root} "
                f"(restores safe defaults and removes the marker); then rerun: "
                f"{_preflight_command(root)} and re-run go-live only when ready",
            )

    # 4. Scope discovery and validation.
    scope_info: dict[str, Any] = {
        "ok": False,
        "scope": None,
        "path": None,
        "program_key": None,
        "case_id": None,
        "detail": "workspace is not valid",
        "remediation": (
            f"Initialize the workspace with: bounty-hunter setup --workspace {root}; then "
            f"obtain written authorization and create a verified scope at "
            f"{root}/cases/<case>/scope.json; rerun: "
            f"{_preflight_command(root, scope_path=scope_path)}"
        ),
    }
    config_active_requested = bool(flags.get("allow_active_testing_default") is True) or bool(
        require_active_testing is True
    )
    if workspace_ok:
        scope_info = _select_and_validate_scope(
            root,
            scope_path=scope_path,
            now=now,
            require_active_testing=config_active_requested,
        )
    add(
        "scope",
        bool(scope_info["ok"]),
        "blocker",
        scope_info["detail"],
        scope_info["remediation"] or "No action required.",
    )
    scope = scope_info.get("scope") if scope_info["ok"] else None
    program_key = scope_info.get("program_key") if scope_info["ok"] else None

    # 5. Active-testing grant (only required when active testing is requested).
    scope_allows_active = bool(
        isinstance(scope, dict) and scope.get("allow_active_testing") is True
    )
    active_requested = (
        scope_allows_active
        or bool(flags.get("allow_active_testing_default") is True)
        or bool(require_active_testing is True)
    )

    grant_info = ""
    grant_file: Path | None = _resolve_input_path(root, grant_path) if grant_path is not None else None
    if not active_requested:
        add(
            "active_grant",
            True,
            "info",
            "active testing not requested; source-only live hunting requires no active-testing grant",
            "No action required.",
        )
    elif not isinstance(scope, dict) or not program_key:
        add(
            "active_grant",
            False,
            "blocker",
            "cannot validate active-testing grant because no valid scope/program_key is available",
            f"Fix the scope blocker first; then obtain written owner approval and author an "
            f"owner_approved:true, unexpired grant under {root / active_grant.GRANT_DIR} "
            f"(or pass grant_path); rerun: "
            f"{_preflight_command(root, scope_path=scope_path, grant_path=grant_file)}",
        )
    elif scope.get("allow_active_testing") is not True:
        scope_file = scope_info.get("path") or scope_path or (root / "cases" / "<case>" / "scope.json")
        add(
            "active_grant",
            False,
            "blocker",
            "active testing requested but the valid scope is source-only (allow_active_testing is false)",
            f"Active testing requires an owner-approved active scope for {program_key} at "
            f"{scope_file} plus a matching grant, or disable active testing; obtain written "
            f"owner approval, then rerun: "
            f"{_preflight_command(root, scope_path=scope_file, grant_path=grant_file)}",
        )
    else:
        try:
            grant = _load_valid_grant(
                root,
                scope=scope,
                program_key=program_key,
                grant_path=grant_path,
                now=now,
            )
            if grant_path is not None:
                grant_file = _resolve_input_path(root, grant_path)
            else:
                try:
                    grant_file = active_grant.grant_path_for(
                        str(grant.get("program_key") or program_key), workspace=root
                    )
                except Exception:
                    plat, handle = active_grant.parse_program_key(program_key)
                    grant_file = root / active_grant.GRANT_DIR / f"{plat}__{handle}.json"
            if grant.get("persistent") is True:
                blanket_path = active_grant.blanket_approval_path(root)
                grant_info = (
                    f"valid persistent owner-approved grant for {grant['program_key']} "
                    f"under {active_grant.BLANKET_APPROVAL_NAME} (no expiry; revocable immediately)"
                )
                add("active_grant", True, "blocker", grant_info)
                add(
                    "active_grant_expiry",
                    True,
                    "info",
                    f"persistent blanket approval has no expiry; revoke immediately by deleting "
                    f"{blanket_path}, setting owner_approved: false, or setting revoked: true / "
                    f"revoked_at",
                )
            else:
                grant_info = (
                    f"valid owner-approved grant for {grant['program_key']} "
                    f"expiring {grant['expires_at']}"
                )
                add("active_grant", True, "blocker", grant_info)
                try:
                    expires = scope_guard.parse_time(grant.get("expires_at"), "grant.expires_at")
                    if expires - now <= timedelta(hours=1):
                        add(
                            "active_grant_expiry",
                            False,
                            "warning",
                            f"active-testing grant expires within 1h ({_iso(expires)})",
                            f"Ask the owner to renew written approval before {_iso(expires)} and "
                            f"update expires_at in {grant_file} (preflight never renews grants); "
                            f"rerun: {_preflight_command(root, grant_path=grant_file)}",
                        )
                    else:
                        add(
                            "active_grant_expiry",
                            True,
                            "warning",
                            f"active-testing grant has time remaining until {_iso(expires)}",
                        )
                except ValueError:
                    pass
        except (ValueError, active_grant.GrantError) as exc:
            detail = _sanitize_text(exc)
            low = detail.lower()
            try:
                plat, handle = active_grant.parse_program_key(program_key)
            except Exception:
                plat, handle = "hackerone", str(program_key).split(":", 1)[-1]
            if grant_file is None:
                grant_file = root / active_grant.GRANT_DIR / f"{plat}__{handle}.json"
            grant_text = str(grant_file)
            command = _preflight_command(
                root,
                scope_path=scope_info.get("path") or scope_path,
                grant_path=grant_file,
            )
            blanket_path = active_grant.blanket_approval_path(root)
            if "blanket approval" in low or active_grant.BLANKET_APPROVAL_NAME.lower() in low:
                remediation = (
                    f"Persistent blanket approval at {blanket_path} is missing, invalid or "
                    f"revoked: fix it (owner_approved: true, persistent: true, no expires_at) or "
                    f"remove it and supply a matching owner-approved grant; rerun: {command}"
                )
            elif "not found" in low or "no active-testing grant" in low:
                remediation = (
                    f"Obtain written owner approval and create an owner_approved:true grant for "
                    f"{program_key} at {grant_text}, or a persistent "
                    f"{active_grant.BLANKET_APPROVAL_NAME} blanket approval (preflight never "
                    f"creates grants); rerun: {command}"
                )
            elif "expired" in low:
                remediation = (
                    f"Grant for {program_key} at {grant_text} is expired: request renewed "
                    f"written owner approval and update granted_at/expires_at (<=72h lifetime), "
                    f"or use a persistent {active_grant.BLANKET_APPROVAL_NAME}; rerun: {command}"
                )
            elif "owner_approved" in low or "owner approval" in low:
                remediation = (
                    f"Grant at {grant_text} lacks explicit owner approval: obtain written owner "
                    f"approval and set owner_approved: true only if approved; rerun: {command}"
                )
            elif "future" in low:
                remediation = (
                    f"Grant timestamps at {grant_text} are in the future: correct granted_at to "
                    f"the actual owner approval time; rerun: {command}"
                )
            else:
                remediation = (
                    f"Invalid grant for {program_key} at {grant_text}: owner must supply a valid "
                    f"owner_approved:true grant matching scope hosts/assets, or a persistent "
                    f"{active_grant.BLANKET_APPROVAL_NAME} blanket approval; rerun: {command}"
                )
            add("active_grant", False, "blocker", detail, remediation)
        except Exception:
            if grant_file is None:
                try:
                    plat, handle = active_grant.parse_program_key(program_key)
                    grant_file = root / active_grant.GRANT_DIR / f"{plat}__{handle}.json"
                except Exception:
                    grant_file = root / active_grant.GRANT_DIR
            add(
                "active_grant",
                False,
                "blocker",
                "active-testing grant could not be validated",
                f"Owner must author or renew a valid owner_approved:true grant for {program_key} "
                f"at {grant_file} (preflight never creates or approves grants); inspect with: "
                f"bounty-hunter doctor --workspace {root}",
            )

    # 6. Loopback scope-proxy config and socket filesystem existence (no connect).
    sandbox_cfg: Mapping[str, Any] = {}
    if config_ok and cfg is not None and isinstance(cfg.sandboxes, Mapping):
        sandbox_cfg = cfg.sandboxes
    proxy_config_ok = True
    proxy_config_detail = "no sandbox proxy overrides configured; per-case loopback socket checked directly"
    if sandbox_cfg:
        blocked_reason = ""
        defaults = sandbox_cfg.get("defaults") if isinstance(sandbox_cfg.get("defaults"), Mapping) else {}
        egress = defaults.get("egress_mode") if isinstance(defaults, Mapping) else None
        if egress is not None and egress != "scope_proxy_only":
            blocked_reason = "sandbox defaults.egress_mode must be scope_proxy_only"
        if not blocked_reason:
            for _path, value in _iter_config_values(sandbox_cfg, "proxy_url"):
                if not _is_loopback_proxy_url(value):
                    blocked_reason = "configured proxy_url must be an explicit loopback proxy with port and no credentials"
                    break
        if not blocked_reason:
            for _path, value in _iter_config_values(sandbox_cfg, "scope_proxy_url"):
                if not _is_loopback_proxy_url(value):
                    blocked_reason = "configured scope_proxy_url must be an explicit loopback proxy with port and no credentials"
                    break
        if blocked_reason:
            proxy_config_ok = False
            proxy_config_detail = blocked_reason
        else:
            proxy_config_detail = "sandbox egress/proxy configuration is loopback scope-proxy only"
    add(
        "proxy_config",
        proxy_config_ok,
        "blocker",
        proxy_config_detail,
        "No action required."
        if proxy_config_ok
        else (
            f"Set sandboxes defaults.egress_mode: scope_proxy_only and use explicit loopback "
            f"proxy_url/scope_proxy_url values with a port and no credentials in "
            f"{root}/config/pipeline.yaml (or .json), then verify: bounty-hunter doctor "
            f"--workspace {root}"
        ),
    )

    proxy_socket_ok = False
    proxy_detail = "workspace is not valid"
    proxy_remediation = f"Initialize the workspace with: bounty-hunter setup --workspace {root}"
    proxy_socket_path: Path | None = None
    expected_socket: Path | None = None
    try:
        if not workspace_ok:
            raise ValueError("workspace is not valid")
        if not isinstance(scope, dict):
            raise ValueError("no valid scope to locate the per-case scope proxy socket")
        candidates = _scope_proxy_candidates(scope_info, root)
        if not candidates:
            raise ValueError("missing per-case loopback scope proxy socket")
        if len(candidates) == 1:
            expected_socket = candidates[0]
        valid_sockets: list[Path] = []
        for socket_path in candidates:
            if len(str(socket_path).encode("utf-8")) > proxy_manager.MAX_UNIX_SOCKET_PATH:
                raise ValueError("scope proxy socket path exceeds the 96-byte AF_UNIX limit")
            if proxy_manager.verify_exclusive_socket_dir(socket_path):
                valid_sockets.append(socket_path)
        if len(valid_sockets) == 1:
            proxy_socket_path = valid_sockets[0]
            proxy_socket_ok = True
            proxy_detail = f"exclusive loopback scope proxy socket exists: {proxy_socket_path}"
            proxy_remediation = "No action required."
        elif len(valid_sockets) > 1:
            raise ValueError("ambiguous scope proxy sockets found; pass a case-scoped scope_path")
        else:
            expected = candidates[0]
            raise ValueError(f"scope proxy socket missing or directory not exclusive: {expected}")
    except ValueError as exc:
        proxy_detail = _sanitize_text(exc)
        low = proxy_detail.lower()
        command = _preflight_command(
            root, scope_path=scope_info.get("path") or scope_path, grant_path=grant_path
        )
        if not workspace_ok:
            proxy_remediation = (
                f"Create/initialize a real workspace first with: bounty-hunter setup "
                f"--workspace {root}"
            )
        elif not isinstance(scope, dict):
            proxy_remediation = (
                f"Fix the scope blocker first so the per-case proxy socket path is known, then "
                f"start the loopback scope proxy and rerun: {command}"
            )
        elif "ambiguous" in low:
            proxy_remediation = (
                f"Pass an explicit case-scoped --scope-path so exactly one loopback scope proxy "
                f"socket is selected, then rerun: {command}"
            )
        elif "exceeds" in low:
            proxy_remediation = (
                f"Use a shorter workspace/case path so the scope proxy socket stays within the "
                f"96-byte AF_UNIX limit, then rerun: {command}"
            )
        else:
            socket_hint = str(
                expected_socket
                or f"{root}/state/researcher-proxies/run/<case>/proxy.sock"
            )
            proxy_remediation = (
                f"Start the per-case loopback scope proxy so {socket_hint} exists in a 0700 "
                f"directory containing only proxy.sock; restrict perms with: chmod 700 "
                f"{root}/state/researcher-proxies; verify: bounty-hunter doctor --workspace {root}"
            )
    add("proxy_socket", proxy_socket_ok, "blocker", proxy_detail, proxy_remediation)

    if workspace_ok:
        state_dir = root / PROXY_STATE_RELATIVE
        info = _lstat(state_dir)
        if info is not None and not stat.S_ISLNK(info.st_mode) and stat.S_ISDIR(info.st_mode):
            try:
                mode = stat.S_IMODE(info.st_mode)
            except OSError:
                mode = None
            if mode is not None and _is_posix_os() and (mode & 0o077):
                add(
                    "proxy_permissions",
                    False,
                    "warning",
                    f"proxy state directory permissions are {oct(mode)}; expected 0o700",
                    f"Restrict the proxy state directory with: chmod 700 {state_dir}; then rerun: "
                    f"{_preflight_command(root, scope_path=scope_path, grant_path=grant_path)}",
                )
            else:
                add(
                    "proxy_permissions",
                    True,
                    "warning",
                    "proxy state directory permissions are private",
                )

    # 7. Cheap Bubblewrap check (warning only; never smoke-executes bwrap here).
    bwrap_bin = shutil.which("bwrap")
    if bwrap_bin:
        add(
            "bwrap",
            True,
            "warning",
            "bwrap binary found; full sandbox isolation still requires scope-proxy verification",
        )
    else:
        add(
            "bwrap",
            False,
            "warning",
            "bwrap binary not found; live hunting isolation is unavailable on this host",
            f"Install Bubblewrap (for example the bubblewrap package) on Linux, then check: "
            f"bounty-hunter doctor --workspace {root}",
        )

    # 8. Explicit authorization acknowledgement reminder.
    go_live_command = f"bounty-hunter go-live --workspace {root} --acknowledge-authorized-scope"
    if require_active_testing is True:
        go_live_command += " --active-testing"
    if scope_path is not None:
        go_live_command += f" --scope-path {scope_info.get('path') or scope_path}"
    if grant_path is not None:
        go_live_command += f" --grant-path {grant_file or grant_path}"
    add(
        "authorization_acknowledgement",
        True,
        "info",
        "enable_live_hunting requires acknowledge_authorized_scope=True confirming written "
        "authorization for every live target; preflight never grants authorization or contacts targets",
        f"Confirm written authorization/owner approval for every live target, then explicitly "
        f"run: {go_live_command}",
    )

    return LivePreflightReport(
        ready=len(blockers) == 0,
        checks=checks,
        blockers=blockers,
        warnings=warnings,
        checked_at=_iso(now),
        next_steps=_guidance_entries(checks),
    )


def live_preflight(
    workspace: Path | str,
    *,
    now: datetime | str | None = None,
    scope_path: Path | str | None = None,
    grant_path: Path | str | None = None,
) -> LivePreflightReport:
    """Read-only, zero-network preflight for live hunting."""
    root = Path(workspace).expanduser()
    now_dt = _coerce_now(now)
    return _build_preflight(
        root,
        now=now_dt,
        scope_path=scope_path,
        grant_path=grant_path,
        require_active_testing=None,
    )


def _readiness_paths(
    root: Path,
    *,
    scope_path: Path | str | None,
    grant_path: Path | str | None,
) -> dict[str, Any]:
    """Collect the filesystem paths inspected by readiness guidance (read-only)."""
    paths: dict[str, Any] = {
        "workspace": str(root),
        "config_yaml": str(root / "config" / "pipeline.yaml"),
        "config_json": str(root / "config" / "pipeline.json"),
        "state_directory": str(root / "state"),
        "marker": str(_marker_path(root)),
        "proxy_state_directory": str(root / PROXY_STATE_RELATIVE),
        "proxy_run_directory": str(root / PROXY_STATE_RELATIVE / "run"),
        "proxy_socket": None,
        "scope": None,
        "scope_explicit": scope_path is not None,
        "scope_candidates": [],
        "grant": None,
        "grant_explicit": grant_path is not None,
        "grant_directory": str(root / active_grant.GRANT_DIR),
        "blanket_approval": str(active_grant.blanket_approval_path(root)),
        "blanket_approval_present": bool(active_grant.blanket_approval_present(root)),
        "audit": str(_audit_path(root)),
    }

    resolved_scope: Path | None = None
    try:
        resolved_scope = _discover_scope_path(root, scope_path)
    except Exception:
        if scope_path is not None:
            try:
                resolved_scope = _resolve_input_path(root, scope_path)
            except Exception:
                resolved_scope = None

    candidates: list[Path] = []
    if resolved_scope is not None:
        candidates.append(resolved_scope)
    cases_dir = root / "cases"
    try:
        info = _lstat(cases_dir)
        if (
            info is not None
            and not stat.S_ISLNK(info.st_mode)
            and stat.S_ISDIR(info.st_mode)
        ):
            for entry in sorted(cases_dir.iterdir(), key=lambda item: item.name):
                entry_info = _lstat(entry)
                if (
                    entry_info is None
                    or stat.S_ISLNK(entry_info.st_mode)
                    or not stat.S_ISDIR(entry_info.st_mode)
                ):
                    continue
                for name in ("researcher-scope.json", "scope.json"):
                    candidate = entry / name
                    if os.path.lexists(candidate):
                        if candidate not in candidates:
                            candidates.append(candidate)
                        break
    except Exception:
        pass
    for name in ("researcher-scope.json", "scope.json"):
        candidate = root / name
        if os.path.lexists(candidate):
            if candidate not in candidates:
                candidates.append(candidate)
            break
    paths["scope_candidates"] = [str(candidate) for candidate in candidates]
    if resolved_scope is not None:
        paths["scope"] = str(resolved_scope)
    elif len(candidates) == 1:
        paths["scope"] = str(candidates[0])

    resolved_grant: Path | None = None
    if grant_path is not None:
        try:
            resolved_grant = _resolve_input_path(root, grant_path)
        except Exception:
            resolved_grant = None
    elif resolved_scope is not None:
        try:
            info = _lstat(resolved_scope)
            if (
                info is not None
                and not stat.S_ISLNK(info.st_mode)
                and stat.S_ISREG(info.st_mode)
            ):
                raw = _read_regular_bytes(resolved_scope, MAX_JSON_BYTES)
                scope_doc = json.loads(raw.decode("utf-8"))
                if isinstance(scope_doc, dict):
                    key = scope_guard.program_key(scope_doc)
                    canonical = active_grant.grant_path_for(key, workspace=root)
                    resolved_grant = canonical
                    plat, handle = active_grant.parse_program_key(key)
                    legacy = root / active_grant.GRANT_DIR / f"{handle}.json"
                    if (
                        not os.path.lexists(canonical)
                        and plat == "hackerone"
                        and os.path.lexists(legacy)
                    ):
                        resolved_grant = legacy
        except Exception:
            pass
    if resolved_grant is not None:
        paths["grant"] = str(resolved_grant)

    if resolved_scope is not None:
        case_id = _selected_case_id(root, resolved_scope)
        if case_id:
            try:
                paths["proxy_socket"] = str(
                    proxy_manager.socket_for(case_id, root / PROXY_STATE_RELATIVE)
                )
            except Exception:
                paths["proxy_socket"] = None
        else:
            try:
                socket_candidates = _scope_proxy_candidates({"case_id": None}, root)
            except Exception:
                socket_candidates = []
            if len(socket_candidates) == 1:
                paths["proxy_socket"] = str(socket_candidates[0])
            elif socket_candidates:
                paths["proxy_socket_candidates"] = [
                    str(item) for item in socket_candidates
                ]
    return paths


def _flatten_paths_checked(paths: Mapping[str, Any]) -> list[str]:
    ordered: list[str] = []
    for key in (
        "workspace",
        "scope",
        "grant",
        "blanket_approval",
        "config_yaml",
        "config_json",
        "state_directory",
        "marker",
        "proxy_state_directory",
        "proxy_socket",
        "audit",
    ):
        value = paths.get(key)
        if isinstance(value, str) and value and value not in ordered:
            ordered.append(value)
    for key in ("scope_candidates", "proxy_socket_candidates"):
        values = paths.get(key)
        if isinstance(values, list):
            for value in values:
                if isinstance(value, str) and value and value not in ordered:
                    ordered.append(value)
    return ordered


def readiness_guide(
    workspace: Path | str,
    *,
    now: datetime | str | None = None,
    scope_path: Path | str | None = None,
    grant_path: Path | str | None = None,
    active_testing: bool = False,
) -> dict[str, Any]:
    """Read-only, zero-network guided workflow for reaching live-hunting readiness.

    Returns a JSON-safe status with the preflight summary, ordered remediation
    steps/commands, inspected paths, explicit owner-approval/acknowledgement
    reminders, and whether active testing requires an owner-approved grant. This
    helper never writes files, enables dispatch, creates/approves scopes or
    grants, or contacts targets.
    """
    root = Path(workspace).expanduser()
    now_dt = _coerce_now(now)
    report = _build_preflight(
        root,
        now=now_dt,
        scope_path=scope_path,
        grant_path=grant_path,
        require_active_testing=True if active_testing else None,
    )
    report_dict = report.to_dict()
    paths = _readiness_paths(
        root,
        scope_path=scope_path,
        grant_path=grant_path,
    )

    grant_check = next(
        (
            check
            for check in report.checks
            if isinstance(check, Mapping) and check.get("name") == "active_grant"
        ),
        None,
    )
    grant_required = not (
        isinstance(grant_check, Mapping)
        and bool(grant_check.get("ok"))
        and "active testing not requested"
        in str(grant_check.get("detail", "")).lower()
    )

    blanket_present = bool(paths.get("blanket_approval_present"))
    blanket_valid = False
    if blanket_present:
        try:
            active_grant.load_blanket_approval(workspace=root, now=now_dt)
            blanket_valid = True
        except Exception:
            blanket_valid = False
    grant_file_present = False
    if grant_path is None and isinstance(paths.get("grant"), str) and paths["grant"]:
        grant_file_present = os.path.lexists(paths["grant"])
    other_blockers = [
        str(check.get("name", ""))
        for check in report.checks
        if isinstance(check, Mapping)
        and not bool(check.get("ok"))
        and str(check.get("severity", "")) == "blocker"
        and check.get("name") != "active_grant"
    ]
    can_create_persistent = bool(
        grant_required
        and not blanket_present
        and grant_path is None
        and not grant_file_present
        and isinstance(grant_check, Mapping)
        and not bool(grant_check.get("ok"))
        and not other_blockers
    )

    enable_command = (
        f"bounty-hunter go-live --workspace {shlex.quote(str(root))} "
        "--acknowledge-authorized-scope"
    )
    if active_testing:
        enable_command += " --active-testing"
    if can_create_persistent:
        enable_command += " --create-persistent-approval"
    if scope_path is not None:
        resolved_scope = paths.get("scope") or _resolve_input_path(root, scope_path)
        enable_command += f" --scope-path {shlex.quote(str(resolved_scope))}"
    if grant_path is not None:
        resolved_grant = paths.get("grant") or _resolve_input_path(root, grant_path)
        enable_command += f" --grant-path {shlex.quote(str(resolved_grant))}"

    if report.ready:
        acknowledgement_action = (
            "Confirm written authorization/owner approval for every live target, then "
            f"explicitly run: {enable_command}"
        )
    elif can_create_persistent:
        acknowledgement_action = (
            "Confirm written authorization/owner approval for every live target, then press "
            "Enable live hunting in the desktop Go-live page or explicitly run: "
            f"{enable_command}"
        )
    else:
        acknowledgement_action = (
            "After resolving blockers, confirm written authorization/owner approval for every "
            f"live target, then explicitly run: {enable_command}"
        )
    if active_testing:
        acknowledgement_action += (
            " (active testing requires a valid owner-approved grant matching the active "
            "scope: expiring <=72h or persistent under BLANKET_APPROVAL.json)"
        )
    elif grant_required:
        acknowledgement_action += (
            " (current scope/config implies active testing and requires a valid "
            "owner-approved grant; add --active-testing only if enabling active testing)"
        )
    else:
        acknowledgement_action += (
            " (active testing is not requested; if requested later it requires a valid "
            "owner-approved grant matching an active scope)"
        )

    next_steps = [
        dict(step)
        for step in report_dict.get("next_steps", [])
        if isinstance(step, Mapping)
        and step.get("check") != "authorization_acknowledgement"
    ]
    if can_create_persistent:
        next_steps.append(
            {
                "priority": "setup",
                "severity": "info",
                "check": "one_click_persistent_approval",
                "action": _sanitize_text(
                    "One-click setup can create the persistent "
                    f"{active_grant.BLANKET_APPROVAL_NAME} approval (GET/HEAD at "
                    f"{DEFAULT_PERSISTENT_MAX_RPS:g} RPS, no expiry, revocable immediately) "
                    "and enable live hunting after your explicit acknowledgement in the "
                    "desktop Go-live page or with --create-persistent-approval.",
                    MAX_REMEDIATION_CHARS,
                ),
            }
        )
    next_steps.append(
        {
            "priority": "acknowledgement",
            "severity": "info",
            "check": "authorization_acknowledgement",
            "action": _sanitize_text(
                acknowledgement_action, MAX_REMEDIATION_CHARS
            ),
        }
    )
    steps = [str(step.get("action", "")) for step in next_steps]

    return {
        "status": "ready" if report.ready else "blocked",
        "ready": bool(report.ready),
        "workspace": str(root),
        "checked_at": report.checked_at,
        "active_testing": bool(active_testing),
        "active_testing_requested": bool(grant_required),
        "active_testing_requires_grant": bool(grant_required),
        "grant_required": bool(grant_required),
        "requires_grant": bool(grant_required),
        "preflight": report_dict,
        "preflight_summary": _preflight_summary(report),
        "next_steps": next_steps,
        "steps": steps,
        "paths": paths,
        "paths_checked": _flatten_paths_checked(paths),
        "persistent_approval_present": blanket_present,
        "persistent_approval_valid": blanket_valid,
        "can_create_persistent_approval": can_create_persistent,
        "one_click_setup_available": bool(report.ready or can_create_persistent),
        "owner_approval_reminder": _sanitize_text(OWNER_APPROVAL_REMINDER, 700),
        "owner_approval_required": True,
        "acknowledgement_required": True,
        "read_only": True,
        "network_io": False,
    }


def format_readiness_guide(
    workspace: Path | str,
    *,
    now: datetime | str | None = None,
    scope_path: Path | str | None = None,
    grant_path: Path | str | None = None,
    active_testing: bool = False,
) -> str:
    """Render the read-only readiness guide as bounded, sanitized text."""
    guide = readiness_guide(
        workspace,
        now=now,
        scope_path=scope_path,
        grant_path=grant_path,
        active_testing=active_testing,
    )
    ready = bool(guide.get("ready"))
    lines = [
        f"Live hunting readiness guide: {'READY' if ready else 'BLOCKED'}",
        f"Workspace: {_sanitize_text(guide.get('workspace', ''), MAX_MESSAGE_CHARS)}",
        f"Checked at: {_sanitize_text(guide.get('checked_at', ''), 80)}",
        f"Active testing: requested={str(bool(guide.get('active_testing'))).lower()}, "
        f"requires owner-approved grant={str(bool(guide.get('active_testing_requires_grant'))).lower()}",
    ]
    summary = guide.get("preflight_summary") or {}
    lines.append(
        "Preflight: "
        f"{'READY' if summary.get('ready') else 'NOT READY'} "
        f"(blockers={summary.get('blocker_count', 0)}, warnings={summary.get('warning_count', 0)})"
    )
    paths = guide.get("paths") if isinstance(guide.get("paths"), Mapping) else {}
    lines.append("Paths checked:")
    for key in (
        "workspace",
        "scope",
        "grant",
        "blanket_approval",
        "config_yaml",
        "config_json",
        "state_directory",
        "marker",
        "proxy_socket",
        "audit",
    ):
        value = paths.get(key)
        if isinstance(value, str) and value:
            lines.append(f"  - {key}: {_sanitize_text(value, MAX_MESSAGE_CHARS)}")
    candidates = paths.get("scope_candidates")
    if isinstance(candidates, list) and candidates:
        lines.append("  - scope_candidates:")
        for candidate in candidates[:10]:
            lines.append(f"      - {_sanitize_text(candidate, MAX_MESSAGE_CHARS)}")
    steps = guide.get("steps") if isinstance(guide.get("steps"), list) else []
    if steps:
        lines.append(f"Steps ({len(steps)}):")
        for index, step in enumerate(steps, 1):
            lines.append(f"  {index}. {_sanitize_text(step, MAX_REMEDIATION_CHARS)}")
    blockers = summary.get("blockers") if isinstance(summary, Mapping) else []
    if isinstance(blockers, list) and blockers:
        lines.append(f"Blockers ({len(blockers)}):")
        for blocker in blockers:
            lines.append(f"  - {_sanitize_text(blocker, MAX_MESSAGE_CHARS)}")
    lines.append(
        "Owner approval reminder: "
        f"{_sanitize_text(guide.get('owner_approval_reminder', ''), 700)}"
    )
    lines.append(
        "Result: read-only guidance; made no changes and performed no network I/O. "
        "Live hunting still requires explicit acknowledgement and owner approval."
    )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Explicit enable / disable / status
# ---------------------------------------------------------------------------

def _real_workspace(root: Path) -> None:
    info = _lstat(root)
    if info is None:
        raise ValueError("workspace directory does not exist")
    if stat.S_ISLNK(info.st_mode):
        raise ValueError("workspace must not be a symlink")
    if not stat.S_ISDIR(info.st_mode):
        raise ValueError("workspace path must be a directory")


def _persistent_blanket_document(
    *,
    now: datetime,
    max_requests_per_second: Any = DEFAULT_PERSISTENT_MAX_RPS,
    default_methods: Any = None,
    allowed_programs: Any = None,
    notes: str = "Owner-approved persistent live hunting via Go-live setup.",
) -> dict[str, Any]:
    """Build and locally validate a persistent blanket approval document."""
    if isinstance(max_requests_per_second, bool) or not isinstance(
        max_requests_per_second, (int, float)
    ):
        raise ValueError("max_requests_per_second must be a number > 0 and <= 1")
    rps = float(max_requests_per_second)
    if not math.isfinite(rps) or rps <= 0 or rps > 1.0:
        raise ValueError("max_requests_per_second must be > 0 and <= 1")
    methods_raw = (
        list(default_methods)
        if default_methods is not None
        else list(DEFAULT_PERSISTENT_METHODS)
    )
    try:
        methods = active_grant._validate_methods(methods_raw)
    except active_grant.GrantError as exc:
        raise ValueError(str(exc)) from exc
    allowed: list[str] | None = None
    if allowed_programs is not None:
        if isinstance(allowed_programs, str) or not isinstance(allowed_programs, (list, tuple)):
            raise ValueError("allowed_programs must be a nonempty list of program keys or omitted")
        allowed = []
        for item in allowed_programs:
            if not isinstance(item, str) or not item.strip():
                raise ValueError("allowed_programs entries must be nonempty strings")
            allowed.append(item.strip().lower())
        if not allowed:
            raise ValueError("allowed_programs must be a nonempty list or omitted")
    doc: dict[str, Any] = {
        "owner_approved": True,
        "persistent": True,
        "approved_at": _iso(now),
        "max_requests_per_second": rps,
        "default_methods": methods,
        "notes": _sanitize_text(notes, MAX_MESSAGE_CHARS),
    }
    if allowed is not None:
        doc["allowed_programs"] = allowed
    return doc


def create_persistent_blanket_approval(
    workspace: Path | str,
    *,
    acknowledge_authorized_scope: bool = False,
    now: datetime | str | None = None,
    max_requests_per_second: Any = DEFAULT_PERSISTENT_MAX_RPS,
    default_methods: Any = None,
    allowed_programs: Any = None,
    notes: str = "Owner-approved persistent live hunting via Go-live setup.",
    append_audit: bool = True,
) -> dict[str, Any]:
    """Explicitly create ``BLANKET_APPROVAL.json`` for persistent live testing.

    This is an owner write action, never called by read-only guidance or any
    autonomous workflow. It requires ``acknowledge_authorized_scope=True``,
    refuses to overwrite an existing blanket file (valid or not), writes the
    new file atomically with mode 0600, validates it with the live loader, and
    records an audit entry. Defaults are intentionally narrow (GET/HEAD at
    0.2 RPS, no expiry, no program allowlist so future live targets are covered)
    and are immediately revocable by deletion or the usual revoked fields.
    """
    root = Path(workspace).expanduser()
    now_dt = _coerce_now(now)
    path = active_grant.blanket_approval_path(root)
    audit_path = _audit_path(root)

    def failure(error: str) -> dict[str, Any]:
        return {
            "ok": False,
            "created": False,
            "path": str(path),
            "blanket_approval": active_grant.BLANKET_APPROVAL_NAME,
            "error": _sanitize_text(error),
            "audit_path": str(audit_path),
            "at": _iso(now_dt),
            "read_only": False,
            "network_io": False,
        }

    if acknowledge_authorized_scope is not True:
        return failure(
            "explicit acknowledgement required: pass acknowledge_authorized_scope=True after "
            "confirming written authorization for every live target"
        )
    try:
        _real_workspace(root)
        if active_grant.blanket_approval_present(root):
            try:
                loaded = active_grant.load_blanket_approval(workspace=root, now=now_dt)
            except Exception as exc:
                return failure(
                    f"existing {active_grant.BLANKET_APPROVAL_NAME} is invalid or revoked; "
                    f"refusing to overwrite it: {exc}"
                )
            return {
                "ok": True,
                "created": False,
                "already_present": True,
                "path": str(path),
                "blanket_approval": active_grant.BLANKET_APPROVAL_NAME,
                "owner_approved": True,
                "persistent": True,
                "approved_at": loaded["approved_at"],
                "max_requests_per_second": loaded["max_requests_per_second"],
                "default_methods": loaded["default_methods"],
                "allowed_programs": loaded["allowed_programs"],
                "notes": loaded.get("notes", ""),
                "audit_path": str(audit_path),
                "at": _iso(now_dt),
                "read_only": False,
                "network_io": False,
            }
        _check_state_and_marker(root)
        _check_audit_destination(root)
        document = _persistent_blanket_document(
            now=now_dt,
            max_requests_per_second=max_requests_per_second,
            default_methods=default_methods,
            allowed_programs=allowed_programs,
            notes=notes,
        )
        _ensure_private_chain(root, "state", "active-testing", mode=0o700)
        if active_grant.blanket_approval_present(root):
            return failure(
                f"{active_grant.BLANKET_APPROVAL_NAME} appeared while preparing setup; "
                "retry and review the existing file"
            )
        payload = (
            json.dumps(document, indent=2, sort_keys=False, allow_nan=False) + "\n"
        ).encode("utf-8")
        _atomic_write_private(path, payload, 0o600, exclusive=True)
        try:
            loaded = active_grant.load_blanket_approval(workspace=root, now=now_dt)
            if append_audit:
                _append_audit(
                    root,
                    {
                        "action": "persistent_approval",
                        "at": _iso(now_dt),
                        "ok": True,
                        "path": str(path),
                        "owner_approved": True,
                        "persistent": True,
                        "max_requests_per_second": loaded["max_requests_per_second"],
                        "default_methods": list(loaded["default_methods"]),
                        "allowed_programs": loaded["allowed_programs"],
                    },
                    now=now_dt,
                )
        except Exception:
            try:
                _remove_regular_file(path)
            except Exception:
                pass
            raise
        return {
            "ok": True,
            "created": True,
            "already_present": False,
            "path": str(path),
            "blanket_approval": active_grant.BLANKET_APPROVAL_NAME,
            "owner_approved": True,
            "persistent": True,
            "approved_at": loaded["approved_at"],
            "max_requests_per_second": loaded["max_requests_per_second"],
            "default_methods": loaded["default_methods"],
            "allowed_programs": loaded["allowed_programs"],
            "notes": loaded.get("notes", ""),
            "audit_path": str(audit_path),
            "at": _iso(now_dt),
            "read_only": False,
            "network_io": False,
        }
    except Exception as exc:
        return failure(
            str(exc) if isinstance(exc, ValueError) else "persistent blanket approval creation failed"
        )


def _read_config_text(root: Path) -> tuple[Path, bytes, str]:
    pipe_path = _pipeline_config_path(root)
    original = _read_regular_bytes(pipe_path, MAX_CONFIG_BYTES)
    try:
        text = original.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("pipeline configuration is not valid UTF-8") from exc
    return pipe_path, original, text


def _restore_config_and_marker(
    root: Path,
    pipe_path: Path,
    original_config: bytes,
    marker_existed: bool,
    original_marker: bytes | None,
) -> None:
    try:
        _atomic_write_private(pipe_path, original_config, 0o600)
    except Exception:
        pass
    try:
        marker = _marker_path(root)
        if marker_existed and original_marker is not None:
            _ensure_private_chain(root, "state", mode=0o700)
            _atomic_write_private(marker, original_marker, 0o600)
        elif not marker_existed:
            info = _lstat(marker)
            if info is not None and stat.S_ISREG(info.st_mode) and not stat.S_ISLNK(info.st_mode):
                os.unlink(marker)
    except Exception:
        pass


def _enable_failure(
    root: Path,
    preflight: LivePreflightReport,
    error: str,
    *,
    now: datetime,
) -> dict[str, Any]:
    return {
        "ok": False,
        "enabled": False,
        "error": _sanitize_text(error),
        "audit_path": str(_audit_path(root)),
        "preflight": preflight.to_dict(),
        "at": _iso(now),
    }


def enable_live_hunting(
    workspace: Path | str,
    *,
    acknowledge_authorized_scope: bool = False,
    enable_dispatch: bool = True,
    allow_active_testing: bool = False,
    now: datetime | str | None = None,
    scope_path: Path | str | None = None,
    grant_path: Path | str | None = None,
    unpause_cron: bool = False,
    create_persistent_approval: bool = False,
    persistent_max_requests_per_second: Any = DEFAULT_PERSISTENT_MAX_RPS,
    persistent_default_methods: Any = None,
    persistent_allowed_programs: Any = None,
) -> dict[str, Any]:
    """Explicitly enable live hunting (dispatch and/or active testing), fail closed.

    When ``create_persistent_approval=True`` and active testing is requested
    with no grant yet, an explicit acknowledgement also creates the persistent
    ``BLANKET_APPROVAL.json`` with safe defaults (one-click setup). The file is
    created transactionally: if preflight or enablement still fails, it is
    removed again. Existing blanket files are never overwritten.
    """
    root = Path(workspace).expanduser()
    now_dt = _coerce_now(now)
    preflight = _build_preflight(
        root,
        now=now_dt,
        scope_path=scope_path,
        grant_path=grant_path,
        require_active_testing=bool(allow_active_testing),
    )
    if acknowledge_authorized_scope is not True:
        return _enable_failure(
            root,
            preflight,
            "explicit acknowledgement required: pass acknowledge_authorized_scope=True after "
            "confirming written authorization for every live target",
            now=now_dt,
        )
    if not enable_dispatch and not allow_active_testing:
        return _enable_failure(
            root,
            preflight,
            "no live capability requested (enable_dispatch and allow_active_testing are both false)",
            now=now_dt,
        )

    created_blanket_path: Path | None = None
    persistent_created = False
    if (
        create_persistent_approval
        and allow_active_testing
        and not preflight.ready
        and grant_path is None
        and not active_grant.blanket_approval_present(root)
    ):
        active_grant_check = next(
            (
                check
                for check in preflight.checks
                if isinstance(check, Mapping) and check.get("name") == "active_grant"
            ),
            None,
        )
        active_grant_blocked = bool(
            isinstance(active_grant_check, Mapping)
            and not active_grant_check.get("ok")
            and str(active_grant_check.get("severity", "")) == "blocker"
        )
        other_blockers = [
            check
            for check in preflight.checks
            if isinstance(check, Mapping)
            and not check.get("ok")
            and str(check.get("severity", "")) == "blocker"
            and check.get("name") != "active_grant"
        ]
        existing_grant_file = False
        if active_grant_blocked and not other_blockers:
            try:
                readiness_paths = _readiness_paths(
                    root, scope_path=scope_path, grant_path=None
                )
                grant_candidate = readiness_paths.get("grant")
                existing_grant_file = bool(
                    isinstance(grant_candidate, str)
                    and grant_candidate
                    and os.path.lexists(grant_candidate)
                )
            except Exception:
                existing_grant_file = True
        if existing_grant_file:
            return _enable_failure(
                root,
                preflight,
                "existing active-testing grant file is invalid, expired, revoked, or "
                "mismatched; fix or remove it before one-click persistent approval setup",
                now=now_dt,
            )
        if active_grant_blocked and not other_blockers:
            creation = create_persistent_blanket_approval(
                root,
                acknowledge_authorized_scope=True,
                now=now_dt,
                max_requests_per_second=persistent_max_requests_per_second,
                default_methods=persistent_default_methods,
                allowed_programs=persistent_allowed_programs,
                append_audit=False,
            )
            if not creation.get("ok"):
                return _enable_failure(
                    root,
                    preflight,
                    str(creation.get("error") or "persistent blanket approval creation failed"),
                    now=now_dt,
                )
            if creation.get("created") is True:
                created_blanket_path = Path(str(creation.get("path")))
                persistent_created = True
            preflight = _build_preflight(
                root,
                now=now_dt,
                scope_path=scope_path,
                grant_path=grant_path,
                require_active_testing=bool(allow_active_testing),
            )
            if not preflight.ready:
                if created_blanket_path is not None:
                    try:
                        _remove_regular_file(created_blanket_path)
                    except Exception:
                        pass
                    created_blanket_path = None
                    persistent_created = False
                return _enable_failure(
                    root,
                    preflight,
                    "preflight blocked: fix all blockers before enabling live hunting",
                    now=now_dt,
                )

    if not preflight.ready:
        return _enable_failure(
            root,
            preflight,
            "preflight blocked: fix all blockers before enabling live hunting",
            now=now_dt,
        )

    audit_path = _audit_path(root)
    backup_path: Path | None = None
    pipe_path: Path | None = None
    original_config: bytes | None = None
    marker_existed = False
    original_marker: bytes | None = None
    try:
        _real_workspace(root)
        _check_state_and_marker(root)
        _check_audit_destination(root)
        pipe_path, original_config, original_text = _read_config_text(root)

        marker = _marker_path(root)
        marker_info = _lstat(marker)
        if marker_info is not None:
            if stat.S_ISLNK(marker_info.st_mode) or not stat.S_ISREG(marker_info.st_mode):
                raise ValueError("refusing invalid dispatch marker")
            marker_existed = True
            original_marker = _read_regular_bytes(marker, MAX_MARKER_BYTES)

        dispatch_enabled = bool(enable_dispatch)
        active_default = bool(allow_active_testing)
        cron_paused = not (bool(unpause_cron) and dispatch_enabled)
        updates = {
            "dispatch_enabled": dispatch_enabled,
            "allow_active_testing_default": active_default,
            "cron_paused": cron_paused,
        }
        updated_text = _updated_pipeline_text(original_text, updates, suffix=pipe_path.suffix)

        backup_path = _write_config_backup(root, original_config, pipe_path.suffix, now=now_dt)
        _atomic_write_private(pipe_path, updated_text.encode("utf-8"), 0o600)
        if dispatch_enabled:
            _write_marker(root)
        else:
            _remove_marker_safe(root)

        cfg = load_workspace_config(root, allow_example_fallback=False)
        loaded_pipe = cfg.pipeline.get("pipeline") if isinstance(cfg.pipeline, Mapping) else None
        if not isinstance(loaded_pipe, dict):
            raise ValueError("pipeline configuration verification failed")
        for key, expected in updates.items():
            if loaded_pipe.get(key) is not (True if expected else False):
                raise ValueError(f"pipeline configuration verification failed for {key}")
        policy = dispatch_policy(cfg)
        expected_gate = "Enabled" if dispatch_enabled else "Disabled"
        if policy.get("effective") != expected_gate:
            raise ValueError(
                f"dispatch verification failed: expected {expected_gate}, got {policy.get('effective')}"
            )

        backup_rel = str(backup_path.relative_to(root)) if backup_path.is_relative_to(root) else str(backup_path)
        entry = {
            "action": "enable",
            "at": _iso(now_dt),
            "ok": True,
            "flags": {
                "dispatch_enabled": dispatch_enabled,
                "allow_active_testing_default": active_default,
                "cron_paused": cron_paused,
            },
            "marker": str(policy.get("marker") or "Unknown"),
            "dispatch_gate": str(policy.get("effective") or "Blocked"),
            "backup": backup_rel,
            "preflight": _preflight_summary(preflight),
        }
        if persistent_created:
            entry["persistent_approval"] = {
                "created": True,
                "path": str(active_grant.blanket_approval_path(root)),
                "approval_source": active_grant.BLANKET_APPROVAL_NAME,
            }
        _append_audit(root, entry, now=now_dt)
    except Exception as exc:
        if pipe_path is not None and original_config is not None:
            _restore_config_and_marker(
                root,
                pipe_path,
                original_config,
                marker_existed,
                original_marker,
            )
        if created_blanket_path is not None:
            try:
                _remove_regular_file(created_blanket_path)
            except Exception:
                pass
            created_blanket_path = None
            persistent_created = False
        return _enable_failure(
            root,
            preflight,
            str(exc) if isinstance(exc, ValueError) else "live hunting enable failed",
            now=now_dt,
        )

    result = {
        "ok": True,
        "enabled": True,
        "dispatch_enabled": dispatch_enabled,
        "allow_active_testing_default": active_default,
        "cron_paused": cron_paused,
        "unpause_cron_requested": bool(bool(unpause_cron) and dispatch_enabled),
        "dispatch_gate": str(policy.get("effective") or "Blocked"),
        "marker": str(policy.get("marker") or "Unknown"),
        "backup_path": str(backup_path) if backup_path is not None else None,
        "audit_path": str(audit_path),
        "preflight": preflight.to_dict(),
        "persistent_approval_created": bool(persistent_created),
        "persistent_approval_path": (
            str(active_grant.blanket_approval_path(root))
            if (persistent_created or active_grant.blanket_approval_present(root))
            else None
        ),
        "at": _iso(now_dt),
    }
    return result


def disable_live_hunting(
    workspace: Path | str,
    *,
    now: datetime | str | None = None,
) -> dict[str, Any]:
    """Atomically restore safe defaults: dispatch/active testing off, cron paused, marker removed."""
    root = Path(workspace).expanduser()
    now_dt = _coerce_now(now)
    preflight_before = live_preflight(root, now=now_dt)
    audit_path = _audit_path(root)

    def failure(error: str) -> dict[str, Any]:
        return {
            "ok": False,
            "enabled": False,
            "error": _sanitize_text(error),
            "audit_path": str(audit_path),
            "preflight": preflight_before.to_dict(),
            "at": _iso(now_dt),
        }

    pipe_path: Path | None = None
    original_config: bytes | None = None
    marker_existed = False
    original_marker: bytes | None = None
    try:
        _real_workspace(root)
        _check_state_and_marker(root)
        _check_audit_destination(root)
        pipe_path, original_config, original_text = _read_config_text(root)

        marker = _marker_path(root)
        marker_info = _lstat(marker)
        if marker_info is not None:
            if stat.S_ISLNK(marker_info.st_mode) or not stat.S_ISREG(marker_info.st_mode):
                raise ValueError("refusing invalid dispatch marker")
            marker_existed = True
            original_marker = _read_regular_bytes(marker, MAX_MARKER_BYTES)

        updates = {
            "dispatch_enabled": False,
            "allow_active_testing_default": False,
            "cron_paused": True,
        }
        updated_text = _updated_pipeline_text(original_text, updates, suffix=pipe_path.suffix)
        updated_bytes = updated_text.encode("utf-8")
        config_changed = updated_bytes != original_config
        if config_changed:
            _atomic_write_private(pipe_path, updated_bytes, 0o600)
        marker_removed = _remove_marker_safe(root)

        cfg = load_workspace_config(root, allow_example_fallback=False)
        loaded_pipe = cfg.pipeline.get("pipeline") if isinstance(cfg.pipeline, Mapping) else None
        if not isinstance(loaded_pipe, dict):
            raise ValueError("pipeline configuration verification failed")
        for key, expected in updates.items():
            if loaded_pipe.get(key) is not (True if expected else False):
                raise ValueError(f"pipeline configuration verification failed for {key}")
        policy = dispatch_policy(cfg)
        if policy.get("effective") != "Disabled":
            raise ValueError(
                f"dispatch verification failed: expected Disabled, got {policy.get('effective')}"
            )

        post_preflight = live_preflight(root, now=now_dt)
        entry = {
            "action": "disable",
            "at": _iso(now_dt),
            "ok": True,
            "flags": {
                "dispatch_enabled": False,
                "allow_active_testing_default": False,
                "cron_paused": True,
            },
            "marker": str(policy.get("marker") or "Unknown"),
            "dispatch_gate": str(policy.get("effective") or "Blocked"),
            "marker_removed": bool(marker_removed),
            "preflight": _preflight_summary(post_preflight),
        }
        _append_audit(root, entry, now=now_dt)
    except Exception as exc:
        if pipe_path is not None and original_config is not None:
            _restore_config_and_marker(
                root,
                pipe_path,
                original_config,
                marker_existed,
                original_marker,
            )
        return failure(str(exc) if isinstance(exc, ValueError) else "live hunting disable failed")

    return {
        "ok": True,
        "enabled": False,
        "dispatch_enabled": False,
        "allow_active_testing_default": False,
        "cron_paused": True,
        "dispatch_gate": str(policy.get("effective") or "Disabled"),
        "marker": str(policy.get("marker") or "Unknown"),
        "changed": bool(config_changed or marker_removed),
        "audit_path": str(audit_path),
        "preflight": post_preflight.to_dict(),
        "at": _iso(now_dt),
    }


def live_status(
    workspace: Path | str,
    *,
    now: datetime | str | None = None,
) -> dict[str, Any]:
    """Compact, JSON-safe live-hunting status summary (read-only)."""
    root = Path(workspace).expanduser()
    exists = False
    try:
        info = _lstat(root)
        exists = bool(info is not None and not stat.S_ISLNK(info.st_mode) and stat.S_ISDIR(info.st_mode))
    except OSError:
        exists = False

    config_data: dict[str, Any] = {
        "loaded": False,
        "dispatch_enabled": None,
        "cron_paused": None,
        "allow_active_testing_default": None,
        "dispatch_gate": "Blocked",
        "error": None,
    }
    cfg = None
    try:
        cfg = load_workspace_config(root, allow_example_fallback=False)
        loaded_pipe = cfg.pipeline.get("pipeline") if isinstance(cfg.pipeline, Mapping) else None
        if not isinstance(loaded_pipe, dict):
            raise ValueError("pipeline configuration missing")
        for key in ("dispatch_enabled", "cron_paused", "allow_active_testing_default"):
            value = loaded_pipe.get(key)
            config_data[key] = value if type(value) is bool else None
        config_data["loaded"] = True
        policy = dispatch_policy(cfg)
        config_data["dispatch_gate"] = str(policy.get("effective") or "Blocked")
    except Exception:
        config_data["error"] = "configuration could not be loaded or is invalid"

    try:
        marker = dispatch_marker(root)
    except Exception:
        marker = "Unknown"
    guidance_summary: dict[str, Any] = {
        "acknowledgement_required": True,
        "owner_approval_reminder": _sanitize_text(OWNER_APPROVAL_REMINDER, 700),
        "next_steps": [],
    }
    try:
        report = live_preflight(root, now=now)
        preflight_summary = {
            "ready": bool(report.ready),
            "blockers": len(report.blockers),
            "warnings": len(report.warnings),
        }
        guidance_summary["next_steps"] = report.to_dict().get("next_steps", [])
    except Exception:
        preflight_summary = {"ready": False, "blockers": 1, "warnings": 0}

    audit = _read_audit_document(root)
    last_action = audit.get("last_action") if audit else None
    last_action_at = audit.get("last_action_at") if audit else None
    updated_at = audit.get("updated_at") if audit else None
    if not isinstance(last_action, str):
        last_action = None
    if not isinstance(last_action_at, str):
        last_action_at = None
    if not isinstance(updated_at, str):
        updated_at = None

    return {
        "ok": exists,
        "workspace": str(root),
        "enabled": bool(
            config_data["loaded"]
            and config_data["dispatch_enabled"] is True
            and config_data["dispatch_gate"] == "Enabled"
        ),
        "config": config_data,
        "dispatch_enabled": config_data["dispatch_enabled"],
        "cron_paused": config_data["cron_paused"],
        "allow_active_testing_default": config_data["allow_active_testing_default"],
        "dispatch_gate": config_data["dispatch_gate"],
        "marker": marker,
        "preflight": preflight_summary,
        "preflight_ready": bool(preflight_summary["ready"]),
        "preflight_blockers": int(preflight_summary["blockers"]),
        "preflight_warnings": int(preflight_summary["warnings"]),
        "guidance": guidance_summary,
        "audit": {
            "path": str(_audit_path(root)),
            "last_action": last_action,
            "last_action_at": last_action_at,
            "updated_at": updated_at,
        },
        "last_action": last_action,
        "last_action_at": last_action_at,
        "last_audit_action": last_action,
        "last_audit_at": last_action_at,
    }


