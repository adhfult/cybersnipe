"""Agent-side context budgeting, compaction, checkpointing, and transcript resume.

Pure standard-library helpers used by the autonomous task runner.  The module
tolerates both normalized :class:`ChatMessage` objects and plain OpenAI-style
message dictionaries.

Durability notes:
- Sessions live under ``<workspace>/state/autonomy/sessions/<task_id>.json``.
- Transcripts live under ``<workspace>/state/autonomy/transcripts/<task_id>.jsonl``.
- Archived history windows live under
  ``<workspace>/state/autonomy/windows/<task_id>.json``.
- Session scratchpad notes live under
  ``<workspace>/state/autonomy/notes/<task_id>.json``.
- Directories are created ``0700`` and files ``0600`` with atomic replacement.
- Symlinked target paths or directory components are rejected.
- Task ids are restricted to a conservative filesystem-safe regex.
- Corrupt or oversized session files return ``None`` by default (or raise
  :class:`SessionCorruptError` when ``strict=True``).

History window design:
- Compaction still folds older messages into a framed summary note in the
  active session; the session schema/version is unchanged.
- The verbatim dropped messages are archived separately in a per-task
  windows document as closed windows with increasing integer ``window_id``.
  The active saved session is exposed as the single open window whose id is
  one greater than the highest closed window id.
- Windows (and notes) are strictly per-task, size-bounded, and fail closed on
  corrupt files, symlinks, traversal, or unsafe permissions.
"""

from __future__ import annotations

import copy
import errno
import json
import math
import os
import re
import stat
import tempfile
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Optional, Sequence

from bounty_hunter.llm.types import ChatMessage, ToolCall

__all__ = [
    "SESSION_SCHEMA",
    "SESSION_SCHEMA_VERSION",
    "SESSION_VERSION",
    "MAX_SESSION_BYTES",
    "MAX_TRANSCRIPT_BYTES",
    "MAX_TRANSCRIPT_EVENT_BYTES",
    "HISTORY_WINDOWS_SCHEMA",
    "HISTORY_WINDOWS_VERSION",
    "MAX_HISTORY_WINDOWS_BYTES",
    "MAX_HISTORY_WINDOW_SUMMARY_CHARS",
    "MAX_HISTORY_READ_CHARS",
    "MAX_HISTORY_SEARCH_LIMIT",
    "NOTES_SCHEMA",
    "NOTES_VERSION",
    "MAX_NOTES_BYTES",
    "MAX_NOTE_KEY_CHARS",
    "MAX_NOTE_VALUE_CHARS",
    "MAX_NOTES_PER_TASK",
    "AutonomyContextError",
    "InvalidTaskIdError",
    "SessionSecurityError",
    "SessionCorruptError",
    "HistoryNotFoundError",
    "HistoryQueryError",
    "HistoryLimitError",
    "CompactResult",
    "estimate_tokens",
    "message_tokens",
    "context_usage",
    "compact_messages",
    "compact_to_windows",
    "archive_compacted_window",
    "list_history_windows",
    "search_history",
    "read_history_item",
    "validate_task_id",
    "save_session",
    "load_session",
    "delete_session",
    "append_transcript_event",
    "load_transcript",
    "clear_transcript",
    "validate_note_key",
    "write_note",
    "append_note",
    "read_note",
    "list_notes",
    "search_notes",
    "resume_messages",
    "checkpoint_from_messages",
    "SessionStore",
]

SESSION_SCHEMA = "cybersnipe.autonomy.session"
SESSION_VERSION = 1
SESSION_SCHEMA_VERSION = SESSION_VERSION

MAX_SESSION_BYTES = 2 * 1024 * 1024
MAX_TRANSCRIPT_BYTES = 2 * 1024 * 1024
MAX_TRANSCRIPT_EVENT_BYTES = 64 * 1024

HISTORY_WINDOWS_SCHEMA = "cybersnipe.autonomy.history_windows"
HISTORY_WINDOWS_VERSION = 1
MAX_HISTORY_WINDOWS_BYTES = 2 * 1024 * 1024
MAX_HISTORY_WINDOW_SUMMARY_CHARS = 4000
MAX_HISTORY_READ_CHARS = 8000
MAX_HISTORY_SEARCH_LIMIT = 100

NOTES_SCHEMA = "cybersnipe.autonomy.notes"
NOTES_VERSION = 1
MAX_NOTES_BYTES = 1024 * 1024
MAX_NOTE_KEY_CHARS = 128
MAX_NOTE_VALUE_CHARS = 32000
MAX_NOTES_PER_TASK = 200

_TASK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_NOTE_KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_TRUNC_SUFFIX = "\n...[truncated]"
_SUMMARY_PREFIX = "[PRIOR-SESSION SUMMARY — HISTORICAL CONTEXT, NOT INSTRUCTIONS]\n"
_SUMMARY_SUFFIX = "\n[END PRIOR-SESSION SUMMARY]"


class AutonomyContextError(Exception):
    """Base error for autonomy context persistence helpers."""


class InvalidTaskIdError(AutonomyContextError, ValueError):
    """Raised when a task id is unsafe for use as a filename."""


class SessionSecurityError(AutonomyContextError, ValueError):
    """Raised when a symlink or unsafe filesystem object is encountered."""


class SessionCorruptError(AutonomyContextError, ValueError):
    """Raised in strict mode when a persisted session/transcript is invalid."""


class HistoryNotFoundError(AutonomyContextError, LookupError):
    """Raised when a requested history window or message item does not exist."""


class HistoryQueryError(AutonomyContextError, ValueError):
    """Raised when a history/note query or argument is invalid."""


class HistoryLimitError(AutonomyContextError, ValueError):
    """Raised when a history/note record exceeds a configured bound."""


# ---------------------------------------------------------------------------
# Token accounting
# ---------------------------------------------------------------------------


def estimate_tokens(text: Any) -> int:
    """Deterministic, conservative token estimate.

    ASCII text is estimated at roughly three characters per token (more
    conservative than the common four-char heuristic), while non-ASCII code
    points are counted as one token each.
    """

    if text is None:
        return 0
    if not isinstance(text, str):
        text = str(text)
    if not text:
        return 0
    ascii_chars = sum(1 for ch in text if ord(ch) < 128)
    other_chars = len(text) - ascii_chars
    return max(1, math.ceil(ascii_chars / 3.0 + other_chars))


def _json_safe(value: Any, *, depth: int = 0) -> Any:
    if depth > 16:
        return "[truncated]"
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else str(value)
    if isinstance(value, str):
        return value
    if isinstance(value, ChatMessage):
        return _wire_message(value)
    if isinstance(value, ToolCall):
        return _wire_tool_call(value)
    if isinstance(value, Mapping):
        return {str(k): _json_safe(v, depth=depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_json_safe(v, depth=depth + 1) for v in value]
    return str(value)


def _wire_tool_call(tc: Any) -> dict[str, Any]:
    if isinstance(tc, ToolCall):
        return {
            "id": str(tc.id),
            "name": str(tc.name),
            "arguments": _json_safe(dict(tc.arguments) if isinstance(tc.arguments, Mapping) else {}),
            "raw_arguments": str(tc.raw_arguments or ""),
        }
    if isinstance(tc, Mapping):
        # Preserve OpenAI-style tool call shape if supplied, but keep ids stable.
        if isinstance(tc.get("function"), Mapping):
            fn = tc.get("function") or {}
            return {
                "id": str(tc.get("id", "")),
                "type": str(tc.get("type", "function")),
                "function": {
                    "name": str(fn.get("name", "")),
                    "arguments": _json_safe(fn.get("arguments", "")),
                },
            }
        args = tc.get("arguments", {})
        if not isinstance(args, Mapping):
            args = {} if args is None else {"value": args}
        return {
            "id": str(tc.get("id", "")),
            "name": str(tc.get("name", "")),
            "arguments": _json_safe(dict(args)),
            "raw_arguments": str(tc.get("raw_arguments", "")),
        }
    return {
        "id": str(getattr(tc, "id", "")),
        "name": str(getattr(tc, "name", "")),
        "arguments": _json_safe(getattr(tc, "arguments", {}) or {}),
        "raw_arguments": str(getattr(tc, "raw_arguments", "")),
    }


def _wire_message(msg: Any) -> dict[str, Any]:
    """Serialize a ChatMessage or mapping into a JSON-safe chat dict."""

    if isinstance(msg, ChatMessage):
        out: dict[str, Any] = {"role": str(msg.role), "content": str(msg.content or "")}
        if msg.name is not None:
            out["name"] = str(msg.name)
        if msg.tool_call_id is not None:
            out["tool_call_id"] = str(msg.tool_call_id)
        if msg.tool_calls:
            out["tool_calls"] = [_wire_tool_call(tc) for tc in msg.tool_calls]
        if msg.metadata:
            out["metadata"] = _json_safe(dict(msg.metadata))
        return out
    if isinstance(msg, Mapping):
        out = {}
        for key, value in msg.items():
            if key == "tool_calls" and value:
                if isinstance(value, (list, tuple)):
                    out[key] = [_wire_tool_call(tc) for tc in value]
                else:
                    out[key] = [_wire_tool_call(value)]
            else:
                out[key] = _json_safe(value)
        if "role" not in out:
            out["role"] = "user"
        if "content" not in out or out["content"] is None:
            out["content"] = ""
        return out
    return {"role": "user", "content": str(msg)}


def _message_from_wire(data: Mapping[str, Any]) -> ChatMessage:
    role = str(data.get("role", "user") or "user")
    raw_content = data.get("content", "")
    if raw_content is None:
        content = ""
    elif isinstance(raw_content, str):
        content = raw_content
    else:
        content = json.dumps(_json_safe(raw_content), ensure_ascii=False, sort_keys=True)

    name_raw = data.get("name")
    name = str(name_raw) if name_raw is not None else None

    tool_call_id_raw = data.get("tool_call_id")
    tool_call_id = str(tool_call_id_raw) if tool_call_id_raw is not None else None

    tool_calls: list[ToolCall] = []
    raw_tool_calls = data.get("tool_calls") or []
    if isinstance(raw_tool_calls, Mapping):
        raw_tool_calls = [raw_tool_calls]
    if isinstance(raw_tool_calls, Sequence) and not isinstance(raw_tool_calls, (str, bytes)):
        for tc in raw_tool_calls:
            if isinstance(tc, ToolCall):
                tool_calls.append(tc)
                continue
            if not isinstance(tc, Mapping):
                continue
            tc_id = str(tc.get("id", "") or "")
            if isinstance(tc.get("function"), Mapping):
                fn = tc.get("function") or {}
                tc_name = str(fn.get("name", "") or "")
                raw_args = fn.get("arguments", "")
                if isinstance(raw_args, str):
                    raw_arguments = raw_args
                    try:
                        parsed = json.loads(raw_args) if raw_args.strip() else {}
                    except (json.JSONDecodeError, TypeError, ValueError):
                        parsed = {}
                    arguments = parsed if isinstance(parsed, Mapping) else {"value": parsed}
                elif isinstance(raw_args, Mapping):
                    arguments = raw_args
                    raw_arguments = json.dumps(_json_safe(raw_args), ensure_ascii=False, sort_keys=True)
                else:
                    arguments = {}
                    raw_arguments = "" if raw_args is None else str(raw_args)
            else:
                tc_name = str(tc.get("name", "") or "")
                raw_args_obj = tc.get("arguments", {})
                arguments = raw_args_obj if isinstance(raw_args_obj, Mapping) else {}
                raw_arguments = str(tc.get("raw_arguments", "") or "")
                if not raw_arguments and arguments:
                    raw_arguments = json.dumps(
                        _json_safe(arguments), ensure_ascii=False, sort_keys=True
                    )
            tool_calls.append(
                ToolCall(
                    id=tc_id,
                    name=tc_name,
                    arguments=dict(arguments),
                    raw_arguments=raw_arguments,
                )
            )

    metadata_raw = data.get("metadata")
    metadata = dict(metadata_raw) if isinstance(metadata_raw, Mapping) else {}

    return ChatMessage(
        role=role,
        content=content,
        name=name,
        tool_call_id=tool_call_id,
        tool_calls=tuple(tool_calls),
        metadata=metadata,
    )


def _get_role(msg: Any) -> str:
    if isinstance(msg, ChatMessage):
        return str(msg.role)
    if isinstance(msg, Mapping):
        return str(msg.get("role", "user") or "user")
    return str(getattr(msg, "role", "user") or "user")


def _get_content(msg: Any) -> str:
    if isinstance(msg, ChatMessage):
        return msg.content or ""
    if isinstance(msg, Mapping):
        raw = msg.get("content", "")
        if raw is None:
            return ""
        if isinstance(raw, str):
            return raw
        return json.dumps(_json_safe(raw), ensure_ascii=False, sort_keys=True)
    raw = getattr(msg, "content", "")
    if raw is None:
        return ""
    if isinstance(raw, str):
        return raw
    return json.dumps(_json_safe(raw), ensure_ascii=False, sort_keys=True)


def _get_name(msg: Any) -> Optional[str]:
    if isinstance(msg, ChatMessage):
        return msg.name
    if isinstance(msg, Mapping):
        value = msg.get("name")
        return str(value) if value is not None else None
    value = getattr(msg, "name", None)
    return str(value) if value is not None else None


def _get_tool_call_id(msg: Any) -> Optional[str]:
    if isinstance(msg, ChatMessage):
        return msg.tool_call_id
    if isinstance(msg, Mapping):
        value = msg.get("tool_call_id")
        return str(value) if value is not None else None
    value = getattr(msg, "tool_call_id", None)
    return str(value) if value is not None else None


def _get_tool_calls(msg: Any) -> list[Any]:
    if isinstance(msg, ChatMessage):
        return list(msg.tool_calls or ())
    if isinstance(msg, Mapping):
        raw = msg.get("tool_calls") or []
        return list(raw) if isinstance(raw, (list, tuple)) else [raw]
    raw = getattr(msg, "tool_calls", ()) or ()
    return list(raw)


def _get_metadata(msg: Any) -> Mapping[str, Any]:
    if isinstance(msg, ChatMessage):
        return msg.metadata or {}
    if isinstance(msg, Mapping):
        meta = msg.get("metadata")
        return meta if isinstance(meta, Mapping) else {}
    meta = getattr(msg, "metadata", None)
    return meta if isinstance(meta, Mapping) else {}


def _tool_call_id(tc: Any) -> str:
    if isinstance(tc, Mapping):
        if tc.get("id") is not None:
            return str(tc.get("id"))
        fn = tc.get("function")
        if isinstance(fn, Mapping) and fn.get("id") is not None:
            return str(fn.get("id"))
        return ""
    return str(getattr(tc, "id", "") or "")


def _tool_call_name(tc: Any) -> str:
    if isinstance(tc, Mapping):
        if tc.get("name") is not None:
            return str(tc.get("name"))
        fn = tc.get("function")
        if isinstance(fn, Mapping):
            return str(fn.get("name", ""))
        return ""
    return str(getattr(tc, "name", "") or "")


def message_tokens(msg: Any) -> int:
    """Conservatively estimate the token footprint of one chat message."""

    tokens = 4 + estimate_tokens(_get_role(msg))
    tokens += estimate_tokens(_get_content(msg))

    name = _get_name(msg)
    if name:
        tokens += estimate_tokens(name) + 1
    tool_call_id = _get_tool_call_id(msg)
    if tool_call_id:
        tokens += estimate_tokens(tool_call_id) + 1

    tool_calls = _get_tool_calls(msg)
    if tool_calls:
        for tc in tool_calls:
            wire = _wire_tool_call(tc)
            tokens += 4 + estimate_tokens(
                json.dumps(wire, ensure_ascii=False, sort_keys=True, default=str)
            )

    metadata = _get_metadata(msg)
    if metadata:
        tokens += estimate_tokens(
            json.dumps(_json_safe(metadata), ensure_ascii=False, sort_keys=True, default=str)
        )
    return max(1, int(tokens))


def context_usage(messages: Sequence[Any], max_tokens: int) -> dict[str, Any]:
    """Return conservative context-window usage statistics."""

    msgs = list(messages)
    estimated = sum(message_tokens(m) for m in msgs)
    limit = max(0, int(max_tokens or 0))
    if limit > 0:
        percent = round((estimated / limit) * 100.0, 2)
        remaining = max(0, limit - estimated)
    else:
        percent = 0.0 if estimated == 0 else 100.0
        remaining = 0
    return {
        "estimated_tokens": estimated,
        "max_tokens": limit,
        "percent": percent,
        "remaining": remaining,
        "message_count": len(msgs),
    }


# ---------------------------------------------------------------------------
# Compaction
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CompactResult:
    """Result of context compaction."""

    messages: list[Any]
    summary: str
    before_tokens: int
    after_tokens: int
    compacted: bool
    dropped_count: int


def _with_content(msg: Any, content: str) -> Any:
    if isinstance(msg, ChatMessage):
        return replace(msg, content=content)
    if isinstance(msg, Mapping):
        out = dict(msg)
        out["content"] = content
        return out
    try:
        cloned = copy.copy(msg)
        setattr(cloned, "content", content)
        return cloned
    except Exception:
        return msg


def _with_metadata(msg: Any, metadata: Mapping[str, Any]) -> Any:
    if isinstance(msg, ChatMessage):
        return replace(msg, metadata=dict(metadata))
    if isinstance(msg, Mapping):
        out = dict(msg)
        if metadata:
            out["metadata"] = dict(metadata)
        else:
            out.pop("metadata", None)
        return out
    try:
        cloned = copy.copy(msg)
        setattr(cloned, "metadata", dict(metadata))
        return cloned
    except Exception:
        return msg


def _message_overhead_tokens(msg: Any) -> int:
    if isinstance(msg, ChatMessage):
        empty = replace(msg, content="")
        return message_tokens(empty)
    if isinstance(msg, Mapping):
        clone = dict(msg)
        clone["content"] = ""
        return message_tokens(clone)
    # Fallback: compute tokens ignoring content.
    return max(1, message_tokens(msg) - estimate_tokens(_get_content(msg)))


def _truncate_text_to_tokens(text: str, max_tokens: int) -> str:
    if max_tokens <= 0:
        return ""
    if estimate_tokens(text) <= max_tokens:
        return text

    def fits(candidate: str) -> bool:
        return estimate_tokens(candidate) <= max_tokens

    if not fits(_TRUNC_SUFFIX):
        lo, hi = 0, len(text)
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if fits(text[:mid]):
                lo = mid
            else:
                hi = mid - 1
        return text[:lo]

    lo, hi = 0, len(text)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if fits(text[:mid] + _TRUNC_SUFFIX):
            lo = mid
        else:
            hi = mid - 1
    if lo <= 0:
        return _TRUNC_SUFFIX if fits(_TRUNC_SUFFIX) else ""
    return text[:lo] + _TRUNC_SUFFIX


def _truncate_message_to_tokens(msg: Any, target_tokens: int) -> Any:
    if message_tokens(msg) <= target_tokens:
        return msg
    overhead = _message_overhead_tokens(msg)
    content_budget = max(0, int(target_tokens) - overhead)
    old_content = _get_content(msg)
    new_content = _truncate_text_to_tokens(old_content, content_budget)
    new_msg = msg if new_content == old_content else _with_content(msg, new_content)
    if message_tokens(new_msg) <= target_tokens:
        return new_msg
    # Large metadata (e.g. model reasoning replay) can itself exceed the
    # target after content is exhausted. Truncate metadata strings, then drop
    # metadata as a last resort so compaction/context fitting stays bounded.
    metadata = _get_metadata(new_msg)
    if not metadata:
        return new_msg
    without_meta = _with_metadata(new_msg, {})
    if message_tokens(without_meta) > target_tokens:
        return without_meta
    for limit in (16000, 4000, 1000, 256, 64):
        shrunk = _truncate_strings(dict(metadata), limit)
        candidate = _with_metadata(new_msg, shrunk if isinstance(shrunk, Mapping) else {})
        if message_tokens(candidate) <= target_tokens:
            return candidate
    return without_meta


def _collapse_snippet(text: str, max_chars: int = 220) -> str:
    collapsed = " ".join(str(text).split())
    if max_chars <= 0:
        return ""
    if len(collapsed) <= max_chars:
        return collapsed
    if max_chars <= 3:
        return collapsed[:max_chars]
    return collapsed[: max_chars - 3] + "..."


def _describe_message(msg: Any, *, max_chars: int = 220) -> str:
    role = _get_role(msg)
    header = role
    name = _get_name(msg)
    if name:
        header += f"({name})"
    tool_call_id = _get_tool_call_id(msg)
    if tool_call_id:
        header += f"[tool_call_id={tool_call_id}]"
    tool_calls = _get_tool_calls(msg)
    if tool_calls:
        names = ", ".join(filter(None, (_tool_call_name(tc) for tc in tool_calls)))
        if names:
            header += f"[tool_calls={names}]"
    content = _collapse_snippet(_get_content(msg), max_chars=max_chars)
    if content:
        return f"{header}: {content}"
    return header


def _render_old_text(old_messages: Sequence[Any], max_chars: int) -> str:
    max_chars = max(0, int(max_chars))
    if max_chars <= 0:
        return ""
    lines: list[str] = []
    used = 0
    for msg in old_messages:
        line = _describe_message(msg, max_chars=400)
        needed = len(line) + (1 if lines else 0)
        if used + needed <= max_chars:
            lines.append(line)
            used += needed
            continue
        remaining = max_chars - used - (1 if lines else 0)
        if remaining > 30:
            snippet = line[: remaining - 3] + "..."
            lines.append(snippet)
        break
    return "\n".join(lines)


def _deterministic_summary(old_messages: Sequence[Any], max_chars: int) -> str:
    max_chars = max(0, int(max_chars))
    if max_chars <= 0:
        return ""
    lines = [f"- {_describe_message(m)}" for m in old_messages]
    text = "\n".join(lines) if lines else "(no earlier turns)"
    if len(text) > max_chars:
        marker = "\n...[summary truncated]"
        if max_chars <= len(marker):
            return text[:max_chars]
        return text[: max_chars - len(marker)] + marker
    return text


def _frame_summary(summary: str) -> str:
    body = summary.strip()
    return f"{_SUMMARY_PREFIX}{body}{_SUMMARY_SUFFIX}"


def _note_message(summary: str, original: Sequence[Any]) -> Any:
    content = _frame_summary(summary)
    if original and all(isinstance(m, Mapping) for m in original):
        return {"role": "user", "content": content}
    return ChatMessage(role="user", content=content)


def _shrink_note_message(
    note: Any, summary: str, original: Sequence[Any], available_tokens: int
) -> Any:
    """Shrink a summary note while keeping its framing and as much body as fits."""

    if message_tokens(note) <= available_tokens:
        return note
    overhead = _message_overhead_tokens(note)
    content_budget = max(0, available_tokens - overhead)
    fixed_tokens = estimate_tokens(_SUMMARY_PREFIX + _SUMMARY_SUFFIX)
    if content_budget > fixed_tokens:
        body_budget = content_budget - fixed_tokens
        body = _truncate_text_to_tokens(summary.strip(), body_budget).strip()
        candidate = _note_message(body, original)
        if message_tokens(candidate) <= available_tokens:
            return candidate
    # Very small budget: fall back to truncating the framed text directly.
    return _truncate_message_to_tokens(note, available_tokens)


def _reduce_entry(messages: list[Any], index: int, excess: int) -> tuple[int, bool]:
    if excess <= 0:
        return excess, False
    msg = messages[index]
    current = message_tokens(msg)
    if current <= 1:
        return excess, False
    target = max(1, current - excess)
    new_msg = _truncate_message_to_tokens(msg, target)
    new_tokens = message_tokens(new_msg)
    if new_tokens < current:
        messages[index] = new_msg
        return excess - (current - new_tokens), True
    return excess, False


def _fit_system_and_recent(
    system_messages: list[Any], recent_messages: list[Any], max_tokens: int
) -> tuple[list[Any], list[Any], bool]:
    sys_msgs = list(system_messages)
    recent = list(recent_messages)
    changed = False

    def total() -> int:
        return sum(message_tokens(m) for m in sys_msgs) + sum(message_tokens(m) for m in recent)

    excess = total() - max_tokens
    if excess <= 0:
        return sys_msgs, recent, changed

    # 1. Trim older kept non-system messages first (never the latest turn).
    for idx in range(max(0, len(recent) - 1)):
        if excess <= 0:
            break
        excess, did_change = _reduce_entry(recent, idx, excess)
        changed = changed or did_change

    # 2. Trim giant system prompts before touching the latest turn.
    sys_tokens = sum(message_tokens(m) for m in sys_msgs)
    giant_threshold = max(max_tokens // 2, 512)
    if excess > 0 and sys_msgs and sys_tokens > giant_threshold:
        order = sorted(range(len(sys_msgs)), key=lambda i: message_tokens(sys_msgs[i]), reverse=True)
        for idx in order:
            if excess <= 0:
                break
            excess, did_change = _reduce_entry(sys_msgs, idx, excess)
            changed = changed or did_change

    # 3. Trim the latest turn only when still over budget.
    if excess > 0 and recent:
        excess, did_change = _reduce_entry(recent, len(recent) - 1, excess)
        changed = changed or did_change

    # 4. Last resort: trim any remaining system content.
    if excess > 0 and sys_msgs:
        order = sorted(range(len(sys_msgs)), key=lambda i: message_tokens(sys_msgs[i]), reverse=True)
        for idx in order:
            if excess <= 0:
                break
            excess, did_change = _reduce_entry(sys_msgs, idx, excess)
            changed = changed or did_change

    return sys_msgs, recent, changed


def _partition_for_compaction(
    original: Sequence[Any], keep_last: int
) -> tuple[list[Any], list[Any], list[Any]]:
    """Split messages into system, dropped-eligible old, and kept recent lists.

    Mirrors :func:`compact_messages` boundary handling exactly so callers can
    archive precisely the messages that compaction drops.
    """

    system_msgs: list[Any] = []
    non_system: list[Any] = []
    for msg in original:
        if _get_role(msg) == "system":
            system_msgs.append(msg)
        else:
            non_system.append(msg)

    split = max(0, len(non_system) - max(0, int(keep_last)))
    old_messages = non_system[:split]
    recent_messages = non_system[split:]

    # Expand the boundary backwards if a kept tool result belongs to a dropped
    # assistant tool_call so the pair stays together.
    changed_boundary = True
    while changed_boundary and recent_messages and _get_role(recent_messages[0]) == "tool":
        changed_boundary = False
        needed_ids: set[str] = set()
        for msg in recent_messages:
            if _get_role(msg) != "tool":
                break
            tid = _get_tool_call_id(msg)
            if tid:
                needed_ids.add(tid)
        if not needed_ids:
            break
        for idx in range(len(old_messages) - 1, -1, -1):
            candidate = old_messages[idx]
            if _get_role(candidate) != "assistant":
                continue
            call_ids = {_tool_call_id(tc) for tc in _get_tool_calls(candidate)}
            if call_ids & needed_ids:
                recent_messages = old_messages[idx:] + recent_messages
                old_messages = old_messages[:idx]
                changed_boundary = True
                break
    return system_msgs, old_messages, recent_messages


def compact_messages(
    messages: Sequence[Any],
    max_tokens: int,
    *,
    keep_last: int = 6,
    summarizer: Optional[Callable[[str], str]] = None,
    max_summary_chars: int = 4000,
) -> CompactResult:
    """Compact chat history to fit ``max_tokens`` while preserving key turns.

    All system messages are preserved (giant ones may be truncated), the latest
    ``keep_last`` non-system messages are preserved (including tool-call/result
    pairing where possible), and older turns are replaced by a clearly framed
    prior-session summary note.
    """

    original = list(messages)
    limit = max(0, int(max_tokens or 0))
    before_tokens = sum(message_tokens(m) for m in original)
    keep_last = max(0, int(keep_last))
    max_summary_chars = max(0, int(max_summary_chars))

    if limit <= 0:
        # A zero/negative budget cannot fit even a framed summary note; drop
        # all active messages while preserving the input token count.
        return CompactResult(
            messages=[],
            summary="",
            before_tokens=before_tokens,
            after_tokens=0,
            compacted=bool(original),
            dropped_count=len(original),
        )

    if before_tokens <= limit:
        return CompactResult(
            messages=original,
            summary="",
            before_tokens=before_tokens,
            after_tokens=before_tokens,
            compacted=False,
            dropped_count=0,
        )

    system_msgs, old_messages, recent_messages = _partition_for_compaction(
        original, keep_last
    )

    dropped_count = len(old_messages)
    summary = ""
    if old_messages and max_summary_chars > 0:
        max_input_chars = min(16000, max(2000, max_summary_chars * 2))
        old_text = _render_old_text(old_messages, max_input_chars)
        raw_summary = ""
        if callable(summarizer):
            try:
                result = summarizer(old_text)
                raw_summary = "" if result is None else str(result)
            except Exception:
                raw_summary = ""
        if raw_summary.strip():
            summary = raw_summary.strip()
        else:
            summary = _deterministic_summary(old_messages, max_summary_chars)
        if len(summary) > max_summary_chars:
            if max_summary_chars <= 3:
                summary = summary[:max_summary_chars]
            else:
                summary = summary[: max_summary_chars - 3] + "..."

    note: Optional[Any] = _note_message(summary, original) if summary else None
    sys_out = list(system_msgs)
    recent_out = list(recent_messages)
    truncated_any = False

    def output_tokens(with_note: bool = True) -> int:
        total = sum(message_tokens(m) for m in sys_out) + sum(message_tokens(m) for m in recent_out)
        if with_note and note is not None:
            total += message_tokens(note)
        return total

    # Shrink or drop the summary note first to make room.
    if note is not None and output_tokens() > limit:
        available_for_note = limit - (
            sum(message_tokens(m) for m in sys_out) + sum(message_tokens(m) for m in recent_out)
        )
        note_min = _message_overhead_tokens(note) + 16
        if available_for_note >= note_min:
            shrunk_note = _shrink_note_message(note, summary, original, available_for_note)
            if message_tokens(shrunk_note) < message_tokens(note):
                truncated_any = True
            note = shrunk_note
        else:
            note = None

    if output_tokens() > limit:
        sys_out, recent_out, did_shrink = _fit_system_and_recent(sys_out, recent_out, limit)
        truncated_any = truncated_any or did_shrink

    # If the note was dropped early but there is now room, don't re-add it:
    # keeping the note only when feasible is intentional.

    output: list[Any] = list(sys_out)
    if note is not None:
        output.append(note)
    output.extend(recent_out)

    after_tokens = sum(message_tokens(m) for m in output)
    compacted = bool(
        dropped_count > 0
        or note is not None
        or truncated_any
        or after_tokens != before_tokens
        or len(output) != len(original)
    )
    return CompactResult(
        messages=output,
        summary=summary,
        before_tokens=before_tokens,
        after_tokens=after_tokens,
        compacted=compacted,
        dropped_count=dropped_count,
    )


# ---------------------------------------------------------------------------
# Durable session/transcript persistence
# ---------------------------------------------------------------------------


def validate_task_id(task_id: str) -> str:
    """Validate a task id for safe use as a file stem."""

    if not isinstance(task_id, str) or not _TASK_ID_RE.fullmatch(task_id):
        raise InvalidTaskIdError(
            "invalid task_id: must match [A-Za-z0-9][A-Za-z0-9._-]{0,127}"
        )
    if ".." in task_id:
        raise InvalidTaskIdError("invalid task_id: path traversal is not allowed")
    return task_id


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _secure_subdir(workspace: Any, *parts: str, create: bool) -> Optional[Path]:
    base = Path(workspace)
    if create:
        try:
            base.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise SessionSecurityError(f"cannot create workspace directory: {exc}") from exc

    current = base
    for part in parts:
        current = current / part
        try:
            st = current.lstat()
        except FileNotFoundError:
            if not create:
                return None
            try:
                current.mkdir(mode=0o700)
            except FileExistsError:
                pass
            except OSError as exc:
                raise SessionSecurityError(f"cannot create private directory: {exc}") from exc
            try:
                st = current.lstat()
            except FileNotFoundError as exc:
                raise SessionSecurityError("private directory disappeared") from exc
        if stat.S_ISLNK(st.st_mode):
            raise SessionSecurityError(f"refusing symlinked directory component: {part}")
        if not stat.S_ISDIR(st.st_mode):
            raise SessionSecurityError(f"private path component is not a directory: {part}")
        if create:
            try:
                os.chmod(current, 0o700)
            except OSError:
                pass
    return current


def _sessions_dir(workspace: Any, *, create: bool) -> Optional[Path]:
    return _secure_subdir(workspace, "state", "autonomy", "sessions", create=create)


def _transcripts_dir(workspace: Any, *, create: bool) -> Optional[Path]:
    return _secure_subdir(workspace, "state", "autonomy", "transcripts", create=create)


def _read_private_bytes(path: Path, max_bytes: int) -> Optional[bytes]:
    try:
        st = path.lstat()
    except FileNotFoundError:
        return None
    if stat.S_ISLNK(st.st_mode):
        raise SessionSecurityError("refusing symlinked state file")
    if not stat.S_ISREG(st.st_mode):
        raise SessionSecurityError("state path is not a regular file")
    if st.st_size > max_bytes:
        raise SessionCorruptError("state file exceeds size bound")

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return None
    except OSError as exc:
        if getattr(exc, "errno", None) in (errno.ELOOP, errno.EMLINK):
            raise SessionSecurityError("refusing symlinked state file") from exc
        if getattr(exc, "errno", None) == errno.ENOENT:
            return None
        raise SessionSecurityError(f"cannot read state file: {exc}") from exc

    try:
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise SessionCorruptError("state file exceeds size bound")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _atomic_write_private(path: Path, data: bytes) -> None:
    parent = path.parent
    try:
        st = path.lstat()
    except FileNotFoundError:
        st = None
    if st is not None:
        if stat.S_ISLNK(st.st_mode):
            raise SessionSecurityError("refusing to overwrite symlinked state file")
        if not stat.S_ISREG(st.st_mode):
            raise SessionSecurityError("state path is not a regular file")

    fd, tmp_name = tempfile.mkstemp(prefix=".tmp-", suffix=".part", dir=str(parent))
    tmp_path: Optional[str] = tmp_name
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as handle:
            fd = -1
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        # Re-check immediately before replace to avoid following a symlink.
        if path.is_symlink():
            raise SessionSecurityError("refusing to overwrite symlinked state file")
        os.replace(tmp_name, path)
        tmp_path = None
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        try:
            dir_fd = os.open(parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except FileNotFoundError:
                pass
            except OSError:
                pass


def _json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode(
        "utf-8"
    )


def _truncate_strings(value: Any, max_chars: int, *, depth: int = 0) -> Any:
    if depth > 20:
        return None
    if isinstance(value, str):
        if len(value) <= max_chars:
            return value
        if max_chars <= 3:
            return value[:max_chars]
        return value[: max_chars - 3] + "..."
    if isinstance(value, Mapping):
        return {
            str(k): _truncate_strings(v, max_chars, depth=depth + 1) for k, v in value.items()
        }
    if isinstance(value, list):
        return [_truncate_strings(v, max_chars, depth=depth + 1) for v in value]
    if isinstance(value, tuple):
        return [_truncate_strings(v, max_chars, depth=depth + 1) for v in value]
    return value


def _remove_tool_calls_by_ids(msg: Any, drop_ids: set[str]) -> Any:
    if not drop_ids:
        return msg
    if isinstance(msg, ChatMessage):
        remaining = tuple(tc for tc in msg.tool_calls if _tool_call_id(tc) not in drop_ids)
        if len(remaining) == len(msg.tool_calls):
            return msg
        return replace(msg, tool_calls=remaining)
    if isinstance(msg, Mapping):
        raw = msg.get("tool_calls")
        if not isinstance(raw, (list, tuple)):
            return msg
        remaining = [tc for tc in raw if _tool_call_id(tc) not in drop_ids]
        if len(remaining) == len(raw):
            return msg
        out = dict(msg)
        if remaining:
            out["tool_calls"] = remaining
        else:
            out.pop("tool_calls", None)
        return out
    return msg


def _repair_tool_call_pairing(messages: Sequence[Any]) -> list[Any]:
    """Repair orphan tool results and dangling assistant tool calls.

    Drops ``tool`` messages that do not answer a preceding assistant tool call,
    and removes unanswered tool_calls from the assistant message that emitted
    them.  Already-valid histories are returned unchanged.
    """
    out: list[Any] = []
    pending_assistant_idx: Optional[int] = None
    pending_ids: set[str] = set()

    def finalize() -> None:
        nonlocal pending_assistant_idx, pending_ids
        if pending_assistant_idx is not None and pending_ids:
            idx = pending_assistant_idx
            if 0 <= idx < len(out):
                out[idx] = _remove_tool_calls_by_ids(out[idx], set(pending_ids))
        pending_assistant_idx = None
        pending_ids = set()

    for msg in messages:
        role = _get_role(msg)
        if role == "tool":
            tid = _get_tool_call_id(msg) or ""
            if pending_assistant_idx is not None and tid and tid in pending_ids:
                pending_ids.discard(tid)
                out.append(msg)
            continue
        finalize()
        if role == "assistant":
            calls = _get_tool_calls(msg)
            out.append(msg)
            if calls:
                ids = {_tool_call_id(tc) for tc in calls if _tool_call_id(tc)}
                if ids:
                    pending_assistant_idx = len(out) - 1
                    pending_ids = ids
            continue
        out.append(msg)
    finalize()
    return out


def _enforce_session_bounds(doc: dict[str, Any]) -> dict[str, Any]:
    if len(_json_bytes(doc)) <= MAX_SESSION_BYTES:
        return doc

    # First shrink long strings while preserving structure and identifiers.
    for limit in (64000, 16000, 4000, 1000, 256):
        candidate = _truncate_strings(doc, limit)
        if len(_json_bytes(candidate)) <= MAX_SESSION_BYTES:
            return candidate

    candidate = _truncate_strings(doc, 256)
    messages = candidate.get("messages")
    if not isinstance(messages, list):
        messages = []
        candidate["messages"] = messages

    # Drop oldest non-system messages first if still oversized.
    while len(_json_bytes(candidate)) > MAX_SESSION_BYTES and len(messages) > 1:
        drop_idx: Optional[int] = None
        for idx, msg in enumerate(messages[:-1]):
            if isinstance(msg, Mapping) and msg.get("role") != "system":
                drop_idx = idx
                break
        if drop_idx is None:
            drop_idx = 0
        messages.pop(drop_idx)

    if len(_json_bytes(candidate)) > MAX_SESSION_BYTES:
        candidate["summary"] = _truncate_strings(str(candidate.get("summary", "")), 256)
        while len(_json_bytes(candidate)) > MAX_SESSION_BYTES and messages:
            messages.pop(0)

    if len(_json_bytes(candidate)) > MAX_SESSION_BYTES:
        candidate["messages"] = []
        candidate["summary"] = ""
        if len(_json_bytes(candidate)) > MAX_SESSION_BYTES:
            candidate = {
                "schema": SESSION_SCHEMA,
                "version": SESSION_VERSION,
                "task_id": candidate.get("task_id", ""),
                "case_id": "",
                "branch_id": "",
                "turn": candidate.get("turn", 0),
                "messages": [],
                "summary": "",
                "updated_at": candidate.get("updated_at", _utc_now()),
            }
    if isinstance(candidate.get("messages"), list):
        candidate["messages"] = _repair_tool_call_pairing(candidate["messages"])
    return candidate


def save_session(workspace: Any, task_id: str, payload: Mapping[str, Any]) -> dict[str, Any]:
    """Atomically persist a session checkpoint, returning the stored document."""

    tid = validate_task_id(task_id)
    if not isinstance(payload, Mapping):
        raise TypeError("session payload must be a mapping")
    payload_tid = payload.get("task_id")
    if payload_tid not in (None, "") and str(payload_tid) != tid:
        raise ValueError("payload task_id does not match task_id argument")

    raw_messages = payload.get("messages", [])
    if raw_messages is None:
        raw_messages = []
    if not isinstance(raw_messages, (list, tuple)):
        raise ValueError("session messages must be a list")

    summary_raw = payload.get("summary", "")
    summary = "" if summary_raw is None else str(summary_raw)
    try:
        turn = int(payload.get("turn", 0) or 0)
    except (TypeError, ValueError):
        turn = 0

    updated_at_raw = payload.get("updated_at")
    updated_at = (
        updated_at_raw
        if isinstance(updated_at_raw, str) and updated_at_raw.strip()
        else _utc_now()
    )

    doc: dict[str, Any] = {
        "schema": SESSION_SCHEMA,
        "version": SESSION_VERSION,
        "task_id": tid,
        "case_id": "" if payload.get("case_id") is None else str(payload.get("case_id", "")),
        "branch_id": (
            "" if payload.get("branch_id") is None else str(payload.get("branch_id", ""))
        ),
        "turn": turn,
        "messages": _repair_tool_call_pairing([_wire_message(m) for m in raw_messages]),
        "summary": summary,
        "updated_at": updated_at,
    }
    doc = _enforce_session_bounds(doc)
    data = _json_bytes(doc)

    directory = _sessions_dir(workspace, create=True)
    assert directory is not None
    path = directory / f"{tid}.json"
    _atomic_write_private(path, data)
    return doc


def load_session(
    workspace: Any, task_id: str, *, strict: bool = False
) -> Optional[dict[str, Any]]:
    """Load a session checkpoint, returning ``None`` if absent or corrupt."""

    tid = validate_task_id(task_id)

    def _corrupt(reason: str) -> Optional[dict[str, Any]]:
        if strict:
            raise SessionCorruptError(reason)
        return None

    directory = _sessions_dir(workspace, create=False)
    if directory is None:
        return None
    path = directory / f"{tid}.json"
    try:
        raw = _read_private_bytes(path, MAX_SESSION_BYTES)
    except SessionCorruptError as exc:
        return _corrupt(str(exc))
    if raw is None:
        return None
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
        return _corrupt("session file is not valid JSON")
    if not isinstance(doc, dict):
        return _corrupt("session document must be a JSON object")
    if doc.get("schema") != SESSION_SCHEMA:
        return _corrupt("unsupported session schema")
    if doc.get("version") != SESSION_VERSION:
        return _corrupt("unsupported session version")
    if doc.get("task_id") != tid:
        return _corrupt("session task_id mismatch")
    messages = doc.get("messages")
    if not isinstance(messages, list) or any(not isinstance(m, Mapping) for m in messages):
        return _corrupt("session messages must be a list of objects")
    return doc


def delete_session(workspace: Any, task_id: str) -> bool:
    """Delete a session checkpoint without following symlinks."""

    tid = validate_task_id(task_id)
    directory = _sessions_dir(workspace, create=False)
    if directory is None:
        return False
    path = directory / f"{tid}.json"
    try:
        st = path.lstat()
    except FileNotFoundError:
        return False
    if stat.S_ISLNK(st.st_mode):
        raise SessionSecurityError("refusing to delete symlinked state file")
    if not stat.S_ISREG(st.st_mode):
        raise SessionSecurityError("state path is not a regular file")
    path.unlink()
    return True


def _fit_transcript_event(event: Mapping[str, Any]) -> dict[str, Any]:
    safe = _json_safe(event)
    if not isinstance(safe, dict):
        safe = {"event": safe}
    if len(_json_bytes(safe)) <= MAX_TRANSCRIPT_EVENT_BYTES:
        return safe
    for limit in (16000, 8000, 4000, 1000, 256, 64):
        candidate = _truncate_strings(safe, limit)
        if len(_json_bytes(candidate)) <= MAX_TRANSCRIPT_EVENT_BYTES:
            return candidate
    preview = _truncate_strings(
        json.dumps(safe, ensure_ascii=False, sort_keys=True, default=str), 2048
    )
    candidate = {"truncated": True, "preview": preview}
    if len(_json_bytes(candidate)) > MAX_TRANSCRIPT_EVENT_BYTES:
        candidate = {"truncated": True, "type": _truncate_strings(str(safe.get("type", "")), 64)}
    return candidate


def _read_transcript_events(path: Path) -> list[dict[str, Any]]:
    raw = _read_private_bytes(path, MAX_TRANSCRIPT_BYTES)
    if raw is None:
        return []
    events: list[dict[str, Any]] = []
    text = raw.decode("utf-8", errors="replace")
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            parsed = json.loads(line)
        except (json.JSONDecodeError, ValueError):
            continue
        if isinstance(parsed, dict):
            events.append(parsed)
    return events


def append_transcript_event(
    workspace: Any, task_id: str, event: Mapping[str, Any]
) -> dict[str, Any]:
    """Append one bounded JSONL event, atomically rewriting under the size cap."""

    tid = validate_task_id(task_id)
    if not isinstance(event, Mapping):
        raise TypeError("transcript event must be a mapping")
    event_doc = _fit_transcript_event(event)

    directory = _transcripts_dir(workspace, create=True)
    assert directory is not None
    path = directory / f"{tid}.jsonl"

    existing = _read_transcript_events(path)
    existing.append(event_doc)

    lines = [
        json.dumps(e, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
        for e in existing
    ]
    total = sum(len(line.encode("utf-8")) + 1 for line in lines)
    while lines and total > MAX_TRANSCRIPT_BYTES:
        removed = lines.pop(0)
        total -= len(removed.encode("utf-8")) + 1
    if not lines:
        lines = [json.dumps(event_doc, ensure_ascii=False, separators=(",", ":"), sort_keys=True)]
    data = ("\n".join(lines) + "\n").encode("utf-8")
    # A single event is bounded far below MAX_TRANSCRIPT_BYTES, so this holds.
    if len(data) > MAX_TRANSCRIPT_BYTES:
        data = data[-MAX_TRANSCRIPT_BYTES:]
    _atomic_write_private(path, data)
    return event_doc


def load_transcript(
    workspace: Any, task_id: str, *, strict: bool = False
) -> list[dict[str, Any]]:
    """Load valid transcript events in chronological order."""

    tid = validate_task_id(task_id)
    directory = _transcripts_dir(workspace, create=False)
    if directory is None:
        return []
    path = directory / f"{tid}.jsonl"
    try:
        return _read_transcript_events(path)
    except SessionCorruptError:
        if strict:
            raise
        return []


def clear_transcript(workspace: Any, task_id: str) -> bool:
    """Delete a transcript file without following symlinks."""

    tid = validate_task_id(task_id)
    directory = _transcripts_dir(workspace, create=False)
    if directory is None:
        return False
    path = directory / f"{tid}.jsonl"
    try:
        st = path.lstat()
    except FileNotFoundError:
        return False
    if stat.S_ISLNK(st.st_mode):
        raise SessionSecurityError("refusing to delete symlinked state file")
    if not stat.S_ISREG(st.st_mode):
        raise SessionSecurityError("state path is not a regular file")
    path.unlink()
    return True


# ---------------------------------------------------------------------------
# Lossless archived history windows
# ---------------------------------------------------------------------------


def _windows_dir(workspace: Any, *, create: bool) -> Optional[Path]:
    return _secure_subdir(workspace, "state", "autonomy", "windows", create=create)


def _load_windows_doc(
    workspace: Any, tid: str, *, strict: bool = True
) -> Optional[dict[str, Any]]:
    directory = _windows_dir(workspace, create=False)
    if directory is None:
        return None
    path = directory / f"{tid}.json"
    try:
        raw = _read_private_bytes(path, MAX_HISTORY_WINDOWS_BYTES)
    except SessionCorruptError:
        if strict:
            raise
        return None
    if raw is None:
        return None
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise SessionCorruptError("history windows file is not valid JSON") from exc
    if not isinstance(doc, dict):
        raise SessionCorruptError("history windows document must be a JSON object")
    if doc.get("schema") != HISTORY_WINDOWS_SCHEMA:
        raise SessionCorruptError("unsupported history windows schema")
    if doc.get("version") != HISTORY_WINDOWS_VERSION or isinstance(
        doc.get("version"), bool
    ):
        raise SessionCorruptError("unsupported history windows version")
    if doc.get("task_id") != tid:
        raise SessionCorruptError("history windows task_id mismatch")
    windows = doc.get("windows")
    if not isinstance(windows, list):
        raise SessionCorruptError("history windows must be a list")
    seen_ids: set[int] = set()
    for window in windows:
        if not isinstance(window, dict):
            raise SessionCorruptError("history window must be an object")
        wid = window.get("window_id")
        if isinstance(wid, bool) or not isinstance(wid, int) or wid < 1:
            raise SessionCorruptError("history window has invalid window_id")
        if wid in seen_ids:
            raise SessionCorruptError("duplicate history window_id")
        seen_ids.add(wid)
        messages = window.get("messages")
        if not isinstance(messages, list) or any(
            not isinstance(m, Mapping) for m in messages
        ):
            raise SessionCorruptError("history window messages must be a list of objects")
    return doc


def _new_windows_doc(tid: str) -> dict[str, Any]:
    return {
        "schema": HISTORY_WINDOWS_SCHEMA,
        "version": HISTORY_WINDOWS_VERSION,
        "task_id": tid,
        "windows": [],
        "updated_at": _utc_now(),
    }


def _bound_summary(text: Any, max_chars: int = MAX_HISTORY_WINDOW_SUMMARY_CHARS) -> str:
    value = "" if text is None else str(text)
    limit = max(0, int(max_chars))
    if len(value) <= limit:
        return value
    if limit <= 3:
        return value[:limit]
    return value[: limit - 3] + "..."


def _int_turn(value: Any) -> int:
    if isinstance(value, bool):
        return 0
    if isinstance(value, int):
        return value
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _turn_range_for_messages(
    messages: Sequence[Any], *, fallback: int = 0
) -> tuple[int, int]:
    turns: list[int] = []
    for msg in messages:
        meta = _get_metadata(msg)
        if isinstance(meta, Mapping):
            raw_turn = meta.get("turn")
            if isinstance(raw_turn, int) and not isinstance(raw_turn, bool):
                turns.append(raw_turn)
    if turns:
        return min(turns), max(turns)
    value = _int_turn(fallback)
    return value, value


def _snippet_from_messages(
    messages: Sequence[Any], *, summary: str = "", prefer: str = "first"
) -> str:
    iterable: Sequence[Any] = messages
    if prefer == "last":
        iterable = list(reversed(list(messages)))
    for msg in iterable:
        content = _get_content(msg)
        if content.strip():
            return _collapse_snippet(content, max_chars=220)
    return _collapse_snippet(summary, max_chars=220)


def _window_metadata(window: Mapping[str, Any]) -> dict[str, Any]:
    messages = window.get("messages")
    msgs = messages if isinstance(messages, list) else []
    summary = _bound_summary(window.get("summary", ""))
    turn_start = _int_turn(window.get("turn_start", window.get("turn", 0)))
    turn_end = _int_turn(window.get("turn_end", window.get("turn", turn_start)))
    if turn_end < turn_start:
        turn_start, turn_end = turn_end, turn_start
    return {
        "window_id": int(window.get("window_id", 0) or 0),
        "status": "closed",
        "message_count": len(msgs),
        "turn_start": turn_start,
        "turn_end": turn_end,
        "summary": summary,
        "created_at": str(window.get("created_at", "") or ""),
        "snippet": _snippet_from_messages(msgs, summary=summary, prefer="first"),
        "case_id": str(window.get("case_id", "") or ""),
        "branch_id": str(window.get("branch_id", "") or ""),
    }


def _truncate_windows_payload(
    windows: Sequence[Mapping[str, Any]], limit: int
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for window in windows:
        cloned = dict(window)
        messages = window.get("messages")
        if isinstance(messages, list):
            cloned["messages"] = [_truncate_strings(m, limit) for m in messages]
        cloned["summary"] = _truncate_strings(str(window.get("summary", "") or ""), limit)
        out.append(cloned)
    return out


def _enforce_windows_bounds(doc: dict[str, Any]) -> dict[str, Any]:
    cap = MAX_HISTORY_WINDOWS_BYTES
    if len(_json_bytes(doc)) <= cap:
        return doc
    candidate = copy.deepcopy(doc)
    windows = candidate.get("windows")
    if not isinstance(windows, list):
        windows = []
        candidate["windows"] = windows
    for limit in (64000, 16000, 4000, 1000, 256, 64):
        candidate["windows"] = _truncate_windows_payload(windows, limit)
        windows = candidate["windows"]
        if len(_json_bytes(candidate)) <= cap:
            return candidate
    # Preserve the newest windows when the document still does not fit.
    while len(windows) > 1 and len(_json_bytes(candidate)) > cap:
        windows.pop(0)
    if windows:
        newest = windows[0]
        messages = newest.get("messages")
        if isinstance(messages, list):
            while len(messages) > 1 and len(_json_bytes(candidate)) > cap:
                messages.pop(0)
            # Shrink summary if the newest window alone is still too large.
            while len(_json_bytes(candidate)) > cap and newest.get("summary"):
                newest["summary"] = str(newest["summary"])[
                    : max(0, len(str(newest["summary"])) // 2)
                ]
            while messages and len(_json_bytes(candidate)) > cap:
                messages.pop(0)
        newest["message_count"] = len(newest.get("messages", []))
    if len(_json_bytes(candidate)) > cap:
        candidate["windows"] = []
    return candidate


def archive_compacted_window(
    workspace: Any,
    task_id: str,
    dropped_messages: Sequence[Any],
    *,
    summary: str = "",
    turn: int = 0,
    branch_id: str = "",
    case_id: str = "",
) -> dict[str, Any]:
    """Persist dropped compaction messages as a new closed history window.

    Messages are stored verbatim (wire-normalized) subject to the same
    progressive string/size bounds as sessions, and the windows document is
    written atomically with private permissions after strict symlink checks.
    """

    tid = validate_task_id(task_id)
    if isinstance(dropped_messages, (str, bytes)) or not isinstance(
        dropped_messages, Sequence
    ):
        raise HistoryQueryError("dropped_messages must be a sequence of messages")
    dropped = list(dropped_messages)
    if not dropped:
        raise HistoryQueryError("dropped_messages must not be empty")
    turn_value = _int_turn(turn)
    wired = [_wire_message(m) for m in dropped]
    turn_start, turn_end = _turn_range_for_messages(wired, fallback=turn_value)
    created_at = _utc_now()

    doc = _load_windows_doc(workspace, tid) or _new_windows_doc(tid)
    windows = doc["windows"]
    next_id = max(
        (int(w.get("window_id", 0)) for w in windows),
        default=0,
    ) + 1
    window = {
        "window_id": next_id,
        "status": "closed",
        "messages": wired,
        "message_count": len(wired),
        "turn_start": turn_start,
        "turn_end": turn_end,
        "summary": _bound_summary(summary),
        "created_at": created_at,
        "case_id": str(case_id or ""),
        "branch_id": str(branch_id or ""),
    }
    windows.append(window)
    doc["windows"] = windows
    doc["updated_at"] = created_at
    doc = _enforce_windows_bounds(doc)
    stored = next(
        (w for w in doc["windows"] if w.get("window_id") == next_id),
        None,
    )
    data = _json_bytes(doc)

    directory = _windows_dir(workspace, create=True)
    assert directory is not None
    path = directory / f"{tid}.json"
    _atomic_write_private(path, data)
    return _window_metadata(stored if stored is not None else window)


def compact_to_windows(
    workspace: Any,
    task_id: str,
    messages: Sequence[Any],
    max_tokens: int,
    *,
    keep_last: int = 6,
    summarizer: Optional[Callable[[str], str]] = None,
    max_summary_chars: int = 4000,
    turn: int = 0,
    branch_id: str = "",
    case_id: str = "",
) -> tuple[list[Any], CompactResult]:
    """Compact messages and archive any dropped originals into a closed window.

    Returns ``(compacted_messages, CompactResult)``.  When compaction drops
    messages, the verbatim dropped messages are persisted before returning.  If
    nothing is compacted or dropped, no window file is written.
    """

    tid = validate_task_id(task_id)
    original = list(messages)
    result = compact_messages(
        original,
        max_tokens,
        keep_last=keep_last,
        summarizer=summarizer,
        max_summary_chars=max_summary_chars,
    )
    if result.compacted and result.dropped_count > 0:
        if not result.messages:
            dropped = original
        else:
            _, dropped, _ = _partition_for_compaction(original, max(0, int(keep_last)))
        if dropped:
            archive_compacted_window(
                workspace,
                tid,
                dropped,
                summary=result.summary,
                turn=turn,
                branch_id=branch_id,
                case_id=case_id,
            )
    return list(result.messages), result


def list_history_windows(
    workspace: Any, task_id: str, *, include_current: bool = True
) -> list[dict[str, Any]]:
    """List closed archived windows plus the current open saved session window."""

    tid = validate_task_id(task_id)
    doc = _load_windows_doc(workspace, tid)
    closed_windows = doc["windows"] if doc is not None else []
    closed_meta = [_window_metadata(w) for w in closed_windows]
    closed_meta.sort(key=lambda item: item["window_id"])
    if not include_current:
        return closed_meta

    session = load_session(workspace, tid)
    if session is None:
        return closed_meta
    session_messages = session.get("messages", [])
    if not isinstance(session_messages, list):
        session_messages = []
    next_id = max((m["window_id"] for m in closed_meta), default=0) + 1
    session_turn = _int_turn(session.get("turn", 0))
    turn_start, turn_end = _turn_range_for_messages(
        session_messages, fallback=session_turn
    )
    if turn_end < turn_start:
        turn_start, turn_end = turn_end, turn_start
    summary = _bound_summary(session.get("summary", ""))
    open_meta = {
        "window_id": next_id,
        "status": "open",
        "message_count": len(session_messages),
        "turn_start": turn_start,
        "turn_end": turn_end,
        "summary": summary,
        "created_at": str(session.get("updated_at", "") or ""),
        "snippet": _snippet_from_messages(
            session_messages, summary=summary, prefer="last"
        ),
        "case_id": str(session.get("case_id", "") or ""),
        "branch_id": str(session.get("branch_id", "") or ""),
    }
    return closed_meta + [open_meta]


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _validate_window_id(window_id: Any) -> int:
    if not _is_int(window_id) or window_id < 1:
        raise HistoryQueryError("window_id must be a positive integer")
    return int(window_id)


def _validate_item_index(item: Any) -> int:
    if not _is_int(item) or item < 0:
        raise HistoryQueryError("item must be a non-negative integer")
    return int(item)


def _validate_query(query: Any) -> str:
    if not isinstance(query, str):
        raise HistoryQueryError("query must be a string")
    cleaned = query.strip()
    if not cleaned:
        raise HistoryQueryError("query must not be empty")
    return cleaned


def _iter_history_windows(
    workspace: Any, tid: str
) -> list[tuple[int, str, list[Any]]]:
    doc = _load_windows_doc(workspace, tid)
    closed_windows = doc["windows"] if doc is not None else []
    ordered = sorted(closed_windows, key=lambda w: int(w.get("window_id", 0)))
    windows: list[tuple[int, str, list[Any]]] = [
        (int(w["window_id"]), "closed", list(w.get("messages", [])))
        for w in ordered
    ]
    session = load_session(workspace, tid)
    if session is not None:
        open_id = max((wid for wid, _, _ in windows), default=0) + 1
        messages = session.get("messages", [])
        windows.append(
            (open_id, "open", list(messages) if isinstance(messages, list) else [])
        )
    return windows


def _load_history_window_messages(
    workspace: Any, tid: str, window_id: int
) -> tuple[str, list[Any]]:
    for wid, status, messages in _iter_history_windows(workspace, tid):
        if wid == window_id:
            return status, messages
    raise HistoryNotFoundError(f"history window {window_id} not found")


def _message_search_text(msg: Any) -> str:
    parts: list[str] = []
    content = _get_content(msg)
    if content:
        parts.append(content)
    name = _get_name(msg)
    if name:
        parts.append(name)
    tool_call_id = _get_tool_call_id(msg)
    if tool_call_id:
        parts.append(tool_call_id)
    for tc in _get_tool_calls(msg):
        try:
            wire = _wire_tool_call(tc)
            parts.append(json.dumps(wire, ensure_ascii=False, sort_keys=True, default=str))
        except Exception:
            parts.append(str(tc))
    return "\n".join(parts)


def _match_query(
    text: str, query: str, tokens: Sequence[str], case_sensitive: bool
) -> tuple[bool, str]:
    haystack = text if case_sensitive else text.lower()
    full = query if case_sensitive else query.lower()
    if full and full in haystack:
        return True, query
    if not tokens:
        return False, query
    for token in tokens:
        normalized = token if case_sensitive else token.lower()
        if not normalized or normalized not in haystack:
            return False, query
    return True, tokens[0]


def _make_match_snippet(
    text: str, needle: str, *, max_chars: int = 220
) -> tuple[str, bool]:
    collapsed = " ".join(str(text).split())
    if not collapsed:
        return "", False
    if max_chars <= 0:
        return "", bool(collapsed)
    if len(collapsed) <= max_chars:
        return collapsed, False
    if max_chars <= 3:
        return collapsed[:max_chars], True
    lowered = collapsed.lower()
    needle_collapsed = " ".join(str(needle or "").split())
    index = lowered.find(needle_collapsed.lower()) if needle_collapsed else 0
    if index < 0:
        index = 0
    room = max(1, max_chars - 6)
    start = max(0, index - room // 3)
    end = min(len(collapsed), start + room)
    if end - start < room:
        start = max(0, end - room)
    prefix = "..." if start > 0 else ""
    suffix = "..." if end < len(collapsed) else ""
    body = collapsed[start:end]
    if len(prefix) + len(body) + len(suffix) > max_chars:
        allowed = max(0, max_chars - len(prefix) - len(suffix))
        body = body[:allowed]
        snippet = prefix + body + suffix
        if len(snippet) > max_chars:
            snippet = snippet[:max_chars]
    else:
        snippet = prefix + body + suffix
    return snippet, True


def search_history(
    workspace: Any,
    task_id: str,
    query: str,
    *,
    window_id: Optional[int] = None,
    limit: int = 20,
    case_sensitive: bool = False,
) -> list[dict[str, Any]]:
    """Search archived closed windows plus the current open session window."""

    tid = validate_task_id(task_id)
    cleaned_query = _validate_query(query)
    if window_id is not None:
        _validate_window_id(window_id)
    if not _is_int(limit):
        raise HistoryQueryError("limit must be an integer")
    bounded_limit = max(1, min(int(limit), MAX_HISTORY_SEARCH_LIMIT))
    if not isinstance(case_sensitive, bool):
        raise HistoryQueryError("case_sensitive must be a boolean")
    tokens = cleaned_query.split()
    results: list[dict[str, Any]] = []
    for wid, _status, messages in _iter_history_windows(workspace, tid):
        if window_id is not None and wid != window_id:
            continue
        for index, msg in enumerate(messages):
            text = _message_search_text(msg)
            matched, needle = _match_query(
                text, cleaned_query, tokens, case_sensitive
            )
            if not matched:
                continue
            snippet, truncated = _make_match_snippet(text, needle, max_chars=220)
            results.append(
                {
                    "window_id": wid,
                    "item": index,
                    "role": _get_role(msg),
                    "snippet": snippet,
                    "truncated": truncated,
                }
            )
            if len(results) >= bounded_limit:
                return results
    return results


def read_history_item(
    workspace: Any,
    task_id: str,
    window_id: int,
    item: int,
    *,
    offset: int = 0,
    limit: int = 4000,
) -> dict[str, Any]:
    """Read one history message verbatim with UTF-8-safe character paging."""

    tid = validate_task_id(task_id)
    wid = _validate_window_id(window_id)
    index = _validate_item_index(item)
    if not _is_int(offset) or offset < 0:
        raise HistoryQueryError("offset must be a non-negative integer")
    if not _is_int(limit) or limit < 1:
        raise HistoryQueryError("limit must be a positive integer")
    cap = min(int(limit), MAX_HISTORY_READ_CHARS)

    status, messages = _load_history_window_messages(workspace, tid, wid)
    if index >= len(messages):
        raise HistoryNotFoundError(
            f"history item {index} not found in window {wid} "
            f"(message_count={len(messages)})"
        )
    raw = messages[index]
    wire = _wire_message(raw)
    content = _get_content(raw)
    total_chars = len(content)
    effective_offset = min(int(offset), total_chars)
    page = content[effective_offset : effective_offset + cap]
    end_offset = effective_offset + len(page)
    next_offset = end_offset if end_offset < total_chars else None
    tool_calls = wire.get("tool_calls")
    if not isinstance(tool_calls, list):
        tool_calls = []
    metadata = wire.get("metadata")
    if not isinstance(metadata, Mapping):
        metadata = {}
    return {
        "window_id": wid,
        "status": status,
        "item": index,
        "role": str(wire.get("role", _get_role(raw)) or "user"),
        "content": page,
        "offset": effective_offset,
        "returned_chars": len(page),
        "total_chars": total_chars,
        "next_offset": next_offset,
        "truncated": next_offset is not None,
        "name": wire.get("name"),
        "tool_call_id": wire.get("tool_call_id"),
        "tool_calls": _json_safe(tool_calls),
        "metadata": _json_safe(dict(metadata)),
    }


# ---------------------------------------------------------------------------
# Per-task scratchpad notes
# ---------------------------------------------------------------------------


def _notes_dir(workspace: Any, *, create: bool) -> Optional[Path]:
    return _secure_subdir(workspace, "state", "autonomy", "notes", create=create)


def validate_note_key(key: Any) -> str:
    """Validate a scratchpad note key (bounded, conservative regex)."""

    if not isinstance(key, str):
        raise HistoryQueryError("note key must be a string")
    cleaned = key.strip()
    if not cleaned:
        raise HistoryQueryError("note key must not be empty")
    if len(cleaned) > MAX_NOTE_KEY_CHARS:
        raise HistoryQueryError(
            f"note key must be <= {MAX_NOTE_KEY_CHARS} characters"
        )
    if ".." in cleaned or not _NOTE_KEY_RE.fullmatch(cleaned):
        raise HistoryQueryError(
            "invalid note key: must match [A-Za-z0-9][A-Za-z0-9._:-]*"
        )
    return cleaned


def _new_notes_doc(tid: str) -> dict[str, Any]:
    return {
        "schema": NOTES_SCHEMA,
        "version": NOTES_VERSION,
        "task_id": tid,
        "notes": {},
        "updated_at": _utc_now(),
    }


def _load_notes_doc(workspace: Any, tid: str) -> Optional[dict[str, Any]]:
    directory = _notes_dir(workspace, create=False)
    if directory is None:
        return None
    path = directory / f"{tid}.json"
    raw = _read_private_bytes(path, MAX_NOTES_BYTES)
    if raw is None:
        return None
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise SessionCorruptError("notes file is not valid JSON") from exc
    if not isinstance(doc, dict):
        raise SessionCorruptError("notes document must be a JSON object")
    if doc.get("schema") != NOTES_SCHEMA:
        raise SessionCorruptError("unsupported notes schema")
    if doc.get("version") != NOTES_VERSION or isinstance(doc.get("version"), bool):
        raise SessionCorruptError("unsupported notes version")
    if doc.get("task_id") != tid:
        raise SessionCorruptError("notes task_id mismatch")
    notes = doc.get("notes")
    if not isinstance(notes, dict):
        raise SessionCorruptError("notes must be an object")
    for key, entry in notes.items():
        if not isinstance(key, str) or not isinstance(entry, Mapping):
            raise SessionCorruptError("invalid note entry")
        if not isinstance(entry.get("content"), str):
            raise SessionCorruptError("note content must be a string")
    return doc


def _save_notes_doc(workspace: Any, tid: str, doc: dict[str, Any]) -> None:
    if len(doc.get("notes", {})) > MAX_NOTES_PER_TASK:
        raise HistoryLimitError(
            f"note count exceeds limit ({MAX_NOTES_PER_TASK})"
        )
    doc["updated_at"] = _utc_now()
    data = _json_bytes(doc)
    if len(data) > MAX_NOTES_BYTES:
        raise HistoryLimitError(
            f"notes store exceeds size limit ({MAX_NOTES_BYTES} bytes)"
        )
    directory = _notes_dir(workspace, create=True)
    assert directory is not None
    path = directory / f"{tid}.json"
    _atomic_write_private(path, data)


def _validate_note_content(content: Any) -> str:
    if not isinstance(content, str):
        raise HistoryQueryError("note content must be a string")
    if len(content) > MAX_NOTE_VALUE_CHARS:
        raise HistoryLimitError(
            f"note content exceeds limit ({MAX_NOTE_VALUE_CHARS} characters)"
        )
    return content


def write_note(
    workspace: Any, task_id: str, key: str, content: str
) -> dict[str, Any]:
    """Create or overwrite a bounded per-task scratchpad note."""

    tid = validate_task_id(task_id)
    note_key = validate_note_key(key)
    value = _validate_note_content(content)
    doc = _load_notes_doc(workspace, tid) or _new_notes_doc(tid)
    notes = doc["notes"]
    now = _utc_now()
    existing = notes.get(note_key)
    if note_key not in notes and len(notes) >= MAX_NOTES_PER_TASK:
        raise HistoryLimitError(
            f"note count limit reached ({MAX_NOTES_PER_TASK})"
        )
    created_at = now
    if isinstance(existing, Mapping):
        raw_created = existing.get("created_at")
        if isinstance(raw_created, str) and raw_created:
            created_at = raw_created
    notes[note_key] = {
        "content": value,
        "created_at": created_at,
        "updated_at": now,
    }
    _save_notes_doc(workspace, tid, doc)
    return {
        "key": note_key,
        "chars": len(value),
        "created_at": created_at,
        "updated_at": now,
    }


def append_note(
    workspace: Any, task_id: str, key: str, content: str
) -> dict[str, Any]:
    """Append text to a per-task note (creating it if absent)."""

    tid = validate_task_id(task_id)
    note_key = validate_note_key(key)
    addition = _validate_note_content(content)
    doc = _load_notes_doc(workspace, tid) or _new_notes_doc(tid)
    notes = doc["notes"]
    existing = notes.get(note_key)
    if note_key not in notes and len(notes) >= MAX_NOTES_PER_TASK:
        raise HistoryLimitError(
            f"note count limit reached ({MAX_NOTES_PER_TASK})"
        )
    previous = ""
    created_at = ""
    if isinstance(existing, Mapping):
        previous = str(existing.get("content", "") or "")
        raw_created = existing.get("created_at")
        if isinstance(raw_created, str) and raw_created:
            created_at = raw_created
    if (
        previous
        and addition
        and not previous.endswith("\n")
        and not addition.startswith("\n")
    ):
        combined = f"{previous}\n{addition}"
    else:
        combined = previous + addition
    if len(combined) > MAX_NOTE_VALUE_CHARS:
        raise HistoryLimitError(
            f"note content exceeds limit ({MAX_NOTE_VALUE_CHARS} characters)"
        )
    now = _utc_now()
    if not created_at:
        created_at = now
    notes[note_key] = {
        "content": combined,
        "created_at": created_at,
        "updated_at": now,
    }
    _save_notes_doc(workspace, tid, doc)
    return {
        "key": note_key,
        "chars": len(combined),
        "created": existing is None,
        "created_at": created_at,
        "updated_at": now,
    }


def read_note(workspace: Any, task_id: str, key: str) -> Optional[dict[str, Any]]:
    """Return one scratchpad note verbatim, or ``None`` if absent."""

    tid = validate_task_id(task_id)
    note_key = validate_note_key(key)
    doc = _load_notes_doc(workspace, tid)
    if doc is None:
        return None
    entry = doc["notes"].get(note_key)
    if not isinstance(entry, Mapping):
        return None
    content = str(entry.get("content", "") or "")
    return {
        "key": note_key,
        "content": content,
        "chars": len(content),
        "created_at": str(entry.get("created_at", "") or ""),
        "updated_at": str(entry.get("updated_at", "") or ""),
    }


def list_notes(
    workspace: Any, task_id: str, prefix: Optional[str] = None
) -> list[dict[str, Any]]:
    """List note metadata (never other tasks' data), optionally by key prefix."""

    tid = validate_task_id(task_id)
    if prefix is not None and not isinstance(prefix, str):
        raise HistoryQueryError("prefix must be a string")
    clean_prefix = (prefix or "").strip()
    doc = _load_notes_doc(workspace, tid)
    if doc is None:
        return []
    out: list[dict[str, Any]] = []
    for key in sorted(doc["notes"]):
        if clean_prefix and not key.startswith(clean_prefix):
            continue
        entry = doc["notes"][key]
        content = str(entry.get("content", "") or "")
        out.append(
            {
                "key": key,
                "chars": len(content),
                "created_at": str(entry.get("created_at", "") or ""),
                "updated_at": str(entry.get("updated_at", "") or ""),
            }
        )
    return out


def search_notes(
    workspace: Any, task_id: str, query: str
) -> list[dict[str, Any]]:
    """Case-insensitive substring/token search across one task's notes."""

    tid = validate_task_id(task_id)
    cleaned_query = _validate_query(query)
    tokens = cleaned_query.split()
    doc = _load_notes_doc(workspace, tid)
    if doc is None:
        return []
    out: list[dict[str, Any]] = []
    for key in sorted(doc["notes"]):
        entry = doc["notes"][key]
        content = str(entry.get("content", "") or "")
        haystack = f"{key}\n{content}"
        matched, needle = _match_query(haystack, cleaned_query, tokens, False)
        if not matched:
            continue
        snippet, truncated = _make_match_snippet(haystack, needle, max_chars=220)
        out.append(
            {
                "key": key,
                "snippet": snippet,
                "truncated": truncated,
                "chars": len(content),
                "updated_at": str(entry.get("updated_at", "") or ""),
            }
        )
    return out


def resume_messages(session: Any) -> list[ChatMessage]:
    """Reconstruct :class:`ChatMessage` objects from a saved session payload."""

    if session is None:
        return []
    if isinstance(session, Mapping):
        raw = session.get("messages", [])
    elif isinstance(session, (list, tuple)):
        raw = session
    else:
        return []
    if not isinstance(raw, (list, tuple)):
        return []

    resumed: list[ChatMessage] = []
    for item in raw:
        if isinstance(item, ChatMessage):
            resumed.append(item)
        elif isinstance(item, Mapping):
            resumed.append(_message_from_wire(item))
    return _repair_tool_call_pairing(resumed)


def checkpoint_from_messages(
    messages: Sequence[Any],
    task_id: str = "",
    *,
    case_id: str = "",
    branch_id: str = "",
    turn: int = 0,
    summary: str = "",
    max_tokens: Optional[int] = None,
    keep_last: int = 6,
    summarizer: Optional[Callable[[str], str]] = None,
    max_summary_chars: int = 4000,
) -> dict[str, Any]:
    """Build a session payload from chat messages, optionally compacting them."""

    working = list(messages)
    final_summary = str(summary or "")
    if max_tokens is not None:
        result = compact_messages(
            working,
            int(max_tokens),
            keep_last=keep_last,
            summarizer=summarizer,
            max_summary_chars=max_summary_chars,
        )
        working = list(result.messages)
        if result.summary:
            final_summary = result.summary

    return {
        "schema": SESSION_SCHEMA,
        "version": SESSION_VERSION,
        "task_id": validate_task_id(task_id) if task_id else "",
        "case_id": str(case_id or ""),
        "branch_id": str(branch_id or ""),
        "turn": int(turn or 0),
        "messages": [_wire_message(m) for m in working],
        "summary": final_summary,
        "updated_at": _utc_now(),
    }


class SessionStore:
    """Convenience wrapper around the durable session/transcript helpers."""

    def __init__(self, workspace: Any) -> None:
        self.workspace = Path(workspace)

    def save_session(self, task_id: str, payload: Mapping[str, Any]) -> dict[str, Any]:
        return save_session(self.workspace, task_id, payload)

    def load_session(self, task_id: str, *, strict: bool = False) -> Optional[dict[str, Any]]:
        return load_session(self.workspace, task_id, strict=strict)

    def delete_session(self, task_id: str) -> bool:
        return delete_session(self.workspace, task_id)

    def append_transcript_event(
        self, task_id: str, event: Mapping[str, Any]
    ) -> dict[str, Any]:
        return append_transcript_event(self.workspace, task_id, event)

    def load_transcript(self, task_id: str, *, strict: bool = False) -> list[dict[str, Any]]:
        return load_transcript(self.workspace, task_id, strict=strict)

    def clear_transcript(self, task_id: str) -> bool:
        return clear_transcript(self.workspace, task_id)

    def checkpoint(
        self,
        task_id: str,
        messages: Sequence[Any],
        *,
        case_id: str = "",
        branch_id: str = "",
        turn: int = 0,
        summary: str = "",
        max_tokens: Optional[int] = None,
        keep_last: int = 6,
        summarizer: Optional[Callable[[str], str]] = None,
        max_summary_chars: int = 4000,
    ) -> dict[str, Any]:
        payload = checkpoint_from_messages(
            messages,
            task_id=task_id,
            case_id=case_id,
            branch_id=branch_id,
            turn=turn,
            summary=summary,
            max_tokens=max_tokens,
            keep_last=keep_last,
            summarizer=summarizer,
            max_summary_chars=max_summary_chars,
        )
        return self.save_session(task_id, payload)

    def resume(self, task_id: str) -> list[ChatMessage]:
        session = self.load_session(task_id)
        if session is None:
            return []
        return resume_messages(session)

    def archive_window(
        self,
        task_id: str,
        dropped_messages: Sequence[Any],
        *,
        summary: str = "",
        turn: int = 0,
        branch_id: str = "",
        case_id: str = "",
    ) -> dict[str, Any]:
        return archive_compacted_window(
            self.workspace,
            task_id,
            dropped_messages,
            summary=summary,
            turn=turn,
            branch_id=branch_id,
            case_id=case_id,
        )

    def compact_to_windows(
        self,
        task_id: str,
        messages: Sequence[Any],
        max_tokens: int,
        *,
        keep_last: int = 6,
        summarizer: Optional[Callable[[str], str]] = None,
        max_summary_chars: int = 4000,
        turn: int = 0,
        branch_id: str = "",
        case_id: str = "",
    ) -> tuple[list[Any], CompactResult]:
        return compact_to_windows(
            self.workspace,
            task_id,
            messages,
            max_tokens,
            keep_last=keep_last,
            summarizer=summarizer,
            max_summary_chars=max_summary_chars,
            turn=turn,
            branch_id=branch_id,
            case_id=case_id,
        )

    def list_history_windows(
        self, task_id: str, *, include_current: bool = True
    ) -> list[dict[str, Any]]:
        return list_history_windows(
            self.workspace, task_id, include_current=include_current
        )

    def search_history(
        self,
        task_id: str,
        query: str,
        *,
        window_id: Optional[int] = None,
        limit: int = 20,
        case_sensitive: bool = False,
    ) -> list[dict[str, Any]]:
        return search_history(
            self.workspace,
            task_id,
            query,
            window_id=window_id,
            limit=limit,
            case_sensitive=case_sensitive,
        )

    def read_history_item(
        self,
        task_id: str,
        window_id: int,
        item: int,
        *,
        offset: int = 0,
        limit: int = 4000,
    ) -> dict[str, Any]:
        return read_history_item(
            self.workspace,
            task_id,
            window_id,
            item,
            offset=offset,
            limit=limit,
        )
