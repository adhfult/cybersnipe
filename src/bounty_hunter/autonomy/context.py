"""Agent-side context budgeting, compaction, checkpointing, and transcript resume.

Pure standard-library helpers used by the autonomous task runner.  The module
tolerates both normalized :class:`ChatMessage` objects and plain OpenAI-style
message dictionaries.

Durability notes:
- Sessions live under ``<workspace>/state/autonomy/sessions/<task_id>.json``.
- Transcripts live under ``<workspace>/state/autonomy/transcripts/<task_id>.jsonl``.
- Directories are created ``0700`` and files ``0600`` with atomic replacement.
- Symlinked target paths or directory components are rejected.
- Task ids are restricted to a conservative filesystem-safe regex.
- Corrupt or oversized session files return ``None`` by default (or raise
  :class:`SessionCorruptError` when ``strict=True``).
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
    "AutonomyContextError",
    "InvalidTaskIdError",
    "SessionSecurityError",
    "SessionCorruptError",
    "CompactResult",
    "estimate_tokens",
    "message_tokens",
    "context_usage",
    "compact_messages",
    "validate_task_id",
    "save_session",
    "load_session",
    "delete_session",
    "append_transcript_event",
    "load_transcript",
    "clear_transcript",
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

_TASK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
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
    if new_content == old_content:
        return msg
    return _with_content(msg, new_content)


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
    overhead = _message_overhead_tokens(msg)
    if current <= overhead:
        return excess, False
    target = max(overhead, current - excess)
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

    if before_tokens <= limit:
        return CompactResult(
            messages=original,
            summary="",
            before_tokens=before_tokens,
            after_tokens=before_tokens,
            compacted=False,
            dropped_count=0,
        )

    system_msgs: list[Any] = []
    non_system: list[Any] = []
    for msg in original:
        if _get_role(msg) == "system":
            system_msgs.append(msg)
        else:
            non_system.append(msg)

    split = max(0, len(non_system) - keep_last)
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
        "messages": [_wire_message(m) for m in raw_messages],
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
    return resumed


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
