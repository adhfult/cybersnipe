"""Session history-window navigation and per-task scratchpad note tools.

Exposes ``history_*`` (read-only) and ``note_*`` tools for the NativeHarness
agent over the durable helpers in :mod:`bounty_hunter.autonomy.context`:

- ``history_list_windows`` lists archived closed compaction windows plus the
  current open saved-session window.
- ``history_search`` searches archived and current messages (content and tool
  call arguments) with bounded match snippets.
- ``history_read_item`` pages one message verbatim with UTF-8-safe character
  offsets.
- ``note_list``, ``note_read``, ``note_search`` and (unless ``read_only``)
  ``note_write`` / ``note_append`` maintain bounded per-task scratchpad notes.

All persistence is strictly per-task under ``state/autonomy/{windows,notes}``
with private permissions, atomic replacement, symlink rejection, and existing
workspace containment.  Importing this module performs no filesystem I/O.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Mapping, Optional

from bounty_hunter.autonomy import context as ctx
from bounty_hunter.autonomy.context import (
    AutonomyContextError,
    HistoryLimitError,
    HistoryNotFoundError,
    HistoryQueryError,
    InvalidTaskIdError,
    SessionCorruptError,
    SessionSecurityError,
    validate_task_id,
)
from bounty_hunter.llm.types import ToolDef

_WRITE_NOTE_TOOLS = frozenset({"note_write", "note_append"})

HISTORY_TOOL_DEFINITIONS: tuple[ToolDef, ...] = (
    ToolDef(
        name="history_list_windows",
        description=(
            "List the current session's context windows: archived closed compaction "
            "windows (window_id, message count, turn range, summary, snippet) plus the "
            "open saved-session window."
        ),
        parameters={
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    ),
    ToolDef(
        name="history_search",
        description=(
            "Search verbatim archived and current session messages (including tool call "
            "arguments) for a case-insensitive substring or all space-separated terms. "
            "Returns window_id, 0-based item index, role, and a bounded match snippet for "
            "history_read_item."
        ),
        parameters={
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": "Non-empty substring or space-separated terms to match.",
                },
                "window_id": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Optional window_id filter from history_list_windows.",
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": ctx.MAX_HISTORY_SEARCH_LIMIT,
                    "description": "Maximum matches to return (default 20, max 100).",
                },
                "case_sensitive": {
                    "type": "boolean",
                    "description": "Match case-sensitively when true (default false).",
                },
            },
            "required": ["query"],
            "additionalProperties": False,
        },
    ),
    ToolDef(
        name="history_read_item",
        description=(
            "Read one persisted history message verbatim by window_id and 0-based item "
            "index, with UTF-8-safe character paging (offset, limit up to 8000 chars)."
        ),
        parameters={
            "type": "object",
            "properties": {
                "window_id": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Window id from history_list_windows/history_search.",
                },
                "item": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "0-based message index within the window.",
                },
                "offset": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "0-based character offset for paging (default 0).",
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": ctx.MAX_HISTORY_READ_CHARS,
                    "description": "Maximum characters to return (default 4000, max 8000).",
                },
            },
            "required": ["window_id", "item"],
            "additionalProperties": False,
        },
    ),
    ToolDef(
        name="note_list",
        description=(
            "List persistent per-task scratchpad note keys with character counts and "
            "update times, optionally filtered by key prefix."
        ),
        parameters={
            "type": "object",
            "properties": {
                "prefix": {
                    "type": "string",
                    "description": "Optional key prefix filter.",
                },
            },
            "additionalProperties": False,
        },
    ),
    ToolDef(
        name="note_read",
        description="Read a persistent per-task scratchpad note verbatim by key.",
        parameters={
            "type": "object",
            "properties": {
                "key": {"type": "string", "description": "Scratchpad note key."},
            },
            "required": ["key"],
            "additionalProperties": False,
        },
    ),
    ToolDef(
        name="note_write",
        description=(
            "Create or overwrite a bounded persistent per-task scratchpad note "
            "(survives context compaction). Disabled in read-only mode."
        ),
        parameters={
            "type": "object",
            "properties": {
                "key": {"type": "string", "description": "Scratchpad note key."},
                "content": {"type": "string", "description": "Full note content."},
            },
            "required": ["key", "content"],
            "additionalProperties": False,
        },
    ),
    ToolDef(
        name="note_append",
        description=(
            "Append text to a persistent per-task scratchpad note (creating it if absent). "
            "Disabled in read-only mode."
        ),
        parameters={
            "type": "object",
            "properties": {
                "key": {"type": "string", "description": "Scratchpad note key."},
                "content": {"type": "string", "description": "Text to append."},
            },
            "required": ["key", "content"],
            "additionalProperties": False,
        },
    ),
    ToolDef(
        name="note_search",
        description=(
            "Search persistent per-task scratchpad notes by case-insensitive substring "
            "or all space-separated terms."
        ),
        parameters={
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Non-empty query string."},
            },
            "required": ["query"],
            "additionalProperties": False,
        },
    ),
)

_ALL_TOOL_NAMES = frozenset(d.name for d in HISTORY_TOOL_DEFINITIONS)


def _json_safe(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_json_safe(v) for v in value]
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return str(value)


def _error_payload(
    name: Any,
    message: str,
    *,
    code: str,
    status: int,
) -> tuple[str, bool, Optional[int]]:
    payload = {
        "ok": False,
        "tool": str(name),
        "error": message,
        "code": code,
        "status": int(status),
    }
    return json.dumps(payload, sort_keys=True, ensure_ascii=False), False, int(status)


class HistoryTools:
    """Fail-closed history-window and scratchpad note tool bridge for one task."""

    def __init__(
        self,
        workspace: Path | str,
        task_id: str,
        *,
        read_only: bool = False,
    ) -> None:
        if workspace is None or not str(workspace).strip():
            raise ValueError("HistoryTools requires a workspace path")
        self.workspace = Path(workspace)
        self.task_id = validate_task_id(task_id)
        self.read_only = bool(read_only)

    # ------------------------------------------------------------------
    # Tool schema definitions
    # ------------------------------------------------------------------
    def definitions(self) -> tuple[ToolDef, ...]:
        """Return ToolDefs compatible with NativeHarness/LLMRouter."""
        if not self.read_only:
            return HISTORY_TOOL_DEFINITIONS
        return tuple(
            definition
            for definition in HISTORY_TOOL_DEFINITIONS
            if definition.name not in _WRITE_NOTE_TOOLS
        )

    # ------------------------------------------------------------------
    # Argument helpers
    # ------------------------------------------------------------------
    @staticmethod
    def _reject_unknown(args: Mapping[str, Any], allowed: tuple[str, ...]) -> None:
        unknown = sorted(set(args) - set(allowed))
        if unknown:
            raise HistoryQueryError(
                f"unknown argument(s): {', '.join(str(item) for item in unknown)}"
            )

    @staticmethod
    def _require(args: Mapping[str, Any], key: str) -> Any:
        if key not in args:
            raise HistoryQueryError(f"missing required argument: {key}")
        return args[key]

    def _dispatch(self, name: str, args: Mapping[str, Any]) -> dict[str, Any]:
        if name == "history_list_windows":
            self._reject_unknown(args, ())
            windows = ctx.list_history_windows(self.workspace, self.task_id)
            return {
                "ok": True,
                "tool": name,
                "windows": windows,
                "count": len(windows),
            }

        if name == "history_search":
            self._reject_unknown(
                args, ("query", "window_id", "limit", "case_sensitive")
            )
            query = self._require(args, "query")
            if not isinstance(query, str):
                raise HistoryQueryError("query must be a string")
            window_id = args.get("window_id")
            limit = args.get("limit", 20)
            if limit is None:
                limit = 20
            case_sensitive = args.get("case_sensitive", False)
            if case_sensitive is None:
                case_sensitive = False
            matches = ctx.search_history(
                self.workspace,
                self.task_id,
                query,
                window_id=window_id,
                limit=limit,
                case_sensitive=case_sensitive,
            )
            return {
                "ok": True,
                "tool": name,
                "query": query.strip(),
                "matches": matches,
                "count": len(matches),
            }

        if name == "history_read_item":
            self._reject_unknown(args, ("window_id", "item", "offset", "limit"))
            window_id = self._require(args, "window_id")
            item = self._require(args, "item")
            offset = args.get("offset", 0)
            if offset is None:
                offset = 0
            limit = args.get("limit", 4000)
            if limit is None:
                limit = 4000
            data = ctx.read_history_item(
                self.workspace,
                self.task_id,
                window_id,
                item,
                offset=offset,
                limit=limit,
            )
            return {"ok": True, "tool": name, **data}

        if name == "note_list":
            self._reject_unknown(args, ("prefix",))
            prefix = args.get("prefix")
            if prefix is not None and not isinstance(prefix, str):
                raise HistoryQueryError("prefix must be a string")
            notes = ctx.list_notes(self.workspace, self.task_id, prefix)
            return {
                "ok": True,
                "tool": name,
                "notes": notes,
                "count": len(notes),
            }

        if name == "note_read":
            self._reject_unknown(args, ("key",))
            key = self._require(args, "key")
            note = ctx.read_note(self.workspace, self.task_id, key)
            if note is None:
                raise HistoryNotFoundError(
                    f"note {ctx.validate_note_key(key)!r} not found for this task"
                )
            return {"ok": True, "tool": name, **note}

        if name == "note_write":
            if self.read_only:
                raise PermissionError("note_write is disabled in read-only mode")
            self._reject_unknown(args, ("key", "content"))
            key = self._require(args, "key")
            content = self._require(args, "content")
            result = ctx.write_note(self.workspace, self.task_id, key, content)
            return {"ok": True, "tool": name, **result}

        if name == "note_append":
            if self.read_only:
                raise PermissionError("note_append is disabled in read-only mode")
            self._reject_unknown(args, ("key", "content"))
            key = self._require(args, "key")
            content = self._require(args, "content")
            result = ctx.append_note(self.workspace, self.task_id, key, content)
            return {"ok": True, "tool": name, **result}

        if name == "note_search":
            self._reject_unknown(args, ("query",))
            query = self._require(args, "query")
            if not isinstance(query, str):
                raise HistoryQueryError("query must be a string")
            matches = ctx.search_notes(self.workspace, self.task_id, query)
            return {
                "ok": True,
                "tool": name,
                "query": query.strip(),
                "matches": matches,
                "count": len(matches),
            }

        raise HistoryQueryError(f"unknown tool {name!r}")

    # ------------------------------------------------------------------
    # NativeHarness execution convention
    # ------------------------------------------------------------------
    def execute_sync(
        self,
        name: str,
        args: Mapping[str, Any] | None = None,
    ) -> tuple[str, bool, Optional[int]]:
        """Synchronous execution returning ``(output_json, has_progress, err_status)``."""
        if not isinstance(name, str) or name not in _ALL_TOOL_NAMES:
            return _error_payload(
                name,
                f"unknown tool {name!r}",
                code="unknown_tool",
                status=400,
            )
        if name in _WRITE_NOTE_TOOLS and self.read_only:
            return _error_payload(
                name,
                "tool is disabled in read-only mode",
                code="read_only",
                status=403,
            )
        if args is None:
            args = {}
        if not isinstance(args, Mapping):
            return _error_payload(
                name,
                "tool arguments must be a JSON object",
                code="invalid_arguments",
                status=400,
            )
        try:
            result = self._dispatch(name, dict(args))
        except HistoryNotFoundError as exc:
            return _error_payload(name, str(exc), code="not_found", status=404)
        except (HistoryQueryError, HistoryLimitError, InvalidTaskIdError) as exc:
            return _error_payload(
                name, str(exc), code="invalid_arguments", status=400
            )
        except SessionSecurityError as exc:
            return _error_payload(name, str(exc), code="security_error", status=403)
        except SessionCorruptError as exc:
            return _error_payload(name, str(exc), code="state_corrupt", status=500)
        except (ValueError, TypeError) as exc:
            return _error_payload(
                name, str(exc), code="invalid_arguments", status=400
            )
        except AutonomyContextError as exc:
            return _error_payload(name, str(exc), code="history_error", status=400)
        except Exception as exc:  # noqa: BLE001 — tool boundary must stay structured
            return _error_payload(
                name,
                f"{type(exc).__name__}: {exc}",
                code="tool_error",
                status=500,
            )

        if not isinstance(result, dict):
            return _error_payload(
                name,
                "tool returned a non-object result",
                code="tool_error",
                status=500,
            )
        clean = _json_safe(result)
        clean.setdefault("tool", name)
        clean.setdefault("ok", True)
        output = json.dumps(clean, sort_keys=True, ensure_ascii=False)
        ok = bool(clean.get("ok"))
        status = clean.get("status")
        err_status = (
            int(status)
            if (not ok and isinstance(status, int) and not isinstance(status, bool) and status >= 400)
            else None
        )
        progress = bool(clean.get("progress", ok))
        return output, progress, err_status

    async def execute(
        self,
        name: str,
        args: Mapping[str, Any] | None = None,
    ) -> tuple[str, bool, Optional[int]]:
        """Async NativeHarness-compatible execution."""
        return self.execute_sync(name, args)


__all__ = [
    "HISTORY_TOOL_DEFINITIONS",
    "HistoryTools",
]
