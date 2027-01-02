"""Live TUI / interactive operator console for long-running autonomous hunts.

Standard-library only (``curses`` + ANSI) with a strict model/view split:

* :class:`LiveTuiModel` owns state, event normalization, navigation, history
  browsing, operator steering and fail-closed sticky livestream redaction.
* :class:`PlainLiveView` is the non-TTY fallback (never imports curses).
* :func:`run_live_tui` selects curses only for real TTYs and falls back to
  plain output otherwise.

The console is strictly an operator surface: it can queue steering into the
durable :class:`OperatorInbox`, pause the hunt through an optional callback and
browse history, but it never approves, resolves or submits anything.
"""

from __future__ import annotations

import importlib
import inspect
import json
import os
import queue as _queue
import stat
import sys
import textwrap
import time
import unicodedata
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional, Protocol

from bounty_hunter.core.redaction import redact_for_livestream

__all__ = [
    "TuiEvent",
    "normalize_event",
    "LiveTuiModel",
    "EventSource",
    "QueueEventSource",
    "DictStateEventSource",
    "WorkspaceEventSource",
    "PlainLiveView",
    "run_live_tui",
    "collect_hunt_state",
    "MAX_STATE_BYTES",
]

MAX_EVENTS_DEFAULT = 2000
MAX_STATE_BYTES = 512 * 1024
MAX_STATE_FILES = 64
MAX_SCOPE_SUMMARY_BYTES = 256 * 1024
MAX_FINDINGS_ITEMS = 50
MAX_EVENT_MESSAGE_CHARS = 1600
MAX_STEERING_RECENT = 20
READ_PAGE_LINES = 10
REDACTION_FALLBACK = "[REDACTED]"
LIVESTREAM_BADGE = "REDACTED LIVESTREAM"

_TERMINAL_STATUSES = frozenset(
    {
        "done",
        "complete",
        "completed",
        "final",
        "error",
        "failed",
        "blocked",
        "killed",
        "killed_by_watchdog",
        "stopped",
        "settled",
    }
)
PANES = ("events", "status", "history", "inbox", "help")
_ERROR_KINDS = frozenset({"error", "failed", "blocked"})
_ERROR_STATUSES = frozenset(
    {"error", "failed", "blocked", "killed", "killed_by_watchdog"}
)
_ERROR_WATCHDOG_ACTIONS = frozenset({"kill_branch", "abort"})
_FILTER_KIND_ALIASES = {
    "errors": frozenset({"error", "failed", "blocked"}),
    "failures": frozenset({"error", "failed", "blocked"}),
}


def _utc_iso() -> str:
    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


def _enum_value(value: Any) -> str:
    if value is None:
        return ""
    raw = getattr(value, "value", value)
    return str(raw)


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    return str(value)


def _int(value: Any, default: int = 0) -> int:
    if value is None or isinstance(value, bool):
        return default
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return default


def _float(value: Any, default: Optional[float] = None) -> Optional[float]:
    if value is None or isinstance(value, bool):
        return default
    try:
        return float(value)
    except (TypeError, ValueError, OverflowError):
        return default


def _get(source: Any, name: str, default: Any = None) -> Any:
    if isinstance(source, Mapping):
        return source.get(name, default)
    return getattr(source, name, default)


def _first(value: Mapping[str, Any], *names: str, default: Any = None) -> Any:
    for name in names:
        if name in value and value[name] is not None:
            return value[name]
    return default


def _trim_message(text: str, limit: int = MAX_EVENT_MESSAGE_CHARS) -> str:
    text = text.replace("\x00", "")
    if len(text) > limit:
        return text[:limit] + "..."
    return text


@dataclass(frozen=True)
class TuiEvent:
    """Normalized, render-ready event accepted from harnesses, dicts or text."""

    kind: str = "message"
    timestamp: str = ""
    task: str = ""
    branch: str = ""
    turn: int = 0
    message: str = ""
    tool: str = ""
    status: str = ""
    action: str = ""
    budget_tier: str = ""
    cost_usd: Optional[float] = None
    tokens: Optional[int] = None
    iteration: Optional[int] = None
    max_iterations: Optional[int] = None
    goal: str = ""
    findings_count: Optional[int] = None


def normalize_event(event_or_dict: Any) -> TuiEvent:
    """Normalize a HarnessEvent-like object, mapping, string or TuiEvent."""
    if isinstance(event_or_dict, TuiEvent):
        return event_or_dict
    if isinstance(event_or_dict, str):
        return TuiEvent(kind="message", timestamp=_utc_iso(), message=event_or_dict)
    if isinstance(event_or_dict, Mapping):
        data = event_or_dict
    elif event_or_dict is None:
        data = {}
    else:
        data = event_or_dict

    raw_kind = _first(data, "kind", "event", "type", default="") if isinstance(data, Mapping) else _get(data, "kind", _get(data, "event", ""))
    kind = _text(raw_kind).strip().lower().replace("-", "_") or "message"

    raw_ts = (
        _first(data, "timestamp", "ts", "time", default="")
        if isinstance(data, Mapping)
        else _get(data, "timestamp", "")
    )
    if isinstance(raw_ts, datetime):
        timestamp = raw_ts.isoformat()
    else:
        timestamp = _text(raw_ts) or _utc_iso()

    watchdog = (
        _first(data, "watchdog_event", default=None)
        if isinstance(data, Mapping)
        else _get(data, "watchdog_event", None)
    )
    wd_action = _enum_value(_get(watchdog, "action", "")) if watchdog is not None else ""
    wd_reason = _text(_get(watchdog, "reason", "")) if watchdog is not None else ""
    wd_status = wd_action

    task = _first(data, "task", "task_id", default="") if isinstance(data, Mapping) else _get(data, "task_id", _get(data, "task", ""))
    branch = _first(data, "branch", "branch_id", default="") if isinstance(data, Mapping) else _get(data, "branch_id", _get(data, "branch", ""))
    turn = _int(
        _first(data, "turn", "turn_number", default=0)
        if isinstance(data, Mapping)
        else _get(data, "turn", 0)
    )

    tool = (
        _first(data, "tool", "tool_name", default="")
        if isinstance(data, Mapping)
        else _get(data, "tool", "")
    )

    if isinstance(data, Mapping):
        raw_message = _first(
            data,
            "message",
            "msg",
            "summary",
            "output_prefix",
            "error",
            "reason",
            "text",
            default="",
        )
        status = _first(data, "status", "state", default="")
        action = _first(data, "action", "watchdog_action", default="")
        budget_tier = _first(data, "budget_tier", "tier", default="")
        cost_raw = _first(data, "cost_usd", "total_cost_usd", "spend_usd", default=None)
        tokens_raw = _first(data, "tokens", "total_tokens", default=None)
        iteration_raw = _first(data, "iteration", "iterations", default=None)
        max_iter_raw = _first(data, "max_iterations", default=None)
        goal = _first(data, "goal", "goal_text", default="")
        findings_raw = _first(data, "findings_count", default=None)
        findings_list = data.get("findings")
    else:
        raw_message = (
            _get(data, "message", "")
            or _get(data, "output_prefix", "")
            or _get(data, "reason", "")
        )
        status = _get(data, "status", "")
        action = _get(data, "action", "")
        budget_tier = _get(data, "budget_tier", _get(data, "tier", ""))
        cost_raw = _get(data, "cost_usd", None)
        tokens_raw = _get(data, "tokens", None)
        iteration_raw = _get(data, "iteration", None)
        max_iter_raw = _get(data, "max_iterations", None)
        goal = _get(data, "goal", "")
        findings_raw = _get(data, "findings_count", None)
        findings_list = None

    message = _text(raw_message)
    if not message and wd_reason:
        message = wd_reason
    message = _trim_message(message)
    status_text = _text(status or wd_status)
    action_text = _text(action or wd_action)
    if findings_raw is None and isinstance(findings_list, (list, tuple, set, frozenset)):
        findings_raw = len(findings_list)
    cost_value = _float(cost_raw, None)
    tokens_value = None if tokens_raw is None else _int(tokens_raw, 0)
    iteration_value = None if iteration_raw is None else _int(iteration_raw, 0)
    max_iter_value = None if max_iter_raw is None else _int(max_iter_raw, 0)
    findings_value = None if findings_raw is None else _int(findings_raw, 0)

    return TuiEvent(
        kind=kind,
        timestamp=timestamp,
        task=_text(task),
        branch=_text(branch),
        turn=turn,
        message=message,
        tool=_text(tool),
        status=status_text,
        action=action_text,
        budget_tier=_text(_enum_value(budget_tier)),
        cost_usd=cost_value,
        tokens=tokens_value,
        iteration=iteration_value,
        max_iterations=max_iter_value,
        goal=_text(goal),
        findings_count=findings_value,
    )


def _clip_line(text: str, width: int) -> str:
    if width <= 0:
        return ""
    text = text.replace("\t", " ").replace("\r", "")
    if len(text) <= width:
        return text
    if width == 1:
        return text[:1]
    return text[: width - 1] + "…"


def _display_width_units(text: str) -> int:
    total = 0
    for ch in text:
        total += 2 if unicodedata.east_asian_width(ch) in "WF" else 1
    return total


def _clip_units(text: str, width: int) -> str:
    if width <= 0:
        return ""
    if _display_width_units(text) <= width:
        return text
    out: list[str] = []
    used = 0
    for ch in text:
        w = 2 if unicodedata.east_asian_width(ch) in "WF" else 1
        if used + w > max(0, width - 1):
            break
        out.append(ch)
        used += w
    return "".join(out) + ("…" if width > 1 else "")


def _lstat(path: Path) -> Optional[os.stat_result]:
    try:
        return os.lstat(path)
    except (FileNotFoundError, OSError):
        return None


def _safe_dir_chain(root: Path, parts: Sequence[str]) -> Optional[Path]:
    current = root
    for part in parts:
        current = current / part
        info = _lstat(current)
        if info is None or stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            return None
    return current


def _read_json_nofollow(path: Path, *, max_bytes: int = MAX_STATE_BYTES) -> Optional[dict[str, Any]]:
    info = _lstat(path)
    if info is None or stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        return None
    if info.st_size > max_bytes:
        return None
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
    )
    try:
        fd = os.open(str(path), flags)
    except OSError:
        return None
    try:
        with os.fdopen(fd, "rb") as stream:
            data = stream.read(max_bytes + 1)
    except OSError:
        return None
    if len(data) > max_bytes:
        return None
    try:
        payload = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    return payload if isinstance(payload, dict) else None


def collect_hunt_state(workspace: Path | str) -> Optional[dict[str, Any]]:
    """Read the newest durable goal state under ``state/autonomy/goals`` safely.

    Never follows symlinks, ignores files over ``MAX_STATE_BYTES``, and scans
    at most ``MAX_STATE_FILES`` entries.  Returns ``None`` when absent/invalid.
    """
    if workspace is None or not str(workspace).strip():
        return None
    root = Path(workspace).expanduser()
    goals_dir = _safe_dir_chain(root, ("state", "autonomy", "goals"))
    if goals_dir is None:
        return None
    candidates: list[tuple[int, str, Path]] = []
    try:
        with os.scandir(goals_dir) as entries:
            scanned = 0
            for entry in entries:
                if scanned >= MAX_STATE_FILES:
                    break
                scanned += 1
                name = entry.name
                if not name.endswith(".json") or name.startswith("."):
                    continue
                try:
                    info = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
                    continue
                if info.st_size > MAX_STATE_BYTES:
                    continue
                candidates.append((int(info.st_mtime_ns), name, Path(entry.path)))
    except OSError:
        return None
    candidates.sort(reverse=True)
    for _, _, path in candidates[: min(8, MAX_STATE_FILES)]:
        payload = _read_json_nofollow(path)
        if payload is not None:
            return payload
    return None


def _state_snapshot(payload: Optional[Mapping[str, Any]]) -> Optional[dict[str, Any]]:
    if not isinstance(payload, Mapping):
        return None
    findings = payload.get("findings")
    findings_count = payload.get("findings_count")
    if findings_count is None and isinstance(findings, (list, tuple, set, frozenset)):
        findings_count = len(findings)
    snapshot: dict[str, Any] = {
        "kind": "state",
        "timestamp": _text(
            _first(payload, "updated_at", "timestamp", "started_at", default="")
        ),
        "goal": _text(_first(payload, "goal", "goal_text", default="")),
        "status": _text(_first(payload, "status", "hunt_status", "state", default="")),
        "iteration": _first(payload, "iteration", "iterations", default=None),
        "max_iterations": payload.get("max_iterations"),
        "budget_tier": _text(_first(payload, "budget_tier", "tier", default="")),
        "cost_usd": _first(payload, "total_cost_usd", "cost_usd", "spend_usd", default=None),
        "tokens": _first(payload, "total_tokens", "tokens", default=None),
        "findings_count": findings_count,
        "task": _text(_first(payload, "task_id", "goal_id", default="")),
        "branch": _text(_first(payload, "branch_id", "branch", default="")),
    }
    return snapshot


class LiveTuiModel:
    """Deterministic state + navigation model for the live operator console."""

    def __init__(
        self,
        workspace: Path | str,
        *,
        history_provider: Any = None,
        inbox: Any = None,
        redactor: Any = None,
        livestream: bool = False,
        max_events: int = MAX_EVENTS_DEFAULT,
        task_id: str = "",
        case_id: str = "",
        pause_callback: Optional[Callable[[bool], Any]] = None,
    ) -> None:
        if workspace is None or not str(workspace).strip():
            raise ValueError("workspace is required")
        self.workspace = Path(workspace).expanduser()
        self.history_provider = history_provider
        if inbox is None:
            from bounty_hunter.autonomy.operator_inbox import OperatorInbox

            inbox = OperatorInbox(self.workspace)
        self.inbox = inbox
        self.redactor = redactor
        self.max_events = max(1, _int(max_events, MAX_EVENTS_DEFAULT))
        self.task = str(task_id or "")
        self.case_id = str(case_id or "")
        self.pause_callback = pause_callback

        self.goal = ""
        self.status = "idle"
        self.iteration = 0
        self.max_iterations = 0
        self.turn = 0
        self.branch = ""
        self.budget_tier = ""
        self.cost_usd = 0.0
        self.tokens = 0
        self.findings_count = 0
        self.watchdog_warnings = 0
        self.watchdog_kills = 0
        self.open_inbox_count = 0
        self.paused = False
        self.quit_requested = False
        self.events: list[TuiEvent] = []
        self.scroll_offset = 0
        self.selected_pane = "events"
        self.status_message = ""
        self.current_tool = ""
        self.last_compaction = ""
        self.recent_steering: list[str] = []
        self.event_filter_kind = ""
        self.event_filter_text = ""
        self.follow_tail = True
        self.diagnostics_visible = False
        self.findings_items: list[dict[str, Any]] = []
        self.findings_query = ""
        self.findings_total = 0
        self.scope_summary: Optional[dict[str, Any]] = None

        self.history_windows: list[Any] = []
        self.history_query = ""
        self.history_results: list[Any] = []
        self.history_selected = 0
        self.history_message = ""
        self.read_window_id = ""
        self.read_item: Any = None
        self.read_offset = 0
        self.read_content = ""
        self.read_total_lines: Optional[int] = None
        self.read_has_more: Optional[bool] = None
        self.read_content_starts_at = 0

        self.input_mode = ""
        self.command_buffer = ""

        self._livestream = bool(livestream)
        self._redactor_activated = False
        if self._livestream:
            self._register_redactor()
        self._inbox_items: list[Any] = []
        self._bootstrap_inbox_count()

    # -- redaction ---------------------------------------------------------

    @property
    def redaction_active(self) -> bool:
        return self._livestream

    def _register_redactor(self) -> None:
        if self._redactor_activated:
            return
        self._redactor_activated = True
        activate = getattr(self.redactor, "activate", None)
        if callable(activate):
            try:
                activate()
            except Exception:
                # Sticky livestream remains on; rendering still fails closed.
                pass

    def enable_livestream(self) -> bool:
        self._livestream = True
        self._register_redactor()
        return True

    def disable_livestream(self) -> bool:
        # Sticky one-way: once enabled it cannot be disabled for this model.
        return False

    def display_text(self, text: Any) -> str:
        """Apply strict fail-closed livestream redaction when active."""
        raw = "" if text is None else str(text)
        if not self._livestream:
            return raw
        try:
            redactor = self.redactor
            if redactor is not None:
                fn = getattr(redactor, "redact_text", None)
                if callable(fn):
                    result = fn(raw)
                else:
                    render = getattr(redactor, "render", None)
                    if callable(render):
                        result = render(raw)
                    else:
                        result = redact_for_livestream(
                            raw, extra_terms=self._redaction_terms()
                        )
            else:
                result = redact_for_livestream(
                    raw, extra_terms=self._redaction_terms()
                )
            if not isinstance(result, str):
                return REDACTION_FALLBACK
            return result
        except Exception:
            return REDACTION_FALLBACK

    def _redaction_terms(self) -> list[str]:
        terms: list[str] = []
        work = str(self.workspace)
        if work:
            terms.append(work)
        return terms

    def _line(self, raw: Any, width: int) -> str:
        """Redact first, then clip to width. Never clips raw livestream text."""
        safe = self.display_text("" if raw is None else raw)
        if "\n" in safe or "\r" in safe:
            safe = " ".join(safe.replace("\r", "").split("\n"))
        return _clip_units(safe, width)

    def _block_lines(self, raw: Any, width: int) -> list[str]:
        safe = self.display_text("" if raw is None else raw)
        return [_clip_units(part, width) for part in safe.replace("\r", "").split("\n")]

    def _wrap_lines(self, raw: Any, width: int) -> list[str]:
        safe = self.display_text("" if raw is None else raw)
        if width <= 1:
            return [_clip_units(safe.replace("\n", " "), width)]
        out: list[str] = []
        for part in safe.replace("\r", "").split("\n"):
            if not part:
                out.append("")
                continue
            wrapped = textwrap.wrap(
                part,
                width=max(1, width),
                break_long_words=True,
                break_on_hyphens=False,
                replace_whitespace=False,
                drop_whitespace=True,
            )
            out.extend(_clip_units(item, width) for item in (wrapped or [""]))
        return out

    # -- history provider --------------------------------------------------

    _HISTORY_ROLES = {
        "list": (
            "list_history_windows",
            "list_windows",
            "history_windows",
            "windows",
            "list",
        ),
        "search": (
            "search_history",
            "search_history_windows",
            "search",
        ),
        "read": (
            "read_history_window",
            "read_window",
            "read_history",
            "read",
        ),
    }

    def _history_functions(self) -> tuple[dict[str, Callable[..., Any]], str]:
        provider = self.history_provider
        funcs: dict[str, Callable[..., Any]] = {}
        if provider is not None:
            if isinstance(provider, (list, tuple)):
                for role, cand in zip(("list", "search", "read"), provider):
                    if callable(cand):
                        funcs[role] = cand
                if not funcs and callable(provider):
                    funcs["list"] = provider
                return funcs, ""
            for role, names in self._HISTORY_ROLES.items():
                fn = None
                if isinstance(provider, Mapping):
                    for name in names:
                        cand = provider.get(name)
                        if callable(cand):
                            fn = cand
                            break
                else:
                    for name in names:
                        cand = getattr(provider, name, None)
                        if callable(cand):
                            fn = cand
                            break
                if fn is not None:
                    funcs[role] = fn
            if not funcs and callable(provider):
                funcs["list"] = provider
            return funcs, ""
        try:
            module = importlib.import_module("bounty_hunter.autonomy.history_tools")
        except Exception:
            return {}, "History unavailable: history_tools module is not available"
        for role, names in self._HISTORY_ROLES.items():
            for name in names:
                cand = getattr(module, name, None)
                if callable(cand):
                    funcs[role] = cand
                    break
        if not funcs:
            return {}, "History unavailable: no history functions found"
        return funcs, ""

    @staticmethod
    def _invoke_history(fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        try:
            sig = inspect.signature(fn)
        except (TypeError, ValueError):
            return fn(*args, **kwargs)
        params = sig.parameters
        accepts_kwargs = any(
            p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values()
        )
        if not accepts_kwargs:
            kwargs = {key: value for key, value in kwargs.items() if key in params}
        # Drop unsupported positional args only if the callable is clearly narrower.
        positional = [
            p
            for p in params.values()
            if p.kind
            in (
                inspect.Parameter.POSITIONAL_ONLY,
                inspect.Parameter.POSITIONAL_OR_KEYWORD,
            )
        ]
        has_varargs = any(
            p.kind == inspect.Parameter.VAR_POSITIONAL for p in params.values()
        )
        if not has_varargs and len(args) > len(positional):
            args = args[: len(positional)]
        return fn(*args, **kwargs)

    def _history_task_kwargs(self) -> dict[str, Any]:
        if self.task:
            return {"task_id": self.task}
        return {}

    @staticmethod
    def _normalize_history_list(raw: Any) -> list[Any]:
        if raw is None:
            return []
        if isinstance(raw, Mapping):
            for key in ("windows", "items", "results", "history"):
                value = raw.get(key)
                if isinstance(value, (list, tuple)):
                    return list(value)
            return []
        if isinstance(raw, (list, tuple)):
            return list(raw)
        try:
            return list(raw)
        except TypeError:
            return []

    @staticmethod
    def _window_id(item: Any) -> str:
        if item is None:
            return ""
        if isinstance(item, str):
            return item
        if isinstance(item, Mapping):
            for key in ("window_id", "id", "key", "name"):
                value = item.get(key)
                if value is not None and str(value).strip():
                    return str(value)
            return ""
        for name in ("window_id", "id", "key", "name"):
            value = getattr(item, name, None)
            if value is not None and str(value).strip():
                return str(value)
        return ""

    @staticmethod
    def _window_title(item: Any) -> str:
        if item is None:
            return ""
        if isinstance(item, str):
            return item
        if isinstance(item, Mapping):
            for key in ("title", "summary", "name", "label", "preview", "id", "window_id"):
                value = item.get(key)
                if value is not None and str(value).strip():
                    return str(value)
            return ""
        for name in ("title", "summary", "name", "label", "preview", "id", "window_id"):
            value = getattr(item, name, None)
            if value is not None and str(value).strip():
                return str(value)
        return ""

    def load_history_windows(self) -> list[Any]:
        funcs, err = self._history_functions()
        if err:
            self.history_windows = []
            self.history_message = err
            return []
        fn = funcs.get("list")
        if fn is None:
            self.history_windows = []
            self.history_message = "History unavailable: list windows not supported"
            return []
        try:
            raw = self._invoke_history(
                fn, self.workspace, **self._history_task_kwargs()
            )
            windows = self._normalize_history_list(raw)
        except Exception as exc:
            self.history_windows = []
            self.history_message = f"History unavailable: {type(exc).__name__}"
            return []
        self.history_windows = windows
        self.history_selected = 0
        self.history_message = f"{len(windows)} history windows"
        return windows

    def search_history(self, query: str) -> list[Any]:
        query_text = _text(query).strip()
        self.history_query = query_text
        self.history_selected = 0
        if not query_text:
            self.history_results = []
            self.history_message = "Search query is empty"
            return []
        funcs, err = self._history_functions()
        if err:
            self.history_results = []
            self.history_message = err
            return []
        fn = funcs.get("search")
        if fn is None:
            self.history_results = []
            self.history_message = "History search unavailable"
            return []
        try:
            raw = self._invoke_history(
                fn, self.workspace, query_text, **self._history_task_kwargs()
            )
            results = self._normalize_history_list(raw)
        except Exception as exc:
            self.history_results = []
            self.history_message = f"History search failed: {type(exc).__name__}"
            return []
        self.history_results = results
        self.history_message = f"{len(results)} matches for {query_text}"
        return results

    def read_history_window(
        self, window_id: str, item: Any = None, offset: int = 0
    ) -> str:
        wid = _text(window_id).strip()
        if not wid:
            self.history_message = "No history window selected"
            return ""
        funcs, err = self._history_functions()
        if err:
            self.history_message = err
            return ""
        fn = funcs.get("read")
        if fn is None:
            self.history_message = "History read unavailable"
            return ""
        start = max(0, _int(offset, 0))
        try:
            raw = self._invoke_history(
                fn,
                self.workspace,
                wid,
                item=item,
                offset=start,
                **self._history_task_kwargs(),
            )
        except Exception as exc:
            self.history_message = f"History read failed: {type(exc).__name__}"
            return ""
        content = ""
        total_lines: Optional[int] = None
        has_more: Optional[bool] = None
        actual_offset = start
        starts_at = 0
        if isinstance(raw, str):
            content = raw
        elif isinstance(raw, Mapping):
            value = _first(raw, "content", "text", "body", default="")
            if isinstance(value, (list, tuple)):
                content = "\n".join(str(part) for part in value)
            else:
                content = _text(value)
            if not content:
                lines = raw.get("lines")
                if isinstance(lines, (list, tuple)):
                    content = "\n".join(str(part) for part in lines)
            total_raw = _first(raw, "total_lines", "total", default=None)
            if total_raw is not None:
                total_lines = _int(total_raw, 0)
            if "has_more" in raw:
                has_more = bool(raw.get("has_more"))
            if "offset" in raw:
                actual_offset = max(0, _int(raw.get("offset"), start))
                starts_at = actual_offset
        elif raw is not None:
            value = getattr(raw, "content", None)
            if isinstance(value, (list, tuple)):
                content = "\n".join(str(part) for part in value)
            elif value is not None:
                content = _text(value)
            else:
                content = _text(raw)
            total_raw = getattr(raw, "total_lines", None)
            if total_raw is not None:
                total_lines = _int(total_raw, 0)
            has_more_raw = getattr(raw, "has_more", None)
            if has_more_raw is not None:
                has_more = bool(has_more_raw)
            offset_raw = getattr(raw, "offset", None)
            if offset_raw is not None:
                actual_offset = max(0, _int(offset_raw, start))
                starts_at = actual_offset
        self.read_window_id = wid
        self.read_item = item
        self.read_offset = actual_offset
        self.read_content = content
        self.read_total_lines = total_lines
        self.read_has_more = has_more
        self.read_content_starts_at = starts_at
        self.history_selected = 0
        self.selected_pane = "history"
        self.history_message = f"Reading {wid} from line {actual_offset}"
        return content

    def _read_max_offset(self) -> int:
        if self.read_total_lines is not None and self.read_total_lines > 0:
            return max(0, self.read_total_lines - 1)
        lines = self.read_content.split("\n") if self.read_content else []
        return max(0, len(lines) - 1)

    def scroll_read(self, delta: int) -> None:
        if not self.read_window_id and not self.read_content:
            return
        self.read_offset = max(
            0, min(self._read_max_offset(), self.read_offset + _int(delta, 0))
        )

    # -- inbox / steering / pause -----------------------------------------

    def _bootstrap_inbox_count(self) -> None:
        inbox_dir = getattr(self.inbox, "inbox_dir", None)
        if inbox_dir is not None:
            try:
                if not os.path.isdir(inbox_dir):
                    return
            except OSError:
                return
        try:
            items = self.inbox.list_items()
        except Exception:
            return
        if isinstance(items, list):
            self._inbox_items = items
            self.open_inbox_count = sum(
                1
                for item in items
                if _text(_get(item, "status", "")) == "open"
            )

    def inbox_items(self) -> list[Any]:
        try:
            items = self.inbox.list_items()
        except Exception as exc:
            self.status_message = f"Inbox unavailable: {type(exc).__name__}"
            return []
        if not isinstance(items, list):
            try:
                items = list(items)
            except TypeError:
                items = []
        self._inbox_items = items
        self.open_inbox_count = sum(
            1 for item in items if _text(_get(item, "status", "")) == "open"
        )
        return items

    def _refresh_inbox_after_event(self) -> None:
        previous = self.open_inbox_count
        try:
            items = self.inbox.list_items()
        except Exception:
            self.open_inbox_count = previous + 1
            return
        if not isinstance(items, list):
            try:
                items = list(items)
            except TypeError:
                items = []
        self._inbox_items = items
        computed = sum(
            1 for item in items if _text(_get(item, "status", "")) == "open"
        )
        if not items:
            # Synthetic park/inbox events without a persisted file still count.
            self.open_inbox_count = max(1, previous + 1)
        else:
            self.open_inbox_count = computed

    def steer(self, text: str, case_id: str = "", task_id: str = "") -> Any:
        raw = _text(text).strip()
        if not raw:
            self.status_message = "Steering text is required"
            return None
        try:
            message = self.inbox.add_steering(
                raw,
                case_id=_text(case_id).strip(),
                task_id=_text(task_id).strip(),
                source="tui",
            )
        except Exception as exc:
            self.status_message = f"Steering failed: {type(exc).__name__}"
            return None
        message_id = _text(_get(message, "id", ""))
        self.ingest(
            TuiEvent(
                kind="steering",
                timestamp=_utc_iso(),
                task=_text(task_id) or self.task,
                message=raw,
                status="queued",
                action=message_id,
            )
        )
        self.status_message = "Steering queued"
        return message

    def set_paused(self, paused: bool) -> bool:
        target = bool(paused)
        previous = bool(self.paused)
        callback = self.pause_callback
        if callable(callback):
            try:
                callback(target)
            except Exception as exc:
                self.paused = previous
                self.status_message = f"Pause callback failed: {type(exc).__name__}"
                return self.paused
        self.paused = target
        return self.paused

    def toggle_pause(self) -> bool:
        return self.set_paused(not self.paused)

    def resume(self) -> bool:
        if not self.paused:
            self.status_message = "Hunt already running"
            return False
        self.status_message = ""
        self.set_paused(False)
        if not self.status_message:
            self.status_message = "Hunt resumed"
        return self.paused

    def request_quit(self) -> None:
        self.quit_requested = True

    # -- ingestion ---------------------------------------------------------

    def _apply_event(self, ev: TuiEvent) -> None:
        kind = ev.kind
        if ev.task:
            self.task = ev.task
        if ev.branch:
            self.branch = ev.branch
        if ev.goal:
            self.goal = ev.goal
        if ev.iteration is not None:
            self.iteration = max(0, ev.iteration)
        if ev.max_iterations is not None:
            self.max_iterations = max(0, ev.max_iterations)
        if ev.budget_tier:
            self.budget_tier = ev.budget_tier
        if ev.cost_usd is not None:
            self.cost_usd = max(0.0, ev.cost_usd)
        if ev.tokens is not None:
            self.tokens = max(0, ev.tokens)
        if ev.findings_count is not None:
            self.findings_count = max(0, ev.findings_count)
        if ev.turn > 0:
            self.turn = ev.turn

        if kind in ("state", "snapshot", "goal_state"):
            if ev.status:
                self.status = ev.status
            return
        if kind == "turn_start":
            if ev.turn <= 0:
                self.turn += 1
            self.current_tool = ""
            self.status = ev.status or "running"
            return
        if kind == "tool_call":
            self.current_tool = ev.tool or "tool"
            self.status = ev.status or "running"
            return
        if kind == "tool_result":
            if ev.tool:
                self.current_tool = ev.tool
            if ev.status:
                self.status = ev.status
            elif self.status in ("", "idle"):
                self.status = "running"
            return
        if kind == "blocked":
            self.status = ev.status or "blocked"
            return
        if kind in ("watchdog", "warning"):
            action = (ev.action or ev.status or "").strip().lower()
            if kind == "watchdog" and action in ("kill_branch", "abort"):
                self.watchdog_kills += 1
                self.status = "killed"
            else:
                self.watchdog_warnings += 1
                if ev.status and ev.status.lower() not in (
                    "warn",
                    "warning",
                    "kill_branch",
                    "abort",
                ):
                    self.status = ev.status
                elif action == "pivot":
                    self.status = "running"
                elif self.status in ("", "idle"):
                    self.status = "warning"
            return
        if kind == "pivot":
            self.current_tool = ""
            self.status = ev.status or "running"
            return
        if kind in ("park", "inbox", "parked"):
            self._refresh_inbox_after_event()
            if ev.status and not self.status:
                self.status = ev.status
            return
        if kind == "steering":
            if ev.message:
                self.recent_steering.append(ev.message)
                if len(self.recent_steering) > MAX_STEERING_RECENT:
                    del self.recent_steering[: len(self.recent_steering) - MAX_STEERING_RECENT]
            return
        if kind in ("complete", "completed", "done"):
            self.current_tool = ""
            self.status = ev.status or "completed"
            return
        if kind in ("error", "failed"):
            self.current_tool = ""
            self.status = ev.status or "error"
            return
        if kind in ("final", "settled", "settlement"):
            self.current_tool = ""
            self.status = ev.status or "final"
            return
        if kind in ("context", "compaction", "compact"):
            if ev.message:
                self.last_compaction = ev.message
            return
        if kind in ("finding", "findings"):
            if ev.findings_count is None:
                self.findings_count += 1
            if not self.status or self.status == "idle":
                self.status = "running"
            return
        if ev.status:
            self.status = ev.status
        if kind in ("budget_tier", "usage", "cost"):
            if not self.status or self.status == "idle":
                self.status = "running"

    # -- event filtering / tail / error navigation / diagnostics ----------

    @staticmethod
    def _event_is_error(ev: TuiEvent) -> bool:
        kind = (ev.kind or "").strip().lower()
        status = (ev.status or "").strip().lower()
        action = (ev.action or "").strip().lower()
        if kind in _ERROR_KINDS:
            return True
        if status in _ERROR_STATUSES:
            return True
        if kind == "watchdog" and (
            action in _ERROR_WATCHDOG_ACTIONS
            or status in _ERROR_WATCHDOG_ACTIONS
        ):
            return True
        return False

    def _event_filter_active(self) -> bool:
        return bool(self.event_filter_kind or self.event_filter_text)

    def event_matches_filter(self, event_or_dict: Any) -> bool:
        ev = normalize_event(event_or_dict)
        if not self._event_filter_active():
            return True
        kind_filter = self.event_filter_kind.strip().lower()
        if kind_filter:
            allowed = _FILTER_KIND_ALIASES.get(
                kind_filter, frozenset({kind_filter})
            )
            if ev.kind.strip().lower() not in allowed:
                return False
        text_filter = self.event_filter_text.strip().lower()
        if text_filter:
            fields = [
                ev.kind,
                ev.task,
                ev.branch,
                ev.tool,
                ev.message,
                ev.status,
                ev.action,
                str(ev.turn),
                f"turn={ev.turn}",
            ]
            haystack = " ".join(fields).lower()
            if text_filter not in haystack:
                return False
        return True

    def filtered_events(self) -> list[TuiEvent]:
        if not self._event_filter_active():
            return list(self.events)
        return [ev for ev in self.events if self.event_matches_filter(ev)]

    def _visible_event_count(self) -> int:
        if not self._event_filter_active():
            return len(self.events)
        return len(self.filtered_events())

    def _parse_filter_expression(self, expression: str) -> tuple[str, str]:
        raw = _text(expression).strip()
        if not raw or raw.lower() in (
            "clear",
            "none",
            "off",
            "reset",
            "-",
            "*",
        ):
            return "", ""
        kind = ""
        text_bits: list[str] = []
        for token in raw.split():
            low = token.lower()
            if low.startswith("kind="):
                kind = token.split("=", 1)[1].strip().lower()
            elif low.startswith("kind:"):
                kind = token.split(":", 1)[1].strip().lower()
            else:
                text_bits.append(token)
        return kind, " ".join(text_bits).strip()

    def set_event_filter(self, kind: str = "", text: str = "") -> None:
        self.event_filter_kind = _text(kind).strip().lower()
        self.event_filter_text = _text(text).strip()
        if self.follow_tail:
            self.scroll_offset = 0
        else:
            self._clamp_scroll()

    def clear_event_filter(self) -> None:
        self.set_event_filter("", "")

    def apply_filter_expression(self, expression: str) -> dict[str, Any]:
        kind, text = self._parse_filter_expression(expression)
        self.set_event_filter(kind, text)
        self.selected_pane = "events"
        active = self._event_filter_active()
        matching = len(self.filtered_events())
        total = len(self.events)
        if not active:
            self.status_message = "Event filter cleared"
        elif matching == 0:
            self.status_message = "No events match filter"
        else:
            self.status_message = f"Filter active: {matching}/{total} events"
        return {
            "action": "filter",
            "kind": self.display_text(self.event_filter_kind),
            "text": self.display_text(self.event_filter_text),
            "active": active,
            "count": matching,
            "total": total,
            "message": self.display_text(self.status_message),
        }

    def _filter_indicator(self) -> str:
        bits: list[str] = []
        if self.event_filter_kind:
            bits.append(f"kind:{self.event_filter_kind}")
        if self.event_filter_text:
            bits.append(f"text:{self.event_filter_text}")
        return ",".join(bits) or "none"

    def set_follow_tail(self, follow: bool) -> bool:
        self.follow_tail = bool(follow)
        if self.follow_tail:
            self.scroll_offset = 0
        else:
            self._clamp_scroll()
        return self.follow_tail

    def toggle_follow_tail(self) -> bool:
        return self.set_follow_tail(not self.follow_tail)

    def error_indices(self) -> list[int]:
        return [
            idx
            for idx, ev in enumerate(self.filtered_events())
            if self._event_is_error(ev)
        ]

    def jump_to_error(self, direction: str = "next") -> dict[str, Any]:
        events = self.filtered_events()
        indices = [
            idx for idx, ev in enumerate(events) if self._event_is_error(ev)
        ]
        if not indices:
            self.status_message = "No error events"
            return {"action": "error", "message": "No error events"}
        anchor = max(0, min(len(events) - 1, len(events) - 1 - self.scroll_offset))
        direction = "prev" if _text(direction).strip().lower() in (
            "prev",
            "previous",
            "older",
            "back",
            "p",
        ) else "next"
        error_set = set(indices)
        if direction == "prev":
            if anchor in error_set:
                candidates = [idx for idx in indices if idx < anchor]
                target = candidates[-1] if candidates else indices[-1]
            else:
                candidates = [idx for idx in indices if idx <= anchor]
                if candidates:
                    target = candidates[-1]
                elif anchor < indices[0]:
                    target = indices[0]
                else:
                    target = indices[-1]
        else:
            if anchor in error_set:
                candidates = [idx for idx in indices if idx > anchor]
                target = candidates[0] if candidates else indices[0]
            else:
                candidates = [idx for idx in indices if idx >= anchor]
                if candidates:
                    target = candidates[0]
                elif anchor > indices[-1]:
                    target = indices[-1]
                else:
                    target = indices[0]
        offset = max(0, len(events) - 1 - target)
        self.scroll_offset = offset
        self.follow_tail = offset == 0
        self.selected_pane = "events"
        ev = events[target]
        ordinal = indices.index(target) + 1
        self.status_message = f"Error {ordinal}/{len(indices)}: {ev.kind}"
        return {
            "action": "jump",
            "index": target,
            "count": len(indices),
            "offset": offset,
            "kind": self.display_text(ev.kind),
            "status": self.display_text(ev.status),
            "direction": direction,
        }

    def diagnostics(self) -> dict[str, Any]:
        filtered = self.filtered_events()
        errors = sum(1 for ev in filtered if self._event_is_error(ev))
        funcs, err = self._history_functions()
        history_available = bool(funcs) and not err
        history_detail = (
            err
            or self.history_message
            or ("available" if history_available else "unavailable")
        )
        return {
            "workspace": self.display_text(str(self.workspace)),
            "events_total": len(self.events),
            "events_filtered": len(filtered),
            "errors": errors,
            "filter_kind": self.display_text(self.event_filter_kind),
            "filter_text": self.display_text(self.event_filter_text),
            "filter_active": self._event_filter_active(),
            "follow_tail": bool(self.follow_tail),
            "scroll_offset": self.scroll_offset,
            "livestream": bool(self._livestream),
            "history_available": history_available,
            "history_message": self.display_text(history_detail),
            "history_windows": len(self.history_windows),
            "inbox_open": self.open_inbox_count,
            "last_compaction": self.display_text(self.last_compaction),
            "task": self.display_text(self.task),
            "branch": self.display_text(self.branch),
            "status": self.display_text(self.status),
            "watchdog_warnings": self.watchdog_warnings,
            "watchdog_kills": self.watchdog_kills,
            "status_message": self.display_text(self.status_message),
            "pane": self.selected_pane,
        }

    def diagnostics_lines(self, width: int) -> list[str]:
        data = self.diagnostics()
        raw_lines = [
            "Diagnostics:",
            f"  workspace={data['workspace']}",
            (
                f"  events total={data['events_total']} "
                f"filtered={data['events_filtered']} errors={data['errors']}"
            ),
            (
                f"  filter active={str(data['filter_active']).lower()} "
                f"kind={data['filter_kind'] or '-'} "
                f"text={data['filter_text'] or '-'}"
            ),
            (
                f"  tail={'on' if data['follow_tail'] else 'off'} "
                f"scroll={data['scroll_offset']}"
            ),
            f"  livestream={'ON' if data['livestream'] else 'off'}",
            (
                f"  history available={str(data['history_available']).lower()} "
                f"windows={data['history_windows']} "
                f"msg={data['history_message'] or '-'}"
            ),
            f"  inbox open={data['inbox_open']}",
            (
                f"  task={data['task'] or '-'} branch={data['branch'] or '-'} "
                f"status={data['status'] or '-'}"
            ),
            (
                f"  watchdog warnings={data['watchdog_warnings']} "
                f"kills={data['watchdog_kills']}"
            ),
            f"  compaction={data['last_compaction'] or '-'}",
        ]
        if data["status_message"]:
            raw_lines.append(f"  notice={data['status_message']}")
        return [self._line(raw, width) for raw in raw_lines]

    def _diagnostics_action(self) -> dict[str, Any]:
        self.status_message = (
            "Diagnostics visible" if self.diagnostics_visible else "Diagnostics hidden"
        )
        return {
            "action": "diagnostics",
            "visible": bool(self.diagnostics_visible),
            "diagnostics": self.diagnostics(),
        }

    def toggle_diagnostics(self) -> dict[str, Any]:
        self.diagnostics_visible = not self.diagnostics_visible
        return self._diagnostics_action()

    # -- read-only operator commands: status/findings/scope/resume ---------

    def status_snapshot(self) -> dict[str, Any]:
        return {
            "status": self.display_text(self.status or "idle"),
            "paused": bool(self.paused),
            "iteration": self.iteration,
            "max_iterations": self.max_iterations,
            "turn": self.turn,
            "findings": self.findings_count,
            "inbox": self.open_inbox_count,
            "redaction_active": bool(self.redaction_active),
            "follow_tail": bool(self.follow_tail),
        }

    def load_findings(self, query: str = "") -> dict[str, Any]:
        raw_items: Any = []
        try:
            from bounty_hunter.autonomy import hunt_runtime

            raw_items = hunt_runtime.scan_durable_findings(self.workspace)
        except Exception:
            raw_items = []
        if not isinstance(raw_items, (list, tuple)):
            try:
                raw_items = list(raw_items)
            except Exception:
                raw_items = []

        all_items: list[dict[str, Any]] = []
        for raw in raw_items:
            if not isinstance(raw, Mapping):
                continue
            finding_id = self.display_text(
                _text(_first(raw, "id", "finding_id", default=""))
            )[:120]
            item: dict[str, Any] = {
                "id": finding_id,
                "finding_id": finding_id,
                "case_id": self.display_text(_text(raw.get("case_id", "")))[:120],
                "title": self.display_text(_text(raw.get("title", "")))[:300],
                "severity": self.display_text(_text(raw.get("severity", "")))[:40],
                "asset": self.display_text(_text(raw.get("asset", "")))[:500],
                "report_ready": bool(raw.get("report_ready", False)),
                "durable": bool(raw.get("durable", True)),
            }
            relative_json = _text(raw.get("finding_json", ""))
            if relative_json and not Path(relative_json).is_absolute():
                if ".." not in Path(relative_json).parts:
                    item["finding_json"] = self.display_text(relative_json)[:300]
            all_items.append(item)

        needle = _text(query).strip().lower()
        filtered: list[dict[str, Any]] = []
        for item in all_items:
            if needle:
                haystack = " ".join(
                    _text(item.get(field, ""))
                    for field in ("id", "finding_id", "title", "case_id", "severity", "asset")
                ).lower()
                if needle not in haystack:
                    continue
            filtered.append(item)
            if len(filtered) >= MAX_FINDINGS_ITEMS:
                break

        self.findings_query = self.display_text(_text(query).strip())
        self.findings_total = len(all_items)
        self.findings_items = filtered
        self.selected_pane = "findings"
        if needle:
            message = (
                f"findings match={len(filtered)} total={len(all_items)} "
                f"query={self.findings_query}"
            )
        else:
            message = f"findings loaded={len(filtered)} total={len(all_items)}"
        self.status_message = self.display_text(message)
        return {
            "action": "findings",
            "count": len(filtered),
            "total": len(all_items),
            "message": self.status_message,
        }

    def _safe_scope_text(self, value: Any, limit: int) -> str:
        text = self.display_text(_text(value).replace("\x00", "").strip())
        if len(text) > limit:
            text = text[:limit] + "..."
        return text

    def _discover_scope_candidate(self) -> tuple[Optional[Path], str]:
        root = self.workspace
        candidates: list[Path] = []
        cases_dir = root / "cases"
        cases_info = _lstat(cases_dir)
        if cases_info is not None:
            if stat.S_ISLNK(cases_info.st_mode) or not stat.S_ISDIR(cases_info.st_mode):
                return None, "cases directory must be a real directory"
            try:
                with os.scandir(cases_dir) as entries:
                    names = sorted(entry.name for entry in entries)
            except OSError:
                return None, "unable to inspect cases directory"
            for name in names:
                entry = cases_dir / name
                entry_info = _lstat(entry)
                if entry_info is None:
                    continue
                if stat.S_ISLNK(entry_info.st_mode):
                    return None, "refusing symlink case directory"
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
            return None, "no scope file found"
        if len(candidates) > 1:
            return None, f"ambiguous scope files found ({len(candidates)})"
        return candidates[0], ""

    def _scope_relative_path(self, path: Path) -> str:
        try:
            return path.relative_to(self.workspace).as_posix()
        except ValueError:
            return path.name

    def _scope_unavailable(self, error: str, path: str = "") -> dict[str, Any]:
        return {
            "available": False,
            "path": self.display_text(path),
            "program_name": "",
            "platform": "",
            "program_key": "",
            "status": "",
            "allow_active_testing": False,
            "verified_at": "",
            "expires_at": "",
            "cash_paying": False,
            "cash_bounty_verified": False,
            "in_scope_count": 0,
            "eligible_http_assets_count": 0,
            "error": self.display_text(error),
        }

    @staticmethod
    def _scope_payload_error(payload: Mapping[str, Any]) -> str:
        """Return a reason when a scope JSON object is unusable/malformed."""
        if not isinstance(payload, Mapping):
            return "scope file must be a JSON object"
        for key in (
            "program_name",
            "platform",
            "program_key",
            "status",
            "verified_at",
            "expires_at",
            "ends_at",
        ):
            value = payload.get(key)
            if value is not None and not isinstance(value, str):
                return f"scope field {key!r} must be a string"
        identifier = any(
            isinstance(payload.get(key), str) and payload[key].strip()
            for key in ("program_name", "program_key")
        )
        if not identifier:
            return "scope file is missing a valid program identifier"
        for key in ("allow_active_testing", "cash_paying", "cash_bounty_verified"):
            if key in payload and not isinstance(payload[key], bool):
                return f"scope field {key!r} must be a boolean"
        in_scope = payload.get("in_scope")
        if in_scope is not None and (
            not isinstance(in_scope, list)
            or not all(isinstance(entry, str) for entry in in_scope)
        ):
            return "scope field 'in_scope' must be a list of strings"
        assets = payload.get("eligible_http_assets")
        if assets is not None and (
            not isinstance(assets, list)
            or not all(isinstance(entry, Mapping) for entry in assets)
        ):
            return "scope field 'eligible_http_assets' must be a list of objects"
        return ""

    def _build_scope_summary(self) -> dict[str, Any]:
        path, error = self._discover_scope_candidate()
        if path is None:
            return self._scope_unavailable(error)
        relative = self._scope_relative_path(path)
        info = _lstat(path)
        if info is None:
            return self._scope_unavailable("scope file not found", relative)
        if stat.S_ISLNK(info.st_mode):
            return self._scope_unavailable("refusing symlink scope file", relative)
        if not stat.S_ISREG(info.st_mode):
            return self._scope_unavailable("scope file must be a regular file", relative)
        if info.st_size > MAX_SCOPE_SUMMARY_BYTES:
            return self._scope_unavailable("scope file too large", relative)
        payload = _read_json_nofollow(path, max_bytes=MAX_SCOPE_SUMMARY_BYTES)
        if payload is None:
            return self._scope_unavailable("scope file is not valid JSON", relative)
        malformed = self._scope_payload_error(payload)
        if malformed:
            return self._scope_unavailable(f"malformed scope file: {malformed}", relative)

        platform = self._safe_scope_text(payload.get("platform"), 80)
        scope_guard_module: Any = None
        try:
            from bounty_hunter.security import scope_guard as scope_guard_module
        except Exception:
            scope_guard_module = None
        if not platform and scope_guard_module is not None:
            try:
                platform = self._safe_scope_text(
                    scope_guard_module.infer_platform(payload), 80
                )
            except Exception:
                platform = ""
        program_key = self._safe_scope_text(payload.get("program_key"), 200)
        if not program_key and scope_guard_module is not None:
            try:
                program_key = self._safe_scope_text(
                    scope_guard_module.program_key(payload), 200
                )
            except Exception:
                program_key = ""

        in_scope = payload.get("in_scope")
        eligible_assets = payload.get("eligible_http_assets")
        expires_at = payload.get("expires_at")
        if expires_at is None:
            expires_at = payload.get("ends_at")
        summary: dict[str, Any] = {
            "available": True,
            "path": relative,
            "program_name": self._safe_scope_text(payload.get("program_name"), 160),
            "platform": platform,
            "program_key": program_key,
            "status": self._safe_scope_text(payload.get("status"), 80),
            "allow_active_testing": payload.get("allow_active_testing") is True,
            "verified_at": self._safe_scope_text(payload.get("verified_at"), 80),
            "expires_at": self._safe_scope_text(expires_at, 80),
            "cash_paying": payload.get("cash_paying") is True,
            "cash_bounty_verified": payload.get("cash_bounty_verified") is True,
            "in_scope_count": len(in_scope) if isinstance(in_scope, list) else 0,
            "eligible_http_assets_count": (
                len(eligible_assets) if isinstance(eligible_assets, list) else 0
            ),
            "error": "",
        }
        for key in (
            "path",
            "program_name",
            "platform",
            "program_key",
            "status",
            "verified_at",
            "expires_at",
        ):
            summary[key] = self.display_text(summary[key])
        return summary

    def load_scope_summary(self) -> dict[str, Any]:
        summary = self._build_scope_summary()
        self.scope_summary = summary
        self.selected_pane = "scope"
        if summary.get("available"):
            program = summary.get("program_name") or summary.get("program_key") or "-"
            message = f"scope available program={program} status={summary.get('status') or '-'}"
        else:
            message = f"scope unavailable: {summary.get('error') or 'unknown error'}"
        self.status_message = self.display_text(message)
        return {
            "action": "scope",
            "available": bool(summary.get("available")),
            "message": self.status_message,
        }

    def _clamp_scroll(self) -> None:
        maximum = max(0, self._visible_event_count() - 1)
        self.scroll_offset = max(0, min(maximum, self.scroll_offset))

    def ingest(self, event_or_dict: Any) -> TuiEvent:
        ev = normalize_event(event_or_dict)
        self.events.append(ev)
        if len(self.events) > self.max_events:
            del self.events[: len(self.events) - self.max_events]
        self._apply_event(ev)
        if self.follow_tail:
            self.scroll_offset = 0
        else:
            self._clamp_scroll()
        return ev

    # -- key handling / navigation ----------------------------------------

    @staticmethod
    def _key_name(key: Any) -> str:
        raw = "" if key is None else str(key)
        arrow_map = {
            "\x1b[A": "up",
            "\x1b[B": "down",
            "\x1b[5~": "pgup",
            "\x1b[6~": "pgdn",
            "\x1b[C": "right",
            "\x1b[D": "left",
        }
        if raw in arrow_map:
            return arrow_map[raw]
        if raw in ("\n", "\r"):
            return "enter"
        if raw == "\x1b":
            return "esc"
        if raw == "\t":
            return "tab"
        if raw in ("\x7f", "\b"):
            return "backspace"
        if len(raw) == 1:
            return raw
        lowered = raw.strip().lower()
        aliases = {
            "enter": "enter",
            "return": "enter",
            "esc": "esc",
            "escape": "esc",
            "tab": "tab",
            "up": "up",
            "down": "down",
            "pgup": "pgup",
            "pageup": "pgup",
            "pgdn": "pgdn",
            "pagedown": "pgdn",
            "backspace": "backspace",
            "space": " ",
            "ctrl-c": "ctrl-c",
        }
        return aliases.get(lowered, raw)

    def _append_input(self, text: str) -> None:
        if not text:
            return
        self.command_buffer = (self.command_buffer + text)[:4000]

    def _scroll_events(self, delta: int) -> None:
        maximum = max(0, self._visible_event_count() - 1)
        new_offset = max(0, min(maximum, self.scroll_offset + delta))
        self.scroll_offset = new_offset
        if new_offset == 0 and delta < 0:
            self.follow_tail = True
        elif new_offset > 0:
            self.follow_tail = False
        elif delta > 0:
            self.follow_tail = False

    def _history_read_active(self) -> bool:
        return self.selected_pane == "history" and bool(
            self.read_window_id or self.read_content
        )

    def _scroll_down(self) -> None:
        if self._history_read_active():
            self.scroll_read(1)
        else:
            self._scroll_events(-1)

    def _scroll_up(self) -> None:
        if self._history_read_active():
            self.scroll_read(-1)
        else:
            self._scroll_events(1)

    def _page_down(self) -> None:
        if self._history_read_active():
            self.scroll_read(READ_PAGE_LINES)
        else:
            self._scroll_events(-READ_PAGE_LINES)

    def _page_up(self) -> None:
        if self._history_read_active():
            self.scroll_read(-READ_PAGE_LINES)
        else:
            self._scroll_events(READ_PAGE_LINES)

    def _read_selected_history(self) -> dict[str, Any]:
        items = self.history_results or self.history_windows
        if not items and not self.history_windows:
            self.load_history_windows()
            items = self.history_results or self.history_windows
        if not items:
            self.selected_pane = "history"
            message = self.history_message or "No history window selected"
            self.status_message = message
            return {"action": "error", "message": message}
        idx = max(0, min(self.history_selected, len(items) - 1))
        entry = items[idx]
        wid = self._window_id(entry) or self.read_window_id
        if not wid:
            self.selected_pane = "history"
            self.status_message = "No history window selected"
            return {"action": "error", "message": self.status_message}
        offset = self.read_offset if wid == self.read_window_id else 0
        self.selected_pane = "history"
        content = self.read_history_window(wid, item=entry, offset=offset)
        return {
            "action": "read",
            "window_id": wid,
            "offset": self.read_offset,
            "chars": len(content),
            "message": self.history_message,
        }

    def _submit_input(self) -> dict[str, Any]:
        mode = self.input_mode
        text = self.command_buffer
        self.input_mode = ""
        self.command_buffer = ""
        if mode == "steer":
            message = self.steer(
                text, case_id=self.case_id, task_id=self.task
            )
            if message is None:
                return {"action": "error", "message": self.status_message}
            return {
                "action": "steer",
                "id": _text(_get(message, "id", "")),
                "text": text.strip(),
            }
        if mode == "search":
            results = self.search_history(text)
            if not self.history_query:
                return {"action": "error", "message": self.history_message}
            return {
                "action": "search",
                "query": self.history_query,
                "count": len(results),
                "message": self.history_message,
            }
        if mode == "filter":
            return self.apply_filter_expression(text)
        if mode == "command":
            return self._run_command(text)
        return {"action": "cancel"}

    def _run_command(self, text: str) -> dict[str, Any]:
        raw = _text(text).strip()
        if not raw:
            self.status_message = "Empty command"
            return {"action": "error", "message": self.status_message}
        name, _, arg = raw.partition(" ")
        name = name.lower()
        arg = arg.strip()
        if name == "steer":
            message = self.steer(arg, case_id=self.case_id, task_id=self.task)
            if message is None:
                return {"action": "error", "message": self.status_message}
            return {
                "action": "steer",
                "id": _text(_get(message, "id", "")),
                "text": arg,
            }
        if name == "search":
            results = self.search_history(arg)
            self.selected_pane = "history"
            return {
                "action": "search",
                "query": arg,
                "count": len(results),
                "message": self.history_message,
            }
        if name == "read":
            if not arg:
                self.status_message = "Usage: read <window_id> [offset]"
                return {"action": "error", "message": self.status_message}
            parts = arg.split()
            wid = parts[0]
            offset = 0
            if len(parts) > 1:
                offset = _int(parts[1], 0)
            self.selected_pane = "history"
            content = self.read_history_window(wid, offset=offset)
            return {
                "action": "read",
                "window_id": wid,
                "offset": self.read_offset,
                "chars": len(content),
                "message": self.history_message,
            }
        if name == "history":
            self.selected_pane = "history"
            windows = self.load_history_windows()
            return {
                "action": "history",
                "count": len(windows),
                "message": self.history_message,
            }
        if name == "inbox":
            self.selected_pane = "inbox"
            items = self.inbox_items()
            return {
                "action": "inbox",
                "count": self.open_inbox_count,
                "items": len(items),
            }
        if name == "pause":
            paused = self.toggle_pause()
            return {"action": "pause", "paused": paused}
        if name in ("resume", "unpause"):
            was_paused = bool(self.paused)
            paused = self.resume()
            changed = was_paused and not paused
            action: dict[str, Any] = {
                "action": "resume",
                "paused": paused,
                "changed": changed,
            }
            if was_paused and paused:
                action["error"] = self.display_text(
                    self.status_message or "Hunt resume failed"
                )
            return action
        if name == "status":
            self.selected_pane = "status"
            self.status_message = "Status snapshot ready"
            payload = self.status_snapshot()
            return {"action": "status", **payload}
        if name == "findings":
            return self.load_findings(arg)
        if name == "scope":
            return self.load_scope_summary()
        if name == "livestream":
            self.enable_livestream()
            return {"action": "livestream", "active": True}
        if name == "filter":
            return self.apply_filter_expression(arg)
        if name == "tail":
            mode = arg.lower()
            if mode in ("on", "true", "1", "enable", "enabled"):
                follow = self.set_follow_tail(True)
            elif mode in ("off", "false", "0", "disable", "disabled"):
                follow = self.set_follow_tail(False)
            elif mode in ("", "toggle"):
                follow = self.toggle_follow_tail()
            else:
                self.status_message = "Usage: tail [on|off|toggle]"
                return {"action": "error", "message": self.status_message}
            return {"action": "tail", "follow": follow}
        if name in (
            "errors",
            "error",
            "next-error",
            "prev-error",
            "next_error",
            "prev_error",
        ):
            if name in ("prev-error", "prev_error"):
                direction = "prev"
            elif name in ("next-error", "next_error"):
                direction = "next"
            else:
                direction = (
                    "prev"
                    if arg.lower() in ("prev", "previous", "older", "back", "p")
                    else "next"
                )
            return self.jump_to_error(direction)
        if name == "diagnostics":
            mode = arg.lower()
            if mode in ("on", "true", "1", "show", "enable", "enabled"):
                self.diagnostics_visible = True
                return self._diagnostics_action()
            if mode in ("off", "false", "0", "hide", "disable", "disabled"):
                self.diagnostics_visible = False
                return self._diagnostics_action()
            return self.toggle_diagnostics()
        if name == "help":
            self.selected_pane = "help"
            return {"action": "help"}
        if name in ("quit", "q", "exit"):
            self.request_quit()
            return {"action": "quit"}
        self.status_message = f"Unknown command: {name}"
        return {"action": "error", "message": self.status_message}

    def handle_key(self, key: Any, buffer: str = "") -> Optional[dict[str, Any]]:
        """Handle one key (or named key). Deterministic; no side effects on UI."""
        raw_key = "" if key is None else str(key)
        extra = "" if buffer is None else str(buffer)
        k = self._key_name(raw_key)

        if self.input_mode:
            if k == "esc":
                self.input_mode = ""
                self.command_buffer = ""
                return {"action": "cancel"}
            if k == "enter":
                if extra:
                    self._append_input(extra)
                return self._submit_input()
            if k == "backspace":
                self.command_buffer = self.command_buffer[:-1]
                return None
            if k in ("up", "down", "pgup", "pgdn", "tab", "ctrl-c"):
                return None
            typed = raw_key
            if typed:
                self._append_input(typed + extra)
            elif extra:
                self._append_input(extra)
            return None

        lowered = k.lower() if len(k) == 1 else k
        if lowered in ("s", "/", ":", "f"):
            mode = {
                "s": "steer",
                "/": "search",
                ":": "command",
                "f": "filter",
            }[lowered]
            self.input_mode = mode
            self.command_buffer = extra
            if mode == "search":
                self.selected_pane = "history"
            elif mode == "filter":
                self.selected_pane = "events"
            return {"action": "input", "mode": mode}
        if lowered == "enter":
            return None
        if lowered == "esc":
            self.status_message = ""
            return None
        if lowered == "tab":
            if self.selected_pane not in PANES:
                self.selected_pane = PANES[0]
            else:
                idx = PANES.index(self.selected_pane)
                self.selected_pane = PANES[(idx + 1) % len(PANES)]
            return {"action": "pane", "pane": self.selected_pane}
        if lowered in ("j", "down"):
            self._scroll_down()
            return None
        if lowered in ("k", "up"):
            self._scroll_up()
            return None
        if lowered in ("pgdn", "pagedown"):
            self._page_down()
            return None
        if lowered in ("pgup", "pageup"):
            self._page_up()
            return None
        if lowered == "t":
            follow = self.toggle_follow_tail()
            return {"action": "tail", "follow": follow}
        if lowered == "e":
            return self.jump_to_error("prev" if k == "E" else "next")
        if lowered == "d":
            return self.toggle_diagnostics()
        if lowered == "h":
            self.selected_pane = "history"
            windows = self.load_history_windows()
            return {
                "action": "history",
                "count": len(windows),
                "message": self.history_message,
            }
        if lowered == "r":
            return self._read_selected_history()
        if lowered == "i":
            self.selected_pane = "inbox"
            items = self.inbox_items()
            return {
                "action": "inbox",
                "count": self.open_inbox_count,
                "items": len(items),
            }
        if lowered == "p":
            paused = self.toggle_pause()
            return {"action": "pause", "paused": paused}
        if lowered == "l":
            self.enable_livestream()
            return {"action": "livestream", "active": True}
        if lowered == "q":
            self.request_quit()
            return {"action": "quit"}
        if lowered == "?":
            self.selected_pane = "help"
            return {"action": "help"}
        if lowered == "n" and self.selected_pane == "history":
            items = self.history_results or self.history_windows
            if items:
                self.history_selected = (self.history_selected + 1) % len(items)
                return {"action": "select", "index": self.history_selected}
            return None
        return None

    # -- rendering helpers -------------------------------------------------

    @staticmethod
    def _timestamp_short(ts: str) -> str:
        text = _text(ts)
        if not text:
            return ""
        if "T" in text:
            part = text.split("T", 1)[1]
            return part[:8]
        return text[:8]

    def event_text(self, event_or_dict: Any) -> str:
        ev = normalize_event(event_or_dict)
        bits: list[str] = []
        ts = self._timestamp_short(ev.timestamp)
        if ts:
            bits.append(ts)
        bits.append(ev.kind)
        if ev.task:
            bits.append(f"task={ev.task}")
        if ev.branch:
            bits.append(f"branch={ev.branch}")
        if ev.turn:
            bits.append(f"turn={ev.turn}")
        if ev.tool:
            bits.append(f"tool={ev.tool}")
        if ev.budget_tier:
            bits.append(f"tier={ev.budget_tier}")
        if ev.kind in ("state", "snapshot", "goal_state"):
            if ev.status:
                bits.append(f"status={ev.status}")
            if ev.iteration is not None:
                bits.append(f"iter={ev.iteration}")
            if ev.cost_usd is not None:
                bits.append(f"cost=${ev.cost_usd:.4f}")
            if ev.tokens is not None:
                bits.append(f"tokens={ev.tokens}")
            if ev.findings_count is not None:
                bits.append(f"findings={ev.findings_count}")
        else:
            if ev.status:
                bits.append(f"status={ev.status}")
            if ev.action and ev.kind in ("watchdog", "warning"):
                bits.append(f"action={ev.action}")
        if ev.message:
            bits.append(ev.message)
        return " ".join(bits)

    def _header_lines(self, width: int, compact: bool) -> list[str]:
        badge = f"[{LIVESTREAM_BADGE}] " if self._livestream else ""
        title_raw = (
            f"{badge}CyberSnipe Live - goal: {self.goal or '(not set)'}"
            if compact
            else f"{badge}CyberSnipe Live  |  goal: {self.goal or '(not set)'}"
        )
        status_raw = (
            f"status={self.status or 'idle'}  iter={self.iteration}/"
            f"{self.max_iterations or '?'}  turn={self.turn}  "
            f"branch={self.branch or '-'}  task={self.task or '-'}"
        )
        if self.paused:
            status_raw += "  [PAUSED]"
        metrics1 = (
            f"tier={self.budget_tier or '-'}  cost=${self.cost_usd:.4f}  "
            f"tokens={self.tokens}"
        )
        metrics2 = (
            f"findings={self.findings_count}  inbox={self.open_inbox_count}  "
            f"watchdog=w{self.watchdog_warnings}/k{self.watchdog_kills}  "
            f"tail={'on' if self.follow_tail else 'off'}"
        )
        if compact:
            lines: list[str] = []
            for raw in (title_raw, status_raw, metrics1, metrics2):
                lines.extend(self._wrap_lines(raw, width))
            return lines
        return [
            self._line(title_raw, width),
            self._line(status_raw, width),
            self._line(metrics1, width),
            self._line(metrics2, width),
        ]

    def _event_rows(self, width: int) -> list[str]:
        if not self.events:
            placeholder = (
                "(no events match filter)"
                if self._event_filter_active()
                else "(no events yet)"
            )
            return [self._line(placeholder, width)]
        rows = self.filtered_events()
        if not rows:
            return [self._line("(no events match filter)", width)]
        return [self._line(self.event_text(ev), width) for ev in rows]

    def _events_header(self, range_text: str, width: int) -> str:
        text = (
            f"EVENTS {range_text} scroll={self.scroll_offset} "
            f"tail={'on' if self.follow_tail else 'off'}"
        )
        if self._event_filter_active():
            text += f" filter={self._filter_indicator()}"
        return self._line(text, width)

    def _status_lines(self, width: int) -> list[str]:
        filtered_count = len(self.filtered_events())
        raw_lines = [
            f"Goal: {self.goal or '(not set)'}",
            f"Status: {self.status or 'idle'}" + (" [PAUSED]" if self.paused else ""),
            f"Iteration: {self.iteration}/{self.max_iterations or '?'}  Turn: {self.turn}",
            f"Branch: {self.branch or '-'}  Task: {self.task or '-'}",
            f"Tier: {self.budget_tier or '-'}",
            f"Cost: ${self.cost_usd:.4f}  Tokens: {self.tokens}",
            f"Findings: {self.findings_count}  Inbox open: {self.open_inbox_count}",
            f"Watchdog: warnings={self.watchdog_warnings} kills={self.watchdog_kills}",
            f"Current tool: {self.current_tool or '-'}",
            f"Livestream: {'REDACTED' if self._livestream else 'off'}",
            f"Tail: {'on' if self.follow_tail else 'off'}  Scroll: {self.scroll_offset}",
            (
                f"Events: {filtered_count}/{len(self.events)}"
                + (
                    f"  Filter: {self._filter_indicator()}"
                    if self._event_filter_active()
                    else ""
                )
            ),
        ]
        if self.last_compaction:
            raw_lines.append(f"Compaction: {self.last_compaction}")
        if self.recent_steering:
            raw_lines.append("Recent steering:")
            for item in self.recent_steering[-3:]:
                raw_lines.append(f"  - {item}")
        if self.status_message:
            raw_lines.append(f"Notice: {self.status_message}")
        lines = [self._line(raw, width) for raw in raw_lines]
        if self.diagnostics_visible:
            return self.diagnostics_lines(width) + lines
        return lines

    def _history_pane_lines(self, width: int, visible: int) -> list[str]:
        if self.read_window_id and self.read_content:
            lines = [self._line(f"READ {self.read_window_id} offset={self.read_offset}", width)]
            content_lines = self._block_lines(self.read_content, width)
            count = max(1, visible - 1)
            local_offset = max(0, self.read_offset - self.read_content_starts_at)
            page = content_lines[local_offset : local_offset + count]
            if page:
                lines.extend(page)
            else:
                lines.append(self._line("(end of content)", width))
            if self.history_message:
                lines.append(self._line(f"[{self.history_message}]", width))
            return lines
        lines = []
        if self.history_message:
            lines.append(self._line(self.history_message, width))
        if self.history_query:
            lines.append(self._line(f"query: {self.history_query}", width))
        items = self.history_results or self.history_windows
        if not items:
            lines.append(self._line("(no history loaded - press h)", width))
            return lines
        current = max(0, min(self.history_selected, len(items) - 1))
        for idx, item in enumerate(items):
            marker = ">" if idx == current else " "
            title = self._window_title(item)
            wid = self._window_id(item)
            if title and wid and title != wid:
                raw = f"{marker} {wid}  {title}"
            else:
                raw = f"{marker} {title or wid}"
            lines.append(self._line(raw, width))
        return lines

    def _inbox_pane_lines(self, width: int) -> list[str]:
        items = self._inbox_items
        if not items and self.open_inbox_count > 0:
            items = self.inbox_items()
        if not items:
            lines = []
            if self.status_message:
                lines.append(self._line(f"! {self.status_message}", width))
            lines.append(self._line("(inbox empty)", width))
            return lines
        lines = []
        for item in items[:200]:
            status = _text(_get(item, "status", ""))
            kind = _text(_get(item, "kind", ""))
            title = _text(_get(item, "title", ""))
            case_id = _text(_get(item, "case_id", ""))
            task_id = _text(_get(item, "task_id", ""))
            raw = f"[{status or '?'}] {kind or 'item'}: {title or '(untitled)'}"
            if case_id:
                raw += f" case={case_id}"
            if task_id:
                raw += f" task={task_id}"
            lines.append(self._line(raw, width))
        return lines

    def _findings_pane_lines(self, width: int, visible: int) -> list[str]:
        limit = max(1, _int(visible, 1))
        if not self.findings_items:
            lines = [self._line("(no findings)", width)]
            if self.status_message:
                lines.append(self._line(f"! {self.status_message}", width))
            return lines[:limit]
        lines: list[str] = []
        for item in self.findings_items:
            if len(lines) >= limit:
                break
            severity = _text(item.get("severity", "")) or "-"
            finding_id = _text(item.get("id", "")) or _text(item.get("finding_id", "")) or "?"
            title = _text(item.get("title", "")) or "(untitled)"
            case_id = _text(item.get("case_id", "")) or "-"
            report = "ready" if item.get("report_ready") else "missing"
            raw = f"- [{severity}] {finding_id} {title} (case={case_id} report={report})"
            wrapped = self._wrap_lines(raw, width) or [""]
            remaining = limit - len(lines)
            lines.extend(wrapped[:remaining])
        return lines[:limit]

    def _scope_pane_lines(self, width: int) -> list[str]:
        summary = self.scope_summary
        if not isinstance(summary, Mapping):
            return [self._line("(no scope loaded - run :scope)", width)]
        if not summary.get("available"):
            lines = [
                self._line(
                    f"unavailable: {summary.get('error') or 'scope not found'}", width
                )
            ]
            if summary.get("path"):
                lines.append(self._line(f"path: {summary.get('path')}", width))
            return lines
        active = "true" if summary.get("allow_active_testing") else "false"
        cash = "true" if summary.get("cash_paying") else "false"
        verified_cash = "true" if summary.get("cash_bounty_verified") else "false"
        raw_lines = [
            f"program: {summary.get('program_name') or '-'}",
            f"platform: {summary.get('platform') or '-'}",
            f"program_key: {summary.get('program_key') or '-'}",
            f"status: {summary.get('status') or '-'}",
            f"verified: {summary.get('verified_at') or '-'}",
            f"expires: {summary.get('expires_at') or '-'}",
            f"allow_active_testing: {active}",
            f"cash_paying: {cash}  cash_bounty_verified: {verified_cash}",
            f"in_scope: {summary.get('in_scope_count', 0)}  eligible_http_assets: {summary.get('eligible_http_assets_count', 0)}",
            f"path: {summary.get('path') or '-'}",
        ]
        lines: list[str] = []
        for raw in raw_lines:
            lines.extend(self._wrap_lines(raw, width))
        return lines

    def _help_lines(self, width: int) -> list[str]:
        raw_lines = [
            "q quit        ? help",
            "Tab cycle pane (events/status/history/inbox/help)",
            "j/k or Up/Down scroll    PgUp/PgDn page",
            "h load history windows   / search history",
            "n next history item      r read selected window",
            "i refresh operator inbox",
            "s steer operator inbox   Enter submit   Esc cancel",
            ": command mode (steer/search/read/inbox/pause/quit)",
            "p pause hunt (calls optional pause callback)",
            "l enable sticky REDACTED LIVESTREAM (one-way)",
            "f filter events (kind=<kind> and/or text)",
            "t follow tail on/off     e errors  E previous error",
            "d toggle diagnostics",
            ":status snapshot  :findings [query]  :scope summary",
            ":pause toggle hunt  :resume resume hunt (alias :unpause)",
            ":filter ... :tail [on|off] :errors [next|prev] :diagnostics",
            "Operator gates are never approved or submitted here.",
        ]
        return [self._line(raw, width) for raw in raw_lines]

    def _side_header(self, width: int) -> str:
        if self.selected_pane in ("events", "status"):
            return self._line("STATUS", width)
        if self.selected_pane == "history":
            count = len(self.history_results or self.history_windows)
            return self._line(f"HISTORY ({count})", width)
        if self.selected_pane == "inbox":
            return self._line(f"INBOX (open={self.open_inbox_count})", width)
        if self.selected_pane == "findings":
            return self._line(f"FINDINGS ({len(self.findings_items)})", width)
        if self.selected_pane == "scope":
            return self._line("SCOPE", width)
        if self.selected_pane == "help":
            return self._line("HELP", width)
        return self._line(self.selected_pane.upper(), width)

    def _side_lines(self, pane: str, width: int, visible: int) -> list[str]:
        if pane in ("status", "events"):
            return self._status_lines(width)
        if pane == "history":
            return self._history_pane_lines(width, visible)
        if pane == "inbox":
            return self._inbox_pane_lines(width)
        if pane == "findings":
            return self._findings_pane_lines(width, visible)
        if pane == "scope":
            return self._scope_pane_lines(width)
        if pane == "help":
            return self._help_lines(width)
        return []

    def _input_lines(self, width: int) -> list[str]:
        prompts = {
            "steer": "steer> ",
            "search": "search> ",
            "filter": "filter> ",
            "command": ": ",
        }
        if self.input_mode:
            raw = prompts.get(self.input_mode, "> ") + self.command_buffer + "_"
        else:
            raw = "press s to steer, / to search, f to filter, : for command"
        lines = [self._line(raw, width)]
        if self.status_message:
            lines.append(self._line(f"! {self.status_message}", width))
        return lines

    def _footer_text(self) -> str:
        return (
            "Tab pane  j/k scroll  PgUp/PgDn  h history  / search  r read  "
            "i inbox  s steer  p pause  l livestream  ? help  q quit"
        )

    def _footer_extra(self) -> str:
        return (
            "f filter  t tail  e errors  d diagnostics  "
            ":filter :tail :errors :diagnostics "
            ":status :findings :scope :resume"
        )

    def _footer_compact(self) -> str:
        return (
            "Tab panes j/k scroll h hist / search s steer p pause l live "
            "f filter t tail e err d diag q quit"
        )

    def _decorate(self, lines: list[str], color: bool) -> str:
        if color:
            styled: list[str] = []
            for idx, line in enumerate(lines):
                if idx == 0:
                    styled.append(f"\x1b[1;36m{line}\x1b[0m")
                elif self._livestream and LIVESTREAM_BADGE in line:
                    styled.append(f"\x1b[1;37;41m{line}\x1b[0m")
                elif line.startswith(
                    ("EVENTS", "STATUS", "HISTORY", "INBOX", "FINDINGS", "SCOPE", "HELP")
                ):
                    styled.append(f"\x1b[1m{line}\x1b[0m")
                elif line.startswith("! "):
                    styled.append(f"\x1b[31m{line}\x1b[0m")
                else:
                    styled.append(line)
            lines = styled
        return "\n".join(lines)

    def render(self, width: int = 100, height: int = 30, color: bool = False) -> str:
        width = max(1, _int(width, 100))
        height = max(1, _int(height, 30))
        if width < 60:
            return self._render_compact(width, height, color)
        header = self._header_lines(width, False)
        input_lines = self._input_lines(width)
        footer = [
            self._line(self._footer_text(), width),
            self._line(self._footer_extra(), width),
        ]
        fixed = len(header) + len(input_lines) + len(footer)
        body_h = max(1, height - fixed)

        side_w = max(22, min(38, width // 3))
        left_w = max(1, width - side_w - 3)
        right_w = max(1, width - left_w - 3)

        event_rows = self._event_rows(left_w)
        filtered = self.filtered_events()
        total_rows = len(filtered) if self.events else 0
        event_visible = max(1, body_h - 1)
        start = max(0, len(event_rows) - event_visible - self.scroll_offset)
        selected = event_rows[start : start + event_visible]
        if total_rows > 0 and selected:
            range_text = f"{start + 1}-{start + len(selected)}/{total_rows}"
        else:
            range_text = "0/0"
        left_lines = [self._events_header(range_text, left_w)] + selected

        side_visible = max(1, body_h - 1)
        side_body = self._side_lines(self.selected_pane, right_w, side_visible)
        side_lines = [self._side_header(right_w)] + side_body[:side_visible]

        rows: list[str] = []
        for idx in range(body_h):
            left = left_lines[idx] if idx < len(left_lines) else ""
            right = side_lines[idx] if idx < len(side_lines) else ""
            left = _clip_units(left, left_w)
            right = _clip_units(right, right_w)
            pad = max(0, left_w - len(left))
            row = left + (" " * pad) + " | " + right
            rows.append(_clip_units(row, width))

        lines = header + rows + input_lines + footer
        if len(lines) > height:
            lines = lines[:height]
        return self._decorate(lines, color)

    def _render_compact(self, width: int, height: int, color: bool) -> str:
        header = self._header_lines(width, True)
        input_lines = self._input_lines(width)
        footer = [self._line(self._footer_compact(), width)]
        fixed = len(header) + len(input_lines) + len(footer)
        body_h = max(1, height - fixed)
        if self.selected_pane == "events":
            rows = self._event_rows(width)
            filtered = self.filtered_events()
            total_rows = len(filtered) if self.events else 0
            visible = max(1, body_h - 1)
            start = max(0, len(rows) - visible - self.scroll_offset)
            selected = rows[start : start + visible]
            if total_rows > 0 and selected:
                range_text = f"{start + 1}-{start + len(selected)}/{total_rows}"
            else:
                range_text = "0/0"
            body = [self._events_header(range_text, width)] + selected
        else:
            visible = max(1, body_h - 1)
            side = self._side_lines(self.selected_pane, width, visible)
            body = [self._side_header(width)] + side[:visible]
        lines = header + body + input_lines + footer
        if len(lines) > height:
            lines = lines[:height]
        return self._decorate(lines, color)


class EventSource(Protocol):
    def poll(self) -> list[Any]: ...

    def close(self) -> None: ...


class QueueEventSource:
    """Thread-safe bounded queue adapter for background hunt threads."""

    def __init__(
        self,
        event_queue: Optional[_queue.Queue[Any]] = None,
        *,
        max_batch: int = 200,
    ) -> None:
        self.queue = event_queue if event_queue is not None else _queue.Queue()
        self.max_batch = max(1, _int(max_batch, 200))
        self._closed = False
        self._lock = __import__("threading").Lock()

    @property
    def closed(self) -> bool:
        return self._closed

    def put(self, event: Any) -> None:
        if not self._closed:
            self.queue.put(event)

    push = put

    def poll(self) -> list[Any]:
        if self._closed:
            return []
        events: list[Any] = []
        for _ in range(self.max_batch):
            try:
                events.append(self.queue.get_nowait())
            except _queue.Empty:
                break
        return events

    def close(self) -> None:
        with self._lock:
            self._closed = True


class DictStateEventSource:
    """Convert a dict-returning state provider into deduplicated state events."""

    def __init__(
        self,
        state_provider: Callable[[], Optional[Mapping[str, Any]]],
        *,
        max_batch: int = 20,
    ) -> None:
        self.state_provider = state_provider
        self.max_batch = max(1, _int(max_batch, 20))
        self._last_signature = ""
        self._closed = False

    @property
    def closed(self) -> bool:
        return self._closed

    def poll(self) -> list[Any]:
        if self._closed:
            return []
        try:
            payload = self.state_provider()
        except Exception:
            return []
        snapshot = _state_snapshot(payload)
        if snapshot is None:
            return []
        try:
            signature = json.dumps(snapshot, sort_keys=True, default=str)
        except Exception:
            return []
        if signature == self._last_signature:
            return []
        self._last_signature = signature
        return [snapshot][: self.max_batch]

    def close(self) -> None:
        self._closed = True


class WorkspaceEventSource:
    """Best-effort durable goal state reader (bounded, no symlink follow)."""

    def __init__(self, workspace: Path | str, *, max_batch: int = 20) -> None:
        self.workspace = Path(workspace).expanduser()
        self.max_batch = max(1, _int(max_batch, 20))
        self._last_signature = ""
        self._closed = False

    @property
    def closed(self) -> bool:
        return self._closed

    def poll(self) -> list[Any]:
        if self._closed:
            return []
        try:
            payload = collect_hunt_state(self.workspace)
        except Exception:
            return []
        snapshot = _state_snapshot(payload)
        if snapshot is None:
            return []
        try:
            signature = json.dumps(snapshot, sort_keys=True, default=str)
        except Exception:
            return []
        if signature == self._last_signature:
            return []
        self._last_signature = signature
        return [snapshot][: self.max_batch]

    def close(self) -> None:
        self._closed = True


class PlainLiveView:
    """Non-TTY fallback: redacted one-line output plus optional input stream."""

    def __init__(
        self,
        model: LiveTuiModel,
        source: Optional[EventSource] = None,
        *,
        output: Any = None,
        input_stream: Any = None,
        width: int = 100,
    ) -> None:
        self.model = model
        self.source = source
        self.output = output if output is not None else sys.stdout
        self.input_stream = input_stream
        self.width = max(1, _int(width, 100))

    def _write_prepared(self, line: str) -> None:
        try:
            self.output.write(str(line) + "\n")
            self.output.flush()
        except Exception:
            pass

    def _write_raw(self, text: str) -> None:
        safe = self.model.display_text("" if text is None else str(text))
        safe = " ".join(safe.replace("\r", "").split("\n"))
        self._write_prepared(_clip_units(safe, self.width))

    def emit_event(self, event_or_dict: Any) -> None:
        ev = normalize_event(event_or_dict)
        raw = self.model.event_text(ev)
        self._write_raw(raw)

    def emit_status(self) -> None:
        raw = (
            f"status={self.model.status or 'idle'} "
            f"iter={self.model.iteration}/{self.model.max_iterations or '?'} "
            f"turn={self.model.turn} "
            f"branch={self.model.branch or '-'} "
            f"cost=${self.model.cost_usd:.4f} "
            f"tokens={self.model.tokens} "
            f"findings={self.model.findings_count} "
            f"inbox={self.model.open_inbox_count}"
        )
        raw += f" tail={'on' if self.model.follow_tail else 'off'}"
        if self.model._event_filter_active():
            raw += f" filter={self.model._filter_indicator()}"
        if self.model.paused:
            raw += " paused=true"
        if self.model.redaction_active:
            raw += f" [{LIVESTREAM_BADGE}]"
        self._write_raw(raw)

    def poll_once(self) -> list[TuiEvent]:
        if self.source is None:
            return []
        try:
            raw_events = self.source.poll()
        except Exception as exc:
            self._write_raw(f"error: event source failed ({type(exc).__name__})")
            return []
        ingested: list[TuiEvent] = []
        if not isinstance(raw_events, (list, tuple)):
            try:
                raw_events = list(raw_events)
            except TypeError:
                raw_events = []
        status_changed = False
        for raw in list(raw_events)[:200]:
            before = (self.model.status, self.model.iteration, self.model.cost_usd)
            ev = self.model.ingest(raw)
            ingested.append(ev)
            if self.model.event_matches_filter(ev):
                self.emit_event(ev)
            after = (self.model.status, self.model.iteration, self.model.cost_usd)
            if after != before:
                status_changed = True
        if status_changed:
            self.emit_status()
        return ingested

    def _emit_prepared_lines(self, lines: Sequence[str]) -> None:
        for line in lines:
            self._write_prepared(_clip_units(line, self.width))

    def emit_action(self, action: Optional[dict[str, Any]]) -> None:
        if not action:
            return
        name = action.get("action")
        if name == "error":
            self._write_raw(f"error: {action.get('message', '')}")
        elif name == "pause":
            self._write_raw(f"paused={bool(action.get('paused'))}")
        elif name == "resume":
            changed = action.get("changed")
            if changed is None:
                changed = action.get("resumed", True)
            paused_now = bool(action.get("paused", False))
            self._write_raw(
                (
                    f"paused={'true' if paused_now else 'false'} "
                    f"resumed={'true' if bool(changed) else 'false'}"
                )
            )
            if action.get("error"):
                self._write_raw(f"error: {action.get('error')}")
        elif name == "status":
            snapshot = action if "status" in action else self.model.status_snapshot()
            self._write_raw(
                (
                    f"status={snapshot.get('status', 'idle')} "
                    f"paused={'true' if snapshot.get('paused') else 'false'} "
                    f"iter={snapshot.get('iteration', 0)}/"
                    f"{snapshot.get('max_iterations', 0) or '?'} "
                    f"turn={snapshot.get('turn', 0)} "
                    f"findings={snapshot.get('findings', 0)} "
                    f"inbox={snapshot.get('inbox', 0)} "
                    f"redaction={'on' if snapshot.get('redaction_active') else 'off'} "
                    f"tail={'on' if snapshot.get('follow_tail') else 'off'}"
                )
            )
        elif name == "findings":
            self._write_raw(action.get("message", "findings loaded"))
            self._emit_prepared_lines(
                self.model._findings_pane_lines(self.width, 30)
            )
        elif name == "scope":
            self._write_raw(action.get("message", "scope summary"))
            self._emit_prepared_lines(self.model._scope_pane_lines(self.width))
        elif name == "livestream":
            self._write_raw(f"{LIVESTREAM_BADGE} enabled (sticky)")
        elif name == "steer":
            self._write_raw(f"steer queued: {action.get('text', '')}")
        elif name == "search":
            self._write_raw(action.get("message", "search complete"))
            self._emit_prepared_lines(
                self.model._history_pane_lines(self.width, 30)
            )
        elif name == "read":
            self._emit_prepared_lines(
                self.model._history_pane_lines(self.width, 30)
            )
            if action.get("message"):
                self._write_raw(action.get("message", ""))
        elif name == "history":
            self._write_raw(action.get("message", "history loaded"))
            self._emit_prepared_lines(
                self.model._history_pane_lines(self.width, 30)
            )
        elif name == "inbox":
            self._write_raw(
                f"inbox open={self.model.open_inbox_count} "
                f"items={action.get('items', 0)}"
            )
            self._emit_prepared_lines(self.model._inbox_pane_lines(self.width))
        elif name == "help":
            self._emit_prepared_lines(self.model._help_lines(self.width))
        elif name == "pane":
            self._write_raw(f"pane={action.get('pane', '')}")
        elif name == "filter":
            message = action.get("message") or (
                f"filter matches={action.get('count', 0)}/"
                f"{action.get('total', 0)}"
            )
            self._write_raw(message)
            if action.get("count", 0) > 0:
                self._emit_prepared_lines(self.model._event_rows(self.width))
        elif name == "tail":
            follow = bool(action.get("follow"))
            self._write_raw(f"tail={'on' if follow else 'off'}")
        elif name == "jump":
            self._write_raw(
                f"jump index={action.get('index', 0)} "
                f"count={action.get('count', 0)} "
                f"offset={action.get('offset', 0)} "
                f"kind={action.get('kind', '')}"
            )
            events = self.model.filtered_events()
            idx = action.get("index")
            if isinstance(idx, int) and 0 <= idx < len(events):
                self.emit_event(events[idx])
        elif name == "diagnostics":
            visible = bool(action.get("visible"))
            self._write_raw(f"diagnostics={'visible' if visible else 'hidden'}")
            if visible:
                self._emit_prepared_lines(
                    self.model.diagnostics_lines(self.width)
                )

    def handle_line(self, line: str) -> Optional[dict[str, Any]]:
        raw = _text(line).strip()
        if not raw:
            return None
        lowered = raw.lower()
        action: Optional[dict[str, Any]] = None
        if lowered in ("q", "quit", "exit"):
            self.model.request_quit()
            action = {"action": "quit"}
        elif lowered in ("p", "pause"):
            paused = self.model.toggle_pause()
            action = {"action": "pause", "paused": paused}
        elif lowered in ("resume", "unpause"):
            action = self.model._run_command(lowered)
        elif lowered in ("status",):
            action = self.model._run_command("status")
        elif lowered == "findings" or lowered.startswith("findings "):
            action = self.model._run_command(raw)
        elif lowered == "scope":
            action = self.model._run_command("scope")
        elif lowered in ("l", "livestream"):
            self.model.enable_livestream()
            action = {"action": "livestream", "active": True}
        elif lowered in ("h", "history"):
            self.model.selected_pane = "history"
            windows = self.model.load_history_windows()
            action = {
                "action": "history",
                "count": len(windows),
                "message": self.model.history_message,
            }
        elif lowered in ("i", "inbox"):
            self.model.selected_pane = "inbox"
            items = self.model.inbox_items()
            action = {
                "action": "inbox",
                "items": len(items),
                "count": self.model.open_inbox_count,
            }
        elif lowered in ("?", "help"):
            self.model.selected_pane = "help"
            action = {"action": "help"}
        elif lowered in ("r", "read") or lowered.startswith("read "):
            if lowered.startswith("read "):
                action = self.model._run_command(raw[5:])
            else:
                action = self.model._read_selected_history()
        elif raw.startswith("/"):
            results = self.model.search_history(raw[1:])
            self.model.selected_pane = "history"
            action = {
                "action": "search",
                "query": raw[1:].strip(),
                "count": len(results),
                "message": self.model.history_message,
            }
        elif raw.startswith(":"):
            action = self.model._run_command(raw[1:])
        elif lowered == "filter" or lowered.startswith("filter "):
            action = self.model._run_command(raw)
        elif lowered == "tail" or lowered.startswith("tail "):
            action = self.model._run_command(raw)
        elif lowered in (
            "errors",
            "error",
            "next-error",
            "prev-error",
            "next_error",
            "prev_error",
        ) or lowered.startswith(("errors ", "error ")):
            action = self.model._run_command(raw)
        elif lowered == "diagnostics" or lowered.startswith("diagnostics "):
            action = self.model._run_command(raw)
        elif lowered.startswith("steer ") or lowered.startswith("steer:"):
            text = raw.split(":", 1)[1] if lowered.startswith("steer:") else raw[6:]
            message = self.model.steer(
                text.strip(),
                case_id=self.model.case_id,
                task_id=self.model.task,
            )
            if message is None:
                action = {"action": "error", "message": self.model.status_message}
            else:
                action = {
                    "action": "steer",
                    "id": _text(_get(message, "id", "")),
                    "text": text.strip(),
                }
        else:
            message = self.model.steer(
                raw, case_id=self.model.case_id, task_id=self.model.task
            )
            if message is None:
                action = {"action": "error", "message": self.model.status_message}
            else:
                action = {
                    "action": "steer",
                    "id": _text(_get(message, "id", "")),
                    "text": raw,
                }
        self.emit_action(action)
        return action

    def process_keys(self, keys: Sequence[Any]) -> None:
        for key in keys:
            action = self.model.handle_key(key)
            self.emit_action(action)
            if action and action.get("action") == "quit":
                break
            if self.model.quit_requested:
                break

    def run(
        self,
        *,
        max_frames: Optional[int] = None,
        poll_interval: float = 0.0,
    ) -> LiveTuiModel:
        frames = 0
        interval = max(0.0, float(poll_interval or 0.0))
        while not self.model.quit_requested:
            if max_frames is not None and frames >= max_frames:
                break
            self.poll_once()
            if self.input_stream is not None:
                try:
                    line = self.input_stream.readline()
                except Exception:
                    line = ""
                if line == "" or line is None:
                    break
                self.handle_line(line)
            else:
                closed = bool(getattr(self.source, "closed", False))
                if closed and self.source is not None:
                    self.poll_once()
                    break
                if interval:
                    time.sleep(interval)
            frames += 1
        return self.model


def _is_tty(stream: Any) -> bool:
    try:
        return bool(stream.isatty())
    except Exception:
        return False


def _curses_key_name(key: Any) -> Optional[str]:
    import curses

    if key in (curses.KEY_UP,):
        return "up"
    if key in (curses.KEY_DOWN,):
        return "down"
    if key in (curses.KEY_PPAGE,):
        return "pgup"
    if key in (curses.KEY_NPAGE,):
        return "pgdn"
    if key in (curses.KEY_ENTER, 10, 13):
        return "enter"
    if key == 27:
        return "esc"
    if key == 9:
        return "tab"
    if key in (127, curses.KEY_BACKSPACE):
        return "backspace"
    if key == curses.KEY_RESIZE:
        return None
    if 32 <= key <= 126:
        return chr(key)
    return None


def _run_curses(
    model: LiveTuiModel,
    source: EventSource,
    *,
    max_frames: Optional[int] = None,
    poll_interval: float = 0.05,
) -> LiveTuiModel:
    """Curses loop; imports curses lazily and never called by tests."""
    import curses

    interval = max(0.01, float(poll_interval or 0.05))

    def _draw(stdscr: Any) -> None:
        height, width = stdscr.getmaxyx()
        render_width = max(1, width - 1)
        render_height = max(1, height - 1)
        text = model.render(width=render_width, height=render_height, color=False)
        stdscr.erase()
        for y, line in enumerate(text.split("\n")[:render_height]):
            try:
                stdscr.addnstr(y, 0, line, max(0, width - 1))
            except curses.error:
                pass
        try:
            stdscr.refresh()
        except curses.error:
            pass

    def _loop(stdscr: Any) -> LiveTuiModel:
        try:
            curses.curs_set(0)
        except curses.error:
            pass
        try:
            stdscr.keypad(True)
            stdscr.nodelay(True)
        except curses.error:
            pass
        frames = 0
        last_poll = 0.0
        while not model.quit_requested:
            if max_frames is not None and frames >= max_frames:
                break
            now = time.monotonic()
            if now - last_poll >= interval or frames == 0:
                last_poll = now
                try:
                    raw_events = source.poll()
                except Exception:
                    raw_events = []
                if isinstance(raw_events, (list, tuple)):
                    for raw in list(raw_events)[:200]:
                        model.ingest(raw)
            try:
                height, width = stdscr.getmaxyx()
                if height >= 1 and width >= 1:
                    _draw(stdscr)
            except curses.error:
                pass
            try:
                key = stdscr.getch()
            except curses.error:
                key = -1
            if key != -1:
                name = _curses_key_name(key)
                if name is not None:
                    action = model.handle_key(name)
                    if action and action.get("action") == "quit":
                        break
                frames += 1
            else:
                time.sleep(interval)
                frames += 1
        return model

    return curses.wrapper(_loop)


def run_live_tui(
    model: LiveTuiModel,
    source: EventSource,
    *,
    keys: Optional[Sequence[Any]] = None,
    use_curses: Optional[bool] = None,
    input_stream: Any = None,
    output_stream: Any = None,
    max_frames: Optional[int] = None,
    poll_interval: float = 0.0,
    width: int = 100,
) -> LiveTuiModel:
    """Run the live console, choosing curses only for real interactive TTYs."""
    want_curses = (
        use_curses is not False
        and keys is None
        and input_stream is None
        and output_stream is None
        and _is_tty(sys.stdin)
        and _is_tty(sys.stdout)
    )
    try:
        if want_curses:
            try:
                return _run_curses(
                    model,
                    source,
                    max_frames=max_frames,
                    poll_interval=poll_interval or 0.05,
                )
            except Exception:
                # Fall through to plain output if curses cannot initialize.
                pass
        view = PlainLiveView(
            model,
            source=source,
            output=output_stream if output_stream is not None else sys.stdout,
            input_stream=input_stream,
            width=width,
        )
        if keys is not None:
            view.poll_once()
            view.process_keys(list(keys))
            view.poll_once()
        else:
            view.run(max_frames=max_frames, poll_interval=poll_interval)
        return model
    finally:
        try:
            source.close()
        except Exception:
            pass



