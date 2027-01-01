"""3-Layer Watchdog: action-loop detection, mechanical stagnation monitor, and typed error matrix."""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Mapping, Optional
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from bounty_hunter.core.models import ErrorKind, WatchdogAction, WatchdogEvent

_PERMANENT_POLICY_RE = re.compile(
    r"(scope refusal|out of scope|missing active[- ]testing grant|non[- ]paying|403 forbidden|denied by scope)",
    re.I,
)
_PERMANENT_ENV_RE = re.compile(
    r"(missing build toolchain|binary not found|sandbox isolation|command not found|no such binary)",
    re.I,
)
_TRANSIENT_RE = re.compile(
    r"(rate limit|too many requests|timed out|timeout|connection reset|temporarily unavailable|50[234])",
    re.I,
)
_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")
_SLASH_RUN_RE = re.compile(r"/{2,}")
_INT_STRING_RE = re.compile(r"^[+-]?\d+$")


def classify_error(*, status_code: Optional[int] = None, message: str = "") -> ErrorKind:
    """Classify an error into transient (retryable) vs permanent policy/env (0 retries)."""
    if status_code == 403 or _PERMANENT_POLICY_RE.search(message):
        return ErrorKind.PERMANENT_POLICY
    if _PERMANENT_ENV_RE.search(message):
        return ErrorKind.PERMANENT_ENV
    if status_code in (429, 500, 502, 503, 504) or _TRANSIENT_RE.search(message):
        return ErrorKind.TRANSIENT
    return ErrorKind.FATAL


def action_fingerprint(tool: str, args: Any, output_prefix: str = "") -> str:
    canonical_args = json.dumps(args, sort_keys=True, separators=(",", ":"), default=str)
    norm_out = " ".join(str(output_prefix)[:160].split())
    payload = f"{tool}\x1f{canonical_args}\x1f{norm_out}".encode("utf-8", errors="replace")
    return hashlib.sha256(payload).hexdigest()


def _normalize_whitespace(value: str) -> str:
    return " ".join(value.split())


def _normalize_url_like(value: str) -> str:
    """Conservatively normalize duplicate/trailing URL path slashes and query order."""
    try:
        parts = urlsplit(value)
    except ValueError:
        return value
    path = _SLASH_RUN_RE.sub("/", parts.path or "")
    if len(path) > 1 and path.endswith("/"):
        path = path.rstrip("/")
    query = parts.query
    if query:
        pairs = parse_qsl(query, keep_blank_values=True)
        query = urlencode(sorted(pairs))
    return urlunsplit((parts.scheme, parts.netloc, path, query, parts.fragment))


def _normalize_string(value: str) -> str:
    normalized = _normalize_whitespace(value)
    if not normalized:
        return normalized
    # Only apply structural URL/path normalization to a single token. Strings
    # containing spaces (commands, prose) only receive whitespace folding so
    # genuinely different shell requests are not merged.
    if " " in normalized:
        return normalized
    if _SCHEME_RE.match(normalized):
        return _normalize_url_like(normalized)
    if normalized.startswith("/") or "?" in normalized:
        return _normalize_url_like(normalized)
    return normalized


def normalize_action_args(args: Any) -> Any:
    """Return a deterministic, conservatively normalized copy of tool arguments.

    Whitespace in strings is folded, and URL-like/path-like strings get
    duplicate/trailing slash and query-parameter order normalization. Dict key
    order, different paths, HTTP methods, and non-string values are preserved
    so genuinely different requests are not merged.
    """
    if isinstance(args, Mapping):
        return {key: normalize_action_args(value) for key, value in args.items()}
    if isinstance(args, str):
        return _normalize_string(args)
    if isinstance(args, tuple):
        return tuple(normalize_action_args(item) for item in args)
    if isinstance(args, list):
        return [normalize_action_args(item) for item in args]
    return args


def near_action_fingerprint(tool: str, args: Any, output_prefix: str = "") -> str:
    """Fingerprint using normalized arguments and normalized unchanged output."""
    normalized_args = normalize_action_args(args)
    canonical_args = json.dumps(normalized_args, sort_keys=True, separators=(",", ":"), default=str)
    norm_out = " ".join(str(output_prefix)[:160].split())
    payload = f"{tool}\x1f{canonical_args}\x1f{norm_out}".encode("utf-8", errors="replace")
    return hashlib.sha256(payload).hexdigest()


def _coerce_int(value: Any, *, minimum: int, maximum: int) -> Optional[int]:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        parsed = value
    elif isinstance(value, float):
        if not math.isfinite(value) or not value.is_integer():
            return None
        parsed = int(value)
    elif isinstance(value, str):
        stripped = value.strip()
        if not _INT_STRING_RE.match(stripped):
            return None
        parsed = int(stripped)
    else:
        return None
    if parsed < minimum or parsed > maximum:
        return None
    return parsed


def _coerce_float(value: Any, *, minimum: float, maximum: float) -> Optional[float]:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float, str)):
        try:
            parsed = float(value)
        except (TypeError, ValueError):
            return None
    else:
        return None
    if not math.isfinite(parsed) or parsed < minimum or parsed > maximum:
        return None
    return parsed


@dataclass
class _BranchState:
    idle_turns: int = 0
    transient_retries: int = 0
    exact_fp: str = ""
    exact_streak: int = 0
    near_fp: str = ""
    near_streak: int = 0
    history: deque[tuple[str, str]] = field(default_factory=deque)
    reasoning_fp: str = ""
    reasoning_streak: int = 0
    error_sig: tuple[str, Optional[int], str] = ("", None, "")
    error_streak: int = 0
    error_counts: dict[tuple[str, Optional[int], str], int] = field(default_factory=dict)
    tool_calls: int = 0
    turn_calls: dict[int, int] = field(default_factory=dict)


class Watchdog:
    """Real-time event interceptor enforcing loop, stagnation, and error policies."""

    def __init__(
        self,
        *,
        warn_repeats: int = 2,
        kill_repeats: int = 3,
        max_idle_turns: int = 12,
        transient_max_retries: int = 3,
        permanent_max_retries: int = 0,
        backoff_base_seconds: float = 2.0,
        oscillation_cycles: int = 3,
        oscillation_warn_cycles: Optional[int] = None,
        near_duplicate_warn_repeats: int = 3,
        near_duplicate_kill_repeats: int = 4,
        reasoning_min_chars: int = 40,
        reasoning_repeat_kill: int = 3,
        error_loop_kill_repeats: int = 3,
        max_tool_calls_per_turn: int = 40,
        max_tool_calls_per_branch: int = 400,
    ) -> None:
        self.warn_repeats = warn_repeats
        self.kill_repeats = kill_repeats
        self.max_idle_turns = max_idle_turns
        self.transient_max_retries = transient_max_retries
        self.permanent_max_retries = permanent_max_retries
        self.backoff_base_seconds = backoff_base_seconds
        self.oscillation_cycles = max(1, int(oscillation_cycles))
        self.oscillation_warn_cycles = oscillation_warn_cycles
        self.near_duplicate_warn_repeats = near_duplicate_warn_repeats
        self.near_duplicate_kill_repeats = near_duplicate_kill_repeats
        self.reasoning_min_chars = reasoning_min_chars
        self.reasoning_repeat_kill = max(2, int(reasoning_repeat_kill))
        self.error_loop_kill_repeats = error_loop_kill_repeats
        self.max_tool_calls_per_turn = max_tool_calls_per_turn
        self.max_tool_calls_per_branch = max_tool_calls_per_branch

        self._history_limit = max(8, self.oscillation_cycles * 2)
        self._branches: dict[str, _BranchState] = {}

    @classmethod
    def from_mapping(cls, section: Optional[Mapping[str, Any]] = None) -> "Watchdog":
        """Build a Watchdog from a config mapping, ignoring unknown/invalid keys safely."""
        defaults = cls()
        kwargs: dict[str, Any] = {
            "warn_repeats": defaults.warn_repeats,
            "kill_repeats": defaults.kill_repeats,
            "max_idle_turns": defaults.max_idle_turns,
            "transient_max_retries": defaults.transient_max_retries,
            "permanent_max_retries": defaults.permanent_max_retries,
            "backoff_base_seconds": defaults.backoff_base_seconds,
            "oscillation_cycles": defaults.oscillation_cycles,
            "oscillation_warn_cycles": defaults.oscillation_warn_cycles,
            "near_duplicate_warn_repeats": defaults.near_duplicate_warn_repeats,
            "near_duplicate_kill_repeats": defaults.near_duplicate_kill_repeats,
            "reasoning_min_chars": defaults.reasoning_min_chars,
            "reasoning_repeat_kill": defaults.reasoning_repeat_kill,
            "error_loop_kill_repeats": defaults.error_loop_kill_repeats,
            "max_tool_calls_per_turn": defaults.max_tool_calls_per_turn,
            "max_tool_calls_per_branch": defaults.max_tool_calls_per_branch,
        }
        if not isinstance(section, Mapping):
            return cls(**kwargs)

        int_keys: tuple[tuple[str, str, int, int], ...] = (
            ("action_loop_warn_repeats", "warn_repeats", 1, 10_000),
            ("action_loop_kill_repeats", "kill_repeats", 2, 10_000),
            ("max_idle_turns", "max_idle_turns", 1, 100_000),
            ("transient_max_retries", "transient_max_retries", 0, 10_000),
            ("permanent_max_retries", "permanent_max_retries", 0, 10_000),
            ("oscillation_cycles", "oscillation_cycles", 1, 1_000),
            ("near_duplicate_warn_repeats", "near_duplicate_warn_repeats", 2, 10_000),
            ("near_duplicate_kill_repeats", "near_duplicate_kill_repeats", 3, 10_000),
            ("reasoning_min_chars", "reasoning_min_chars", 1, 1_000_000),
            ("reasoning_repeat_kill", "reasoning_repeat_kill", 2, 1_000),
            ("error_loop_kill_repeats", "error_loop_kill_repeats", 2, 10_000),
            ("max_tool_calls_per_turn", "max_tool_calls_per_turn", 1, 10_000_000),
            ("max_tool_calls_per_branch", "max_tool_calls_per_branch", 1, 100_000_000),
        )
        for config_key, attr, minimum, maximum in int_keys:
            if config_key not in section:
                continue
            parsed = _coerce_int(section.get(config_key), minimum=minimum, maximum=maximum)
            if parsed is not None:
                kwargs[attr] = parsed

        if "transient_backoff_base_seconds" in section:
            parsed_backoff = _coerce_float(
                section.get("transient_backoff_base_seconds"), minimum=0.0, maximum=3600.0,
            )
            if parsed_backoff is not None:
                kwargs["backoff_base_seconds"] = parsed_backoff

        if "oscillation_warn_cycles" in section:
            parsed_warn = _coerce_int(
                section.get("oscillation_warn_cycles"), minimum=1, maximum=1_000,
            )
            if parsed_warn is not None and parsed_warn < kwargs["oscillation_cycles"]:
                kwargs["oscillation_warn_cycles"] = parsed_warn
            else:
                kwargs["oscillation_warn_cycles"] = None

        if kwargs["kill_repeats"] <= kwargs["warn_repeats"]:
            kwargs["kill_repeats"] = kwargs["warn_repeats"] + 1
        if kwargs["near_duplicate_kill_repeats"] <= kwargs["near_duplicate_warn_repeats"]:
            kwargs["near_duplicate_kill_repeats"] = kwargs["near_duplicate_warn_repeats"] + 1
        return cls(**kwargs)

    @property
    def thresholds(self) -> dict[str, Any]:
        """Read-only introspection of configured detector thresholds."""
        return {
            "warn_repeats": self.warn_repeats,
            "kill_repeats": self.kill_repeats,
            "max_idle_turns": self.max_idle_turns,
            "transient_max_retries": self.transient_max_retries,
            "permanent_max_retries": self.permanent_max_retries,
            "backoff_base_seconds": self.backoff_base_seconds,
            "oscillation_cycles": self.oscillation_cycles,
            "oscillation_warn_cycles": self.oscillation_warn_cycles,
            "near_duplicate_warn_repeats": self.near_duplicate_warn_repeats,
            "near_duplicate_kill_repeats": self.near_duplicate_kill_repeats,
            "reasoning_min_chars": self.reasoning_min_chars,
            "reasoning_repeat_kill": self.reasoning_repeat_kill,
            "error_loop_kill_repeats": self.error_loop_kill_repeats,
            "max_tool_calls_per_turn": self.max_tool_calls_per_turn,
            "max_tool_calls_per_branch": self.max_tool_calls_per_branch,
        }

    def _branch(self, branch_id: str) -> _BranchState:
        state = self._branches.get(branch_id)
        if state is None:
            state = _BranchState(history=deque(maxlen=self._history_limit))
            self._branches[branch_id] = state
        return state

    def idle_turns(self, branch_id: str) -> int:
        state = self._branches.get(branch_id)
        return state.idle_turns if state is not None else 0

    def reasoning_streak(self, branch_id: str) -> int:
        state = self._branches.get(branch_id)
        return state.reasoning_streak if state is not None else 0

    def error_streak(self, branch_id: str) -> int:
        state = self._branches.get(branch_id)
        return state.error_streak if state is not None else 0

    def branch_call_count(self, branch_id: str) -> int:
        state = self._branches.get(branch_id)
        return state.tool_calls if state is not None else 0

    def turn_call_count(self, branch_id: str, turn: int) -> int:
        state = self._branches.get(branch_id)
        return state.turn_calls.get(turn, 0) if state is not None else 0

    def snapshot(self) -> dict[str, Any]:
        """Return a secret-free snapshot of thresholds and per-branch counters."""
        branches: dict[str, Any] = {}
        for branch_id, state in self._branches.items():
            branches[branch_id] = {
                "idle_turns": state.idle_turns,
                "transient_retries": state.transient_retries,
                "tool_calls": state.tool_calls,
                "turn_calls": dict(state.turn_calls),
                "exact_streak": state.exact_streak,
                "near_streak": state.near_streak,
                "reasoning_streak": state.reasoning_streak,
                "error_streak": state.error_streak,
                "distinct_error_signatures": len(state.error_counts),
                "error_events": sum(state.error_counts.values()),
                "recent_actions": len(state.history),
            }
        return {"thresholds": self.thresholds, "branches": branches}

    def reset_branch(self, branch_id: str) -> None:
        self._branches.pop(branch_id, None)

    def reset_reasoning(self, branch_id: str) -> None:
        state = self._branches.get(branch_id)
        if state is not None:
            state.reasoning_fp = ""
            state.reasoning_streak = 0

    def reset_turn(self, branch_id: str, turn: int) -> None:
        state = self._branches.get(branch_id)
        if state is not None:
            state.turn_calls.pop(turn, None)

    def _oscillation_tail(
        self, state: _BranchState, cycles: int,
    ) -> Optional[tuple[str, str]]:
        needed = cycles * 2
        if cycles < 1 or len(state.history) < needed:
            return None
        tail = list(state.history)[-needed:]
        first = tail[0]
        second = tail[1]
        if first == second:
            return None
        for index, entry in enumerate(tail):
            expected = first if index % 2 == 0 else second
            if entry != expected:
                return None
        return first[0], second[0]

    def _increment_tool_calls(
        self, state: _BranchState, *, turn: Optional[int], count: int,
    ) -> Optional[str]:
        if count <= 0:
            return None
        state.tool_calls += count
        if turn is not None:
            state.turn_calls[turn] = state.turn_calls.get(turn, 0) + count
        if (
            turn is not None
            and self.max_tool_calls_per_turn > 0
            and state.turn_calls[turn] > self.max_tool_calls_per_turn
        ):
            return (
                f"tool call flood detected (turn {turn}: {state.turn_calls[turn]} calls "
                f"exceeds per-turn cap {self.max_tool_calls_per_turn})"
            )
        if (
            self.max_tool_calls_per_branch > 0
            and state.tool_calls > self.max_tool_calls_per_branch
        ):
            return (
                f"tool call flood detected (branch total {state.tool_calls} calls "
                f"exceeds per-branch cap {self.max_tool_calls_per_branch})"
            )
        return None

    def record_tool_call(
        self,
        task_id: str,
        branch_id: str,
        *,
        turn: Optional[int] = None,
        count: int = 1,
    ) -> WatchdogEvent:
        """Account for tool calls and kill when per-turn/per-branch caps are exceeded."""
        state = self._branch(branch_id)
        flood_reason = self._increment_tool_calls(state, turn=turn, count=max(0, int(count)))
        if flood_reason is not None:
            return WatchdogEvent(
                task_id=task_id,
                branch_id=branch_id,
                layer=2,
                action=WatchdogAction.KILL_BRANCH,
                reason=flood_reason,
                repeat_count=state.turn_calls.get(turn, 0) if turn is not None else state.tool_calls,
                idle_turns=state.idle_turns,
            )
        return WatchdogEvent(
            task_id=task_id,
            branch_id=branch_id,
            layer=2,
            action=WatchdogAction.ALLOW,
            reason="ok",
            repeat_count=state.turn_calls.get(turn, 0) if turn is not None else state.tool_calls,
            idle_turns=state.idle_turns,
        )

    def record_action(
        self,
        task_id: str,
        branch_id: str,
        tool: str,
        args: Any,
        output_prefix: str = "",
        *,
        has_progress: bool = False,
        elapsed_seconds: float = 0.0,
        allocated_seconds: Optional[float] = None,
        advance_idle: bool = True,
        turn: Optional[int] = None,
    ) -> WatchdogEvent:
        state = self._branch(branch_id)
        if allocated_seconds is not None and elapsed_seconds > allocated_seconds:
            return WatchdogEvent(
                task_id=task_id,
                branch_id=branch_id,
                layer=2,
                action=WatchdogAction.KILL_BRANCH,
                reason=f"tier time budget exhausted ({elapsed_seconds:.1f}s > {allocated_seconds:.1f}s)",
                idle_turns=state.idle_turns,
            )

        fp = action_fingerprint(tool, args, output_prefix)
        near_fp = near_action_fingerprint(tool, args, output_prefix)

        flood_reason = self._increment_tool_calls(state, turn=turn, count=1)
        if flood_reason is not None:
            return WatchdogEvent(
                task_id=task_id,
                branch_id=branch_id,
                layer=2,
                action=WatchdogAction.KILL_BRANCH,
                reason=flood_reason,
                fingerprint=fp,
                repeat_count=state.turn_calls.get(turn, 0) if turn is not None else state.tool_calls,
                idle_turns=state.idle_turns,
            )

        if state.exact_fp == fp:
            state.exact_streak += 1
        else:
            state.exact_fp = fp
            state.exact_streak = 1
        repeats = state.exact_streak

        if state.near_fp == near_fp:
            state.near_streak += 1
        else:
            state.near_fp = near_fp
            state.near_streak = 1
        near_repeats = state.near_streak

        state.history.append((tool, fp))

        if advance_idle:
            if has_progress:
                state.idle_turns = 0
            else:
                state.idle_turns += 1
        idle = state.idle_turns

        # P1: exact-repeat unchanged-output loop (consecutive; changed output resets).
        if repeats >= self.kill_repeats:
            return WatchdogEvent(
                task_id=task_id,
                branch_id=branch_id,
                layer=1,
                action=WatchdogAction.KILL_BRANCH,
                reason=f"action loop detected ({repeats} identical repeats of {tool})",
                fingerprint=fp,
                repeat_count=repeats,
                idle_turns=idle,
            )

        # P2: oscillation/alternating loop A,B,A,B,... with unchanged outputs.
        osc = self._oscillation_tail(state, self.oscillation_cycles)
        if osc is not None:
            tool_a, tool_b = osc
            return WatchdogEvent(
                task_id=task_id,
                branch_id=branch_id,
                layer=1,
                action=WatchdogAction.KILL_BRANCH,
                reason=(
                    "oscillation loop detected (A-B-A-B-A-B with unchanged output, "
                    f"tools {tool_a}/{tool_b}, {self.oscillation_cycles} cycles)"
                ),
                fingerprint=fp,
                repeat_count=self.oscillation_cycles,
                idle_turns=idle,
            )

        # P3: near-duplicate normalized action loop.
        if near_repeats >= self.near_duplicate_kill_repeats:
            return WatchdogEvent(
                task_id=task_id,
                branch_id=branch_id,
                layer=1,
                action=WatchdogAction.KILL_BRANCH,
                reason=(
                    f"near-duplicate action loop detected ({near_repeats}/"
                    f"{self.near_duplicate_kill_repeats} normalized repeats of {tool})"
                ),
                fingerprint=near_fp,
                repeat_count=near_repeats,
                idle_turns=idle,
            )

        if advance_idle and idle >= self.max_idle_turns:
            return WatchdogEvent(
                task_id=task_id,
                branch_id=branch_id,
                layer=2,
                action=WatchdogAction.KILL_BRANCH,
                reason=f"mechanical stagnation: {idle} idle turns without state delta",
                fingerprint=fp,
                repeat_count=repeats,
                idle_turns=idle,
            )

        if repeats >= self.warn_repeats:
            return WatchdogEvent(
                task_id=task_id,
                branch_id=branch_id,
                layer=1,
                action=WatchdogAction.WARN,
                reason=f"repeated identical action ({repeats}/{self.kill_repeats} for {tool})",
                fingerprint=fp,
                repeat_count=repeats,
                idle_turns=idle,
            )

        osc_warn = None
        if self.oscillation_warn_cycles is not None:
            osc_warn = self._oscillation_tail(state, self.oscillation_warn_cycles)
        if osc_warn is not None:
            tool_a, tool_b = osc_warn
            return WatchdogEvent(
                task_id=task_id,
                branch_id=branch_id,
                layer=1,
                action=WatchdogAction.WARN,
                reason=(
                    "oscillation loop warning (alternating A-B calls with unchanged output, "
                    f"tools {tool_a}/{tool_b}, {self.oscillation_warn_cycles} cycles)"
                ),
                fingerprint=fp,
                repeat_count=self.oscillation_warn_cycles,
                idle_turns=idle,
            )

        if near_repeats >= self.near_duplicate_warn_repeats:
            return WatchdogEvent(
                task_id=task_id,
                branch_id=branch_id,
                layer=1,
                action=WatchdogAction.WARN,
                reason=(
                    f"repeated near-duplicate action ({near_repeats}/"
                    f"{self.near_duplicate_kill_repeats} normalized repeats of {tool})"
                ),
                fingerprint=near_fp,
                repeat_count=near_repeats,
                idle_turns=idle,
            )

        return WatchdogEvent(
            task_id=task_id,
            branch_id=branch_id,
            layer=2,
            action=WatchdogAction.ALLOW,
            reason="ok",
            fingerprint=fp,
            repeat_count=repeats,
            idle_turns=idle,
        )

    def _update_reasoning(
        self, state: _BranchState, reasoning: str,
    ) -> tuple[WatchdogAction, str, str, int]:
        normalized = _normalize_whitespace(str(reasoning))
        if len(normalized) < self.reasoning_min_chars:
            state.reasoning_fp = ""
            state.reasoning_streak = 0
            return WatchdogAction.ALLOW, "ok", "", 0
        fp = hashlib.sha256(normalized.encode("utf-8", errors="replace")).hexdigest()
        if state.reasoning_fp == fp:
            state.reasoning_streak += 1
        else:
            state.reasoning_fp = fp
            state.reasoning_streak = 1
        streak = state.reasoning_streak
        if streak >= self.reasoning_repeat_kill:
            return (
                WatchdogAction.KILL_BRANCH,
                (
                    "reasoning copy-loop detected (identical reasoning repeated "
                    f"{streak} turns in a row); reset_reasoning and change approach"
                ),
                fp,
                streak,
            )
        if streak >= 2:
            return (
                WatchdogAction.WARN,
                (
                    "reasoning copy-loop detected (identical reasoning repeated "
                    f"{streak} turns in a row); reset_reasoning and change approach"
                ),
                fp,
                streak,
            )
        return WatchdogAction.ALLOW, "ok", fp, streak

    def record_reasoning(
        self,
        task_id: str,
        branch_id: str,
        reasoning: str,
        *,
        turn: Optional[int] = None,
    ) -> WatchdogEvent:
        """Track normalized model reasoning and detect verbatim copy-loops."""
        state = self._branch(branch_id)
        action, reason, fp, streak = self._update_reasoning(state, reasoning)
        return WatchdogEvent(
            task_id=task_id,
            branch_id=branch_id,
            layer=1,
            action=action,
            reason=reason,
            fingerprint=fp,
            repeat_count=streak,
            idle_turns=state.idle_turns,
        )

    def record_turn(
        self,
        task_id: str,
        branch_id: str,
        *,
        has_progress: bool = False,
        elapsed_seconds: float = 0.0,
        allocated_seconds: Optional[float] = None,
        reasoning: Optional[str] = None,
    ) -> WatchdogEvent:
        """Advance the mechanical stagnation counter once per model turn."""
        state = self._branch(branch_id)
        if allocated_seconds is not None and elapsed_seconds > allocated_seconds:
            return WatchdogEvent(
                task_id=task_id,
                branch_id=branch_id,
                layer=2,
                action=WatchdogAction.KILL_BRANCH,
                reason=f"tier time budget exhausted ({elapsed_seconds:.1f}s > {allocated_seconds:.1f}s)",
                idle_turns=state.idle_turns,
            )
        reasoning_action = WatchdogAction.ALLOW
        reasoning_reason = "ok"
        reasoning_fp = ""
        reasoning_streak = 0
        if reasoning is not None:
            reasoning_action, reasoning_reason, reasoning_fp, reasoning_streak = (
                self._update_reasoning(state, reasoning)
            )
        if has_progress:
            state.idle_turns = 0
        else:
            state.idle_turns += 1
        idle = state.idle_turns
        if reasoning_action == WatchdogAction.KILL_BRANCH:
            return WatchdogEvent(
                task_id=task_id,
                branch_id=branch_id,
                layer=1,
                action=WatchdogAction.KILL_BRANCH,
                reason=reasoning_reason,
                fingerprint=reasoning_fp,
                repeat_count=reasoning_streak,
                idle_turns=idle,
            )
        if idle >= self.max_idle_turns:
            return WatchdogEvent(
                task_id=task_id,
                branch_id=branch_id,
                layer=2,
                action=WatchdogAction.KILL_BRANCH,
                reason=f"mechanical stagnation: {idle} idle turns without state delta",
                idle_turns=idle,
            )
        if reasoning_action == WatchdogAction.WARN:
            return WatchdogEvent(
                task_id=task_id,
                branch_id=branch_id,
                layer=1,
                action=WatchdogAction.WARN,
                reason=reasoning_reason,
                fingerprint=reasoning_fp,
                repeat_count=reasoning_streak,
                idle_turns=idle,
            )
        return WatchdogEvent(
            task_id=task_id,
            branch_id=branch_id,
            layer=2,
            action=WatchdogAction.ALLOW,
            reason="ok",
            fingerprint=reasoning_fp,
            repeat_count=reasoning_streak,
            idle_turns=idle,
        )

    def record_error(
        self,
        task_id: str,
        branch_id: str,
        *,
        status_code: Optional[int] = None,
        message: str = "",
    ) -> WatchdogEvent:
        state = self._branch(branch_id)
        kind = classify_error(status_code=status_code, message=message)
        norm_message = _normalize_whitespace(str(message)).lower()
        message_digest = hashlib.sha256(
            norm_message.encode("utf-8", errors="replace"),
        ).hexdigest()
        signature = (kind.value, status_code, message_digest)
        state.error_counts[signature] = state.error_counts.get(signature, 0) + 1
        if state.error_sig == signature:
            state.error_streak += 1
        else:
            state.error_sig = signature
            state.error_streak = 1
        error_streak = state.error_streak
        error_fp = hashlib.sha256(
            f"{signature[0]}\x1f{status_code}\x1f{message_digest}".encode("utf-8"),
        ).hexdigest()
        status_part = f" status={status_code}" if status_code is not None else ""

        if kind in (ErrorKind.PERMANENT_POLICY, ErrorKind.PERMANENT_ENV):
            return WatchdogEvent(
                task_id=task_id,
                branch_id=branch_id,
                layer=3,
                action=WatchdogAction.KILL_BRANCH,
                reason=f"permanent error ({kind.value}){status_part}",
                fingerprint=error_fp,
                repeat_count=error_streak,
                idle_turns=state.idle_turns,
                error_kind=kind,
            )

        if kind == ErrorKind.FATAL:
            if error_streak >= self.error_loop_kill_repeats:
                return WatchdogEvent(
                    task_id=task_id,
                    branch_id=branch_id,
                    layer=3,
                    action=WatchdogAction.KILL_BRANCH,
                    reason=(
                        f"repeated error loop detected (identical {kind.value} error "
                        f"{error_streak}x{status_part})"
                    ),
                    fingerprint=error_fp,
                    repeat_count=error_streak,
                    idle_turns=state.idle_turns,
                    error_kind=kind,
                )
            return WatchdogEvent(
                task_id=task_id,
                branch_id=branch_id,
                layer=3,
                action=WatchdogAction.WARN,
                reason=(
                    f"fatal error ({kind.value}){status_part}; repeated error loop "
                    f"{error_streak}/{self.error_loop_kill_repeats}"
                ),
                fingerprint=error_fp,
                repeat_count=error_streak,
                idle_turns=state.idle_turns,
                error_kind=kind,
            )

        # Transient errors keep the existing exponential backoff retry budget.
        state.transient_retries += 1
        attempt = state.transient_retries
        if attempt > self.transient_max_retries:
            return WatchdogEvent(
                task_id=task_id,
                branch_id=branch_id,
                layer=3,
                action=WatchdogAction.KILL_BRANCH,
                reason=f"transient retry budget exhausted ({attempt - 1}/{self.transient_max_retries})",
                fingerprint=error_fp,
                repeat_count=attempt,
                idle_turns=state.idle_turns,
                error_kind=kind,
            )
        delay = self.backoff_base_seconds * (2 ** (attempt - 1))
        return WatchdogEvent(
            task_id=task_id,
            branch_id=branch_id,
            layer=3,
            action=WatchdogAction.BACKOFF,
            reason=f"transient error retry {attempt}/{self.transient_max_retries} (backoff {delay:.1f}s)",
            fingerprint=error_fp,
            repeat_count=attempt,
            idle_turns=state.idle_turns,
            error_kind=kind,
        )
