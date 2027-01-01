"""Deterministic, code-owned stop engine for goal-driven autonomous hunts.

The stop engine is pure with respect to I/O: callers pass in the current
assessment/iteration facts and the prior ``StopDecision`` history, and the
engine derives all streak counters from that history.  Model self-assessment
can never finish a goal without durable, already-verified evidence.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional, Sequence

ASSESSMENT_STATUSES: frozenset[str] = frozenset({"continue", "pivot", "done", "blocked"})
DECISION_ACTIONS: frozenset[str] = frozenset({"continue", "pivot", "act", "done", "blocked"})

OPERATOR_HANDOFF_MARKER = "OPERATOR_HANDOFF_REQUIRED"


@dataclass
class Assessment:
    """Model/runner self-assessment for a single iteration."""

    status: str
    summary: str = ""
    next_focus: str = ""
    new_evidence: bool = False
    findings: tuple[str, ...] = ()
    confidence: Optional[float] = None

    def __post_init__(self) -> None:
        if self.status not in ASSESSMENT_STATUSES:
            raise ValueError(f"invalid assessment status: {self.status!r}")
        if not isinstance(self.findings, tuple):
            self.findings = tuple(self.findings or ())
        if self.confidence is not None:
            self.confidence = float(self.confidence)


@dataclass
class StopDecision:
    """A deterministic stop/steer decision produced by ``StopEngine``."""

    action: str
    reason: str
    iteration: int
    focus: str = ""
    force_settlement: bool = False
    settlement_required: bool = False
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.action not in DECISION_ACTIONS:
            raise ValueError(f"invalid stop decision action: {self.action!r}")

    @property
    def is_terminal(self) -> bool:
        return self.action in {"done", "blocked"}

    @property
    def should_stop(self) -> bool:
        return self.is_terminal

    @property
    def requires_settlement(self) -> bool:
        return bool(self.settlement_required or self.force_settlement)

    @property
    def operator_handoff(self) -> bool:
        return bool(self.metadata.get("operator_handoff"))


@dataclass(frozen=True)
class StopEngine:
    """Configurable deterministic rule engine.

    Thresholds are inclusive: once a consecutive streak reaches the configured
    maximum, the corresponding rule fires.  ``max_no_action`` bounds repeated
    zero-action iterations after the hard floor has already forced ``act``.
    """

    max_iterations: int = 12
    max_no_action: int = 2
    max_stagnation: int = 3
    max_unparseable: int = 2
    max_same_focus: int = 3
    max_blocked: int = 2
    require_evidence_for_done: bool = True

    def __post_init__(self) -> None:
        for name in (
            "max_iterations",
            "max_no_action",
            "max_stagnation",
            "max_unparseable",
            "max_same_focus",
            "max_blocked",
        ):
            if int(getattr(self, name)) <= 0:
                raise ValueError(f"{name} must be positive")

    def evaluate(
        self,
        *,
        iteration: int,
        assessment: Optional[Assessment] = None,
        actions_taken: int = 0,
        durable_findings: int = 0,
        history: Sequence[StopDecision] = (),
        budget_exhausted: bool = False,
        settlement_written: bool = False,
        blocked: bool = False,
        focus: Optional[str] = None,
        new_evidence: Optional[bool] = None,
    ) -> StopDecision:
        """Evaluate one iteration. Pure/deterministic: no I/O or mutation."""

        iteration = int(iteration)
        actions_taken = int(actions_taken)
        durable_findings = int(durable_findings)
        prev = history[-1] if history else None
        prev_meta = prev.metadata if prev is not None else {}

        prev_no_action = int(prev_meta.get("no_action_streak", 0))
        prev_stagnation = int(prev_meta.get("stagnation_streak", 0))
        prev_unparseable = int(prev_meta.get("unparseable_streak", 0))
        prev_focus_streak = int(prev_meta.get("focus_streak", 0))
        prev_blocked = int(prev_meta.get("blocked_streak", 0))
        last_focus = str(prev_meta.get("focus", "") or "")

        if focus is None:
            focus_text = assessment.next_focus if assessment is not None else ""
        else:
            focus_text = focus
        focus_text = str(focus_text or "").strip()

        unparseable = assessment is None
        effective_new_evidence = (
            bool(assessment.new_evidence) if assessment is not None else False
        )
        if new_evidence is not None:
            effective_new_evidence = bool(new_evidence)

        no_action_streak = prev_no_action + 1 if actions_taken <= 0 else 0
        stagnation_streak = 0 if effective_new_evidence else prev_stagnation + 1
        unparseable_streak = prev_unparseable + 1 if unparseable else 0
        focus_streak = (
            prev_focus_streak + 1
            if focus_text and focus_text == last_focus
            else (1 if focus_text else 0)
        )
        blocked_streak = prev_blocked + 1 if blocked else 0

        base_meta: dict[str, Any] = {
            "actions_taken": actions_taken,
            "blocked": bool(blocked),
            "blocked_streak": blocked_streak,
            "budget_exhausted": bool(budget_exhausted),
            "durable_findings": durable_findings,
            "focus": focus_text,
            "focus_streak": focus_streak,
            "new_evidence": effective_new_evidence,
            "no_action_streak": no_action_streak,
            "settlement_written": bool(settlement_written),
            "stagnation_streak": stagnation_streak,
            "unparseable_streak": unparseable_streak,
        }

        def decide(
            action: str,
            reason: str,
            *,
            force_settlement: bool = False,
            settlement_required: bool = False,
            extra: Optional[dict[str, Any]] = None,
        ) -> StopDecision:
            meta = dict(base_meta)
            if extra:
                meta.update(extra)
            return StopDecision(
                action=action,
                reason=reason,
                iteration=iteration,
                focus=focus_text,
                force_settlement=force_settlement,
                settlement_required=settlement_required,
                metadata=meta,
            )

        def handoff(reason: str, *, code: str) -> StopDecision:
            return decide(
                "blocked",
                reason,
                settlement_required=True,
                extra={
                    "operator_handoff": True,
                    "operator_handoff_marker": OPERATOR_HANDOFF_MARKER,
                    "operator_handoff_code": code,
                },
            )

        # 1. Explicit blocked assessment is an immediate operator handoff.
        if assessment is not None and assessment.status == "blocked":
            detail = assessment.summary.strip() or "goal reported blocked"
            return handoff(
                f"explicit blocked assessment: {detail} ({OPERATOR_HANDOFF_MARKER})",
                code="explicit_blocked",
            )

        # 2. Repeated blocked runner signals escalate to handoff.
        if blocked and blocked_streak >= self.max_blocked:
            return handoff(
                f"repeated blocked signal ({blocked_streak}/{self.max_blocked})"
                f" ({OPERATOR_HANDOFF_MARKER})",
                code="repeated_blocked",
            )

        # 3. Budget/wall/max-iteration stops force one settlement pass first.
        forced_cause = None
        if budget_exhausted:
            forced_cause = "budget_exhausted"
        elif self.max_iterations > 0 and iteration >= self.max_iterations:
            forced_cause = "max_iterations"
        if forced_cause is not None:
            if settlement_written:
                return decide(
                    "done",
                    f"{forced_cause} reached after forced settlement was written",
                    force_settlement=True,
                    settlement_required=True,
                    extra={"stop_cause": forced_cause, "forced_settlement": True},
                )
            return decide(
                "act",
                f"{forced_cause} reached; forced settlement pass required before stop",
                force_settlement=True,
                settlement_required=True,
                extra={"stop_cause": forced_cause, "forced_settlement": True},
            )

        # 4. Unparseable assessment cap.
        if unparseable and unparseable_streak >= self.max_unparseable:
            return handoff(
                f"unparseable assessment cap reached "
                f"({unparseable_streak}/{self.max_unparseable})"
                f" ({OPERATOR_HANDOFF_MARKER})",
                code="unparseable_cap",
            )

        # 5. Hard floor: an iteration with zero tool actions must act.
        if actions_taken <= 0:
            if no_action_streak >= self.max_no_action:
                return handoff(
                    f"no-action cap reached ({no_action_streak}/{self.max_no_action})"
                    f" ({OPERATOR_HANDOFF_MARKER})",
                    code="no_action_cap",
                )
            return decide(
                "act",
                "hard floor: zero tool actions taken; action is required",
                extra={"hard_floor": True},
            )

        # 6. Model-claimed done requires durable, verified evidence.
        rejected_done = False
        if assessment is not None and assessment.status == "done":
            evidenced = durable_findings > 0 and effective_new_evidence
            if (not self.require_evidence_for_done) or evidenced:
                return decide(
                    "done",
                    f"done accepted with durable evidence "
                    f"(durable_findings={durable_findings}, new_evidence="
                    f"{str(effective_new_evidence).lower()})",
                    settlement_required=True,
                    extra={"evidenced_done": True},
                )
            rejected_done = True

        # 7. Explicit pivot request, stagnation, or repeated focus -> pivot.
        if assessment is not None and assessment.status == "pivot":
            reason = f"pivot requested: {assessment.summary.strip() or 'change focus'}"
            if rejected_done:
                reason = (
                    f"unevidenced done rejected "
                    f"(durable_findings={durable_findings}, new_evidence="
                    f"{str(effective_new_evidence).lower()}); {reason}"
                )
            return decide(
                "pivot",
                reason,
                extra={"rejected_done": rejected_done, "pivot_reason": "requested"},
            )
        if stagnation_streak >= self.max_stagnation:
            reason = (
                f"stagnation reached ({stagnation_streak}/{self.max_stagnation})"
                " without new evidence; pivot required"
            )
            if rejected_done:
                reason = (
                    f"unevidenced done rejected "
                    f"(durable_findings={durable_findings}, new_evidence="
                    f"{str(effective_new_evidence).lower()}); {reason}"
                )
            return decide(
                "pivot",
                reason,
                extra={"rejected_done": rejected_done, "pivot_reason": "stagnation"},
            )
        if focus_text and focus_streak >= self.max_same_focus:
            reason = (
                f"repeated focus ({focus_streak}/{self.max_same_focus}): "
                f"{focus_text!r}; pivot required"
            )
            if rejected_done:
                reason = (
                    f"unevidenced done rejected "
                    f"(durable_findings={durable_findings}, new_evidence="
                    f"{str(effective_new_evidence).lower()}); {reason}"
                )
            return decide(
                "pivot",
                reason,
                extra={"rejected_done": rejected_done, "pivot_reason": "repeated_focus"},
            )

        # 8. Default to continue, preserving explicit rejection reasons.
        if unparseable:
            return decide(
                "continue",
                f"assessment unparseable ({unparseable_streak}/{self.max_unparseable});"
                " continuing",
                extra={"unparseable": True},
            )
        if rejected_done:
            return decide(
                "continue",
                f"unevidenced done rejected (durable_findings={durable_findings},"
                f" new_evidence={str(effective_new_evidence).lower()}); continue"
                " gathering durable evidence",
                extra={"rejected_done": True},
            )
        summary = assessment.summary.strip() if assessment is not None else ""
        return decide(
            "continue",
            f"continue: {summary or 'iteration completed'}",
        )
