"""Goal-driven autonomy primitives with a deterministic stop engine."""

from bounty_hunter.autonomy.goal_loop import (
    GoalContext,
    GoalOutcome,
    GoalSpec,
    IterationResult,
    derive_assessment,
    render_settlement_md,
    run_goal_hunt,
    utc_now,
    verify_finding_paths,
)
from bounty_hunter.autonomy.stop_engine import (
    OPERATOR_HANDOFF_MARKER,
    Assessment,
    StopDecision,
    StopEngine,
)

__all__ = [
    "Assessment",
    "GoalContext",
    "GoalOutcome",
    "GoalSpec",
    "IterationResult",
    "OPERATOR_HANDOFF_MARKER",
    "StopDecision",
    "StopEngine",
    "derive_assessment",
    "render_settlement_md",
    "run_goal_hunt",
    "utc_now",
    "verify_finding_paths",
]
