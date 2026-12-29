"""Typed domain dataclasses and enums for the v3 multi-platform bounty pipeline."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Mapping, Optional


def utc_now() -> datetime:
    """Return a timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


def utc_cost_time(stamp: datetime) -> datetime:
    if stamp.tzinfo is None:
        return stamp.replace(tzinfo=timezone.utc)
    return stamp.astimezone(timezone.utc)


class TaskStatus(str, Enum):
    PENDING = "pending"
    QUEUED = "queued"
    PROVISIONING = "provisioning"
    READY = "ready"
    RUNNING = "running"
    VALIDATING = "validating"
    DONE = "done"
    TRIAGE = "triage"
    NEEDS_PIVOT = "needs_pivot"
    BLOCKED = "blocked"
    FAILED = "failed"
    ARCHIVED = "archived"


class Role(str, Enum):
    SCOUT = "scout"
    BROWSER_WORKER = "browser_worker"
    LEAD_ANALYST = "lead_analyst"
    PLANNER = "planner"
    RESEARCHER = "researcher"
    FIXER = "fixer"
    REPORT_WRITER = "report_writer"
    REVIEWER = "reviewer"
    SECOND_OPINION = "second_opinion"
    SUBMITTER = "submitter"


class BudgetTier(str, Enum):
    TIER_0 = "tier_0"
    TIER_1 = "tier_1"
    TIER_2 = "tier_2"
    TIER_3 = "tier_3"


class WatchdogAction(str, Enum):
    ALLOW = "allow"
    WARN = "warn"
    BACKOFF = "backoff"
    KILL_BRANCH = "kill_branch"
    PIVOT = "pivot"
    ABORT = "abort"


class ErrorKind(str, Enum):
    TRANSIENT = "transient"
    PERMANENT_POLICY = "permanent_policy"
    PERMANENT_ENV = "permanent_env"
    FATAL = "fatal"


@dataclass(frozen=True)
class ScopeAsset:
    """Normalized in-scope asset across any bounty platform."""

    platform: str
    program_handle: str
    asset_type: str  # http | source | contract | mobile | other
    identifier: str
    origin: str = ""
    paths: tuple[str, ...] = ()
    excluded_paths: tuple[str, ...] = ()
    ref: str = ""
    bounty_eligible: bool = False
    max_severity: str = ""
    instruction: str = ""
    first_seen_at: Optional[datetime] = None
    last_seen_at: Optional[datetime] = None

    @property
    def asset_key(self) -> str:
        return f"{self.platform}:{self.program_handle}:{self.asset_type}:{self.identifier}"


@dataclass(frozen=True)
class ScopeDiff:
    """Detected asset additions, removals, or modifications between sync snapshots."""

    program_key: str
    added: tuple[ScopeAsset, ...] = ()
    removed: tuple[ScopeAsset, ...] = ()
    changed: tuple[ScopeAsset, ...] = ()
    recorded_at: datetime = field(default_factory=utc_now)


@dataclass(frozen=True)
class ProgramSummary:
    """Platform-neutral summary of a bounty program."""

    platform: str
    handle: str
    name: str
    program_url: str
    policy_url: str
    submission_state: str = "open"
    offers_bounties: bool = False
    resolved_report_count: int = 0
    max_payout: int = 0
    payout_currency: str = "USD"
    has_live_surface: bool = False
    has_source: bool = False
    updated_at: Optional[datetime] = None

    @property
    def program_key(self) -> str:
        return f"{self.platform}:{self.handle}"


@dataclass(frozen=True)
class ProgramDetail:
    """Verified full program specification and normalized scope."""

    summary: ProgramSummary
    policy_text: str = ""
    policy_evidence: str = ""
    cash_paying: bool = False
    cash_bounty_verified: bool = False
    allow_active_testing: bool = False
    accepted_payout_currencies: tuple[str, ...] = ("USD", "EUR", "GBP", "USDC", "USDT")
    rate_limits: Mapping[str, Any] = field(default_factory=dict)
    required_headers: Mapping[str, str] = field(default_factory=dict)
    exclusions: tuple[str, ...] = ()
    assets: tuple[ScopeAsset, ...] = ()
    verified_at: Optional[datetime] = None
    scope_hash: str = ""

    @property
    def program_key(self) -> str:
        return self.summary.program_key


@dataclass(frozen=True)
class PayabilityVerdict:
    """Result of deterministic cash, disclaimer, currency, and SLSA screening."""

    eligible: bool
    reason: str
    platform: str
    handle: str
    payout_confidence: str = "flag"
    max_payout: int = 0
    code_only_downgrade: Optional[str] = None
    accepted_currency: Optional[str] = None
    disclaimers: tuple[str, ...] = ()
    app_logic_eligible: bool = True


@dataclass
class CaseRecord:
    """Durable research case tied to a canonical program key."""

    case_id: str
    program_key: str
    workspace_path: str
    scope_hash: str
    status: str = "active"
    synthetic: bool = False
    created_at: datetime = field(default_factory=utc_now)
    updated_at: datetime = field(default_factory=utc_now)
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class TaskRecord:
    """Atomic state-machine task record stored in SQLite WAL."""

    task_id: str
    case_id: str
    role: Role
    status: TaskStatus = TaskStatus.PENDING
    assignee: str = ""
    idempotency_key: str = ""
    workspace_kind: str = "dir"
    workspace_path: str = ""
    parent_id: Optional[str] = None
    priority: int = 0
    ev_score: float = 0.0
    budget_tier: BudgetTier = BudgetTier.TIER_0
    allocated_seconds: int = 420
    max_turns: int = 12
    turns_used: int = 0
    worker_pid: Optional[int] = None
    worker_started_at: Optional[int] = None
    last_heartbeat_at: Optional[datetime] = None
    attempt: int = 0
    last_error: Optional[str] = None
    created_at: datetime = field(default_factory=utc_now)
    updated_at: datetime = field(default_factory=utc_now)


@dataclass
class Hypothesis:
    """Structured hypothesis entry in checklist.json."""

    id: str
    statement: str
    approach: str = ""
    target_asset: str = ""
    sink: str = ""
    entry_point: str = ""
    status: str = "untested"  # untested | testing | confirmed | falsified | blocked | won_t_pursue | note | half_finding
    evidence_refs: list[str] = field(default_factory=list)
    chain_refs: list[str] = field(default_factory=list)
    next_step: str = ""
    branch_id: Optional[str] = None
    updated_at: datetime = field(default_factory=utc_now)


@dataclass
class StrategyBranch:
    """Single bounded exploration branch within a case."""

    branch_id: str
    case_id: str
    hypothesis_id: str
    title: str
    status: str = "active"
    turns_spent: int = 0
    max_turns: int = 12
    tier: BudgetTier = BudgetTier.TIER_0
    summary: str = ""
    pruned_context: str = ""
    created_at: datetime = field(default_factory=utc_now)
    closed_at: Optional[datetime] = None


@dataclass
class FindingRecord:
    """Validated vulnerability finding packet."""

    finding_id: str
    case_id: str
    title: str
    asset: str
    scope_entry: str
    severity: str
    summary: str
    confirmed_impact: str
    reproduction_steps: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    duplicate_check: dict[str, Any] = field(default_factory=dict)
    bounty_eligible: bool = False
    fix_attached: bool = False
    created_at: datetime = field(default_factory=utc_now)


@dataclass
class ReviewRecord:
    """Independent reviewer verification verdict."""

    case_id: str
    finding_id: str
    reviewer: str
    reviewer_family: str
    verdict: str  # pass | fail
    independent: bool
    independent_reproduction: bool
    scope_confirmed: bool
    duplicate_check_confirmed: bool
    evidence_confirmed: bool
    notes: str
    reviewed_at: datetime = field(default_factory=utc_now)


@dataclass
class ApprovalRecord:
    """Single-use, scope-hash-bound owner approval for public report submission."""

    approval_id: str
    case_id: str
    finding_id: str
    approver: str
    action: str
    approved: bool
    consumed: bool
    scope_hash: str
    approved_at: datetime = field(default_factory=utc_now)


@dataclass(frozen=True)
class WatchdogEvent:
    """Structured event emitted by the 3-layer watchdog."""

    task_id: str
    branch_id: str
    layer: int
    action: WatchdogAction
    reason: str
    fingerprint: str = ""
    repeat_count: int = 0
    idle_turns: int = 0
    error_kind: Optional[ErrorKind] = None
    timestamp: datetime = field(default_factory=utc_now)


@dataclass(frozen=True)
class CostEntry:
    """Per-call LLM token & USD ledger record."""

    entry_id: str
    case_id: str
    task_id: str
    role: str
    provider: str
    model: str
    family: str
    input_tokens: int = 0
    output_tokens: int = 0
    cached_tokens: int = 0
    cost_usd: float = 0.0
    latency_ms: float = 0.0
    created_at: datetime = field(default_factory=utc_now)


@dataclass(frozen=True)
class NotificationEvent:
    """Receipt-acked outbox event."""

    event_id: str
    kind: str
    fingerprint: str
    payload: Mapping[str, Any]
    status: str = "pending"
    execution_id: Optional[str] = None
    created_at: datetime = field(default_factory=utc_now)
    sent_at: Optional[datetime] = None
    acked_at: Optional[datetime] = None
