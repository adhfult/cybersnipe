"""Manual, approval-gated workflow-integrity checklist state machine.

Covers privacy requests, payment returns, email change, sibling-session trust,
and account lifecycle. Non-state-changing by default: refuses runnable/complete
transitions without explicit manual approval, tester-owned resources, redacted
evidence, verified required checks, successful cleanup, and no stop condition.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Mapping, Optional, Sequence

from bounty_hunter.tools.sdk.base import ToolSafetyError, redact_secrets

MAX_EVIDENCE_LEN = 300
MAX_STATE_DEPTH = 5
MAX_STATE_KEYS = 50
MAX_LIST_ITEMS = 20
MAX_CONFIRMATIONS = 20
MAX_IDENTIFIERS = 20

WORKFLOW_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_URL_RE = re.compile(r"https?://[^\s<>\"']+", re.I)
_KV_SECRET_RE = re.compile(
    r"(?i)((?:token|secret|password|passwd|session|csrf|auth|code|otp|api[_-]?key)"
    r"[\"']?\s*[:=]\s*[\"']?)([^\"'\s,&;]{3,})"
)
_LONG_TOKEN_RE = re.compile(r"\b[A-Za-z0-9_-]{24,}\b")
_SENSITIVE_KEY_RE = re.compile(
    r"(?i)(pass(?:word|wd)?|secret|token|cookie|session|auth|api[_-]?key|csrf|otp|pin|"
    r"code|card|cvv|iban|ssn|credential|private[_-]?key)"
)

REQUEST_TYPES = ("privacy_request", "payment_return", "email_change", "sibling_session_trust", "account_lifecycle")
REQUEST_TYPE_INFO: dict[str, dict[str, Any]] = {
    "privacy_request": {"state_changing": True, "requires_orders": False, "requires_payment_sandbox": False},
    "payment_return": {"state_changing": True, "requires_orders": True, "requires_payment_sandbox": True},
    "email_change": {"state_changing": True, "requires_orders": False, "requires_payment_sandbox": False},
    "sibling_session_trust": {"state_changing": True, "requires_orders": False, "requires_payment_sandbox": False},
    "account_lifecycle": {"state_changing": True, "requires_orders": False, "requires_payment_sandbox": False},
}

CHECKLIST_CATALOG: tuple[tuple[str, str], ...] = (
    ("request_type", "Confirm request type and that it targets a tester-owned resource"),
    ("confirmation", "Explicit confirmation step captured for the request/owner"),
    ("token_binding", "Confirmation token bound to the account/session/request"),
    ("expiry", "Token/request expiry enforced and verified"),
    ("replay", "Replaying the token/request after use is rejected"),
    ("step_up_auth", "Step-up authentication required before sensitive change"),
    ("audit_email_old_address", "Audit notification sent to the previous address"),
    ("session_invalidation", "Existing sessions invalidated or re-authenticated"),
)
CHECKLIST_KEYS = tuple(key for key, _ in CHECKLIST_CATALOG)
REQUIRED_CHECKS: dict[str, tuple[str, ...]] = {
    "privacy_request": CHECKLIST_KEYS,
    "payment_return": (
        "request_type", "confirmation", "token_binding", "expiry", "replay",
        "step_up_auth", "audit_email_old_address",
    ),
    "email_change": CHECKLIST_KEYS,
    "sibling_session_trust": (
        "request_type", "token_binding", "expiry", "replay", "step_up_auth",
        "session_invalidation",
    ),
    "account_lifecycle": CHECKLIST_KEYS,
}
STOP_CONDITIONS = frozenset(
    {
        "deletion_scheduled",
        "real_payment_captured",
        "email_changed_without_confirmation",
        "another_user_data_appears",
    }
)
STATUSES = frozenset({"draft", "ready", "running", "completed", "stopped"})


class WorkflowSafetyError(ToolSafetyError):
    """Invalid checklist input, evidence, transition, or policy."""


class ApprovalRequiredError(WorkflowSafetyError):
    """Manual approval and/or tester-owned resources are missing/invalid."""


class StopConditionError(WorkflowSafetyError):
    """A stop condition was triggered and blocks completion."""


def required_checks(request_type: str) -> tuple[str, ...]:
    if request_type not in REQUEST_TYPES:
        raise WorkflowSafetyError(f"unsupported request type: {request_type!r}")
    return REQUIRED_CHECKS[request_type]


def redact_workflow_text(value: Any, limit: int = MAX_EVIDENCE_LEN) -> str:
    """Collapse, redact secrets/emails/links/tokens, and bound text."""
    text = re.sub(r"\s+", " ", str(value if value is not None else "")).strip()
    text = redact_secrets(text)
    text = _URL_RE.sub("[REDACTED:LINK]", text)
    text = _EMAIL_RE.sub("[REDACTED:EMAIL]", text)
    text = _KV_SECRET_RE.sub(r"\1[REDACTED]", text)
    text = _LONG_TOKEN_RE.sub("[REDACTED:TOKEN]", text)
    return text[: max(1, min(int(limit), MAX_EVIDENCE_LEN))]


def sanitize_state(state: Any, *, depth: int = 0, seen: Optional[int] = None) -> Any:
    """Return a bounded redacted copy of a state snapshot for evidence output."""
    counter = [seen or 0]

    def walk(node: Any, level: int) -> Any:
        counter[0] += 1
        if counter[0] > MAX_STATE_KEYS * 5:
            return "[TRUNCATED]"
        if level > MAX_STATE_DEPTH:
            return "[TRUNCATED]"
        if isinstance(node, Mapping):
            out: dict[str, Any] = {}
            for index, (key, item) in enumerate(node.items()):
                if index >= MAX_STATE_KEYS:
                    out["_truncated"] = True
                    break
                name = str(key)[:64]
                if _SENSITIVE_KEY_RE.search(name):
                    out[name] = "[REDACTED]"
                else:
                    out[name] = walk(item, level + 1)
            return out
        if isinstance(node, (list, tuple)):
            items = list(node)[:MAX_LIST_ITEMS]
            if len(node) > MAX_LIST_ITEMS:
                return [walk(i, level + 1) for i in items] + ["[TRUNCATED]"]
            return [walk(i, level + 1) for i in items]
        if isinstance(node, str):
            return redact_workflow_text(node, 160)
        if isinstance(node, (bool, int, float)) or node is None:
            return node
        return redact_workflow_text(str(node), 80)

    return walk(state, depth)


def _parse_dt(value: Any, label: str) -> datetime:
    if isinstance(value, str):
        text = value.strip()
        if text.endswith(("Z", "z")):
            text = text[:-1] + "+00:00"
        try:
            value = datetime.fromisoformat(text)
        except ValueError as exc:
            raise WorkflowSafetyError(f"{label} is not ISO-8601") from exc
    if not isinstance(value, datetime):
        raise WorkflowSafetyError(f"{label} must be a timezone-aware datetime")
    if value.tzinfo is None:
        raise WorkflowSafetyError(f"{label} must carry a timezone")
    return value


def _clean_id(value: Any, label: str, *, limit: int = 128) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise WorkflowSafetyError(f"{label} must be a bounded nonempty string")
    if any(c in value for c in "\r\n\x00"):
        raise WorkflowSafetyError(f"{label} contains control characters")
    return value.strip()


@dataclass(frozen=True)
class ManualApproval:
    approved_by: str
    approval_id: str
    scope: str
    approved_at: datetime
    expires_at: Optional[datetime] = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "approved_by", _clean_id(self.approved_by, "approved_by"))
        object.__setattr__(self, "approval_id", _clean_id(self.approval_id, "approval_id"))
        object.__setattr__(self, "scope", _clean_id(self.scope, "scope"))
        object.__setattr__(self, "approved_at", _parse_dt(self.approved_at, "approved_at"))
        if self.expires_at is not None:
            object.__setattr__(self, "expires_at", _parse_dt(self.expires_at, "expires_at"))

    def check(self, *, workflow_id: str, request_type: str, now: Optional[datetime] = None) -> tuple[bool, str]:
        current = now or datetime.now(timezone.utc)
        if self.approved_at > current:
            return False, "approval_in_future"
        if self.expires_at is not None and current >= self.expires_at:
            return False, "approval_expired"
        allowed = {"*", workflow_id, request_type, f"workflow:{workflow_id}", f"request_type:{request_type}"}
        if self.scope not in allowed:
            return False, "approval_scope_mismatch"
        return True, "ok"

    def to_dict(self) -> dict[str, Any]:
        return {
            "approved_by": redact_workflow_text(self.approved_by, 80),
            "approval_id": redact_workflow_text(self.approval_id, 80),
            "scope": redact_workflow_text(self.scope, 80),
            "approved_at": self.approved_at.isoformat(),
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
        }


@dataclass(frozen=True)
class WorkflowResources:
    accounts: tuple[str, ...]
    mailboxes: tuple[str, ...]
    orders: tuple[str, ...] = ()
    payment_sandbox: bool = False

    def __post_init__(self) -> None:
        for key in ("accounts", "mailboxes", "orders"):
            raw = getattr(self, key)
            if not isinstance(raw, tuple):
                raw = tuple(raw)
                object.__setattr__(self, key, raw)
            if len(raw) > MAX_IDENTIFIERS:
                raise WorkflowSafetyError(f"resources.{key} exceeds {MAX_IDENTIFIERS} identifiers")
            cleaned: list[str] = []
            for item in raw:
                cleaned.append(_clean_id(item, f"resources.{key}[]", limit=64))
            object.__setattr__(self, key, tuple(cleaned))
        if not isinstance(self.payment_sandbox, bool):
            raise WorkflowSafetyError("resources.payment_sandbox must be a boolean")

    def owned_emails(self) -> set[str]:
        found = {item.lower() for item in self.mailboxes if "@" in item}
        for item in self.accounts:
            if "@" in item:
                found.add(item.lower())
        return found

    def to_dict(self) -> dict[str, Any]:
        return {
            "owned_accounts_count": len(self.accounts),
            "owned_mailboxes_count": len(self.mailboxes),
            "owned_orders_count": len(self.orders),
            "payment_sandbox": self.payment_sandbox,
        }


@dataclass(frozen=True)
class ChecklistItem:
    key: str
    description: str
    required: bool
    verified: bool = False
    evidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "description": self.description,
            "required": self.required,
            "verified": self.verified,
            "evidence": redact_workflow_text(self.evidence, MAX_EVIDENCE_LEN) if self.evidence else "",
        }


@dataclass(frozen=True)
class CleanupRecord:
    attempted: bool
    ok: bool
    detail: str = ""
    reference: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.attempted, bool) or not isinstance(self.ok, bool):
            raise WorkflowSafetyError("cleanup attempted/ok must be booleans")
        if not isinstance(self.detail, str) or len(self.detail) > 1000:
            raise WorkflowSafetyError("cleanup detail must be a bounded string")
        if not isinstance(self.reference, str) or len(self.reference) > 128:
            raise WorkflowSafetyError("cleanup reference must be a bounded string")
        object.__setattr__(self, "detail", redact_workflow_text(self.detail, MAX_EVIDENCE_LEN) if self.detail else "")
        object.__setattr__(self, "reference", redact_workflow_text(self.reference, 80) if self.reference else "")

    def to_dict(self) -> dict[str, Any]:
        return {
            "attempted": self.attempted,
            "ok": self.ok,
            "detail": self.detail,
            "reference": self.reference,
        }


@dataclass(frozen=True)
class StopCondition:
    code: str
    detail: str

    def __post_init__(self) -> None:
        if self.code not in STOP_CONDITIONS:
            raise WorkflowSafetyError(f"unknown stop condition: {self.code!r}")
        if not isinstance(self.detail, str) or len(self.detail) > 1000:
            raise WorkflowSafetyError("stop detail must be a bounded string")
        object.__setattr__(self, "detail", redact_workflow_text(self.detail, MAX_EVIDENCE_LEN))

    def to_dict(self) -> dict[str, Any]:
        return {"code": self.code, "detail": self.detail}


@dataclass(frozen=True)
class WorkflowPolicy:
    """Default is read-only/non-state-changing; callers must opt in explicitly."""

    allow_state_changes: bool = False
    require_manual_approval: bool = True
    require_tester_ownership: bool = True
    max_evidence_len: int = MAX_EVIDENCE_LEN

    def __post_init__(self) -> None:
        for key in ("allow_state_changes", "require_manual_approval", "require_tester_ownership"):
            if not isinstance(getattr(self, key), bool):
                raise WorkflowSafetyError(f"policy.{key} must be a boolean")
        if not isinstance(self.max_evidence_len, int) or isinstance(self.max_evidence_len, bool) or not (32 <= self.max_evidence_len <= MAX_EVIDENCE_LEN):
            raise WorkflowSafetyError(f"policy.max_evidence_len must be 32..{MAX_EVIDENCE_LEN}")


def _iter_scalar_items(node: Any, path: str = "", depth: int = 0, out: Optional[list[tuple[str, Any]]] = None) -> list[tuple[str, Any]]:
    if out is None:
        out = []
    if depth > 6 or len(out) >= 500:
        return out
    if isinstance(node, Mapping):
        for key, value in node.items():
            name = str(key)
            child = f"{path}.{name}" if path else name
            if isinstance(value, (Mapping, list, tuple)):
                _iter_scalar_items(value, child, depth + 1, out)
            else:
                out.append((child, value))
    elif isinstance(node, (list, tuple)):
        for index, value in enumerate(node[:50]):
            child = f"{path}[{index}]"
            if isinstance(value, (Mapping, list, tuple)):
                _iter_scalar_items(value, child, depth + 1, out)
            else:
                out.append((child, value))
    return out


def _truthy(value: Any) -> bool:
    if value is None or value is False:
        return False
    if isinstance(value, str):
        return bool(value.strip())
    return bool(value)


def _has_true_flag(node: Any, keys: set[str], depth: int = 0) -> bool:
    if depth > 6:
        return False
    if isinstance(node, Mapping):
        for key, value in node.items():
            if str(key).lower() in keys and _truthy(value):
                return True
            if isinstance(value, (Mapping, list, tuple)) and _has_true_flag(value, keys, depth + 1):
                return True
    elif isinstance(node, (list, tuple)):
        for item in node[:50]:
            if isinstance(item, (Mapping, list, tuple)) and _has_true_flag(item, keys, depth + 1):
                return True
    return False


def _iter_key_strings(node: Any, depth: int = 0):
    if depth > 6:
        return
    if isinstance(node, Mapping):
        for key, value in node.items():
            yield str(key), value
            if isinstance(value, (Mapping, list, tuple)):
                yield from _iter_key_strings(value, depth + 1)
    elif isinstance(node, (list, tuple)):
        for item in node[:50]:
            if isinstance(item, (Mapping, list, tuple)):
                yield from _iter_key_strings(item, depth + 1)


def _email_map(state: Any) -> dict[str, str]:
    out: dict[str, str] = {}
    if not isinstance(state, Mapping):
        return out
    for path, value in _iter_scalar_items(state):
        leaf = path.rsplit(".", 1)[-1].split("[", 1)[0].lower()
        if ("email" in leaf or leaf in {"mail", "contact"}) and isinstance(value, str):
            match = _EMAIL_RE.search(value.strip())
            if match:
                out[path] = match.group(0).lower()
    return out


def _all_emails(state: Any) -> set[str]:
    found: set[str] = set()
    if not isinstance(state, Mapping):
        return found
    for _path, value in _iter_scalar_items(state):
        if isinstance(value, str):
            found.update(m.group(0).lower() for m in _EMAIL_RE.finditer(value))
    return found


def _state_status_values(node: Any, depth: int = 0) -> list[str]:
    out: list[str] = []
    if depth > 6:
        return out
    for key, value in _iter_key_strings(node, depth):
        if key.lower() in {"status", "state", "account_status", "lifecycle_state"} and isinstance(value, str):
            out.append(value.strip().lower())
    return out


def detect_stop_conditions(
    state_before: Any,
    state_after: Any,
    *,
    items: Mapping[str, ChecklistItem],
    resources: Optional[WorkflowResources] = None,
) -> list[StopCondition]:
    """Deterministic stop-condition detection on raw (pre-redaction) states."""
    before = state_before if isinstance(state_before, Mapping) else {}
    after = state_after if isinstance(state_after, Mapping) else {}
    found: list[StopCondition] = []

    deletion_keys = {
        "deletion_scheduled", "scheduled_for_deletion", "delete_scheduled",
        "deletion_at", "deletion_date", "deletion_requested",
    }
    if _has_true_flag(after, deletion_keys) or any(
        status in {"deletion_scheduled", "scheduled_for_deletion", "pending_deletion"}
        for status in _state_status_values(after)
    ):
        found.append(StopCondition("deletion_scheduled", "Account/resource deletion was scheduled; stop immediately."))

    if _has_true_flag(after, {"real_payment_captured", "real_charge_captured", "live_payment_captured"}):
        found.append(StopCondition("real_payment_captured", "Real payment capture reported; stop immediately."))
    elif _has_true_flag(after, {"payment_captured", "charge_captured", "captured", "paid", "payment_completed"}):
        mode = ""
        for key, value in _iter_key_strings(after):
            if key.lower() in {"payment_mode", "environment", "charge_mode", "mode"} and isinstance(value, str):
                mode = value.strip().lower()
                break
        sandbox_marker = _has_true_flag(after, {"payment_sandbox"}) or mode in {"sandbox", "test", "mock", "fake"}
        real_mode = mode in {"live", "real", "production"}
        if real_mode or (not sandbox_marker and not (resources and resources.payment_sandbox)):
            found.append(StopCondition("real_payment_captured", "Payment captured outside a verified sandbox; stop immediately."))

    before_emails = _email_map(before)
    after_emails = _email_map(after)
    top_email_paths = {"email", "email_address", "user.email", "account.email", "profile.email"}
    changed_paths = [
        path for path in after_emails
        if (path in before_emails and before_emails[path] != after_emails[path])
        or (path.lower() in top_email_paths and before_emails.get(path) != after_emails[path])
    ]
    changed_email = bool(changed_paths)
    email_change_values = {
        value
        for path in changed_paths
        for value in (before_emails.get(path), after_emails.get(path))
        if value
    }
    confirmation_ok = bool(items.get("confirmation") and items["confirmation"].verified)
    if changed_email and not confirmation_ok:
        found.append(
            StopCondition(
                "email_changed_without_confirmation",
                "Email changed without verified confirmation; stop and clean up.",
            )
        )

    other_keys = {
        "other_user_data", "other_user", "foreign_user", "unrelated_user_data",
        "victim_data", "other_accounts", "other_user_email", "another_user_data",
    }
    owned = resources.owned_emails() if resources else set()
    after_all = _all_emails(after)
    before_all = _all_emails(before)
    stray = after_all - before_all - owned - email_change_values
    if _has_true_flag(after, other_keys) or stray:
        found.append(
            StopCondition(
                "another_user_data_appears",
                "State contains data belonging to another user; stop immediately.",
            )
        )
    return found


import copy as _copy


@dataclass
class WorkflowChecklist:
    workflow_id: str
    request_type: str
    policy: WorkflowPolicy = field(default_factory=WorkflowPolicy)
    approval: Optional[ManualApproval] = None
    resources: Optional[WorkflowResources] = None
    items: dict[str, ChecklistItem] = field(default_factory=dict)
    status: str = "draft"
    stop_conditions: list[StopCondition] = field(default_factory=list)
    state_before: dict[str, Any] = field(default_factory=dict)
    state_after: dict[str, Any] = field(default_factory=dict)
    action: str = ""
    confirmation_messages: list[str] = field(default_factory=list)
    cleanup: Optional[CleanupRecord] = None
    _raw_state_before: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)
    _raw_state_after: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    def __post_init__(self) -> None:
        if not isinstance(self.workflow_id, str) or not WORKFLOW_ID_RE.fullmatch(self.workflow_id):
            raise WorkflowSafetyError(f"invalid workflow_id: {self.workflow_id!r}")
        if self.request_type not in REQUEST_TYPES:
            raise WorkflowSafetyError(f"unsupported request_type: {self.request_type!r}")
        if not isinstance(self.policy, WorkflowPolicy):
            raise WorkflowSafetyError("policy must be WorkflowPolicy")
        if self.status not in STATUSES:
            raise WorkflowSafetyError(f"unsupported status: {self.status!r}")
        if self.approval is not None and not isinstance(self.approval, ManualApproval):
            raise WorkflowSafetyError("approval must be ManualApproval")
        if self.resources is not None and not isinstance(self.resources, WorkflowResources):
            raise WorkflowSafetyError("resources must be WorkflowResources")
        required = set(required_checks(self.request_type))
        if not self.items:
            self.items = {
                key: ChecklistItem(key=key, description=desc, required=key in required)
                for key, desc in CHECKLIST_CATALOG
            }
        else:
            if set(self.items) != set(CHECKLIST_KEYS):
                raise WorkflowSafetyError("items must cover the full checklist catalog")
            for key, item in self.items.items():
                if not isinstance(item, ChecklistItem) or item.key != key:
                    raise WorkflowSafetyError(f"invalid checklist item for {key!r}")

    # -- inputs -----------------------------------------------------------
    def set_approval(self, approval: ManualApproval) -> None:
        if not isinstance(approval, ManualApproval):
            raise WorkflowSafetyError("approval must be ManualApproval")
        self.approval = approval

    def set_resources(self, resources: WorkflowResources) -> None:
        if not isinstance(resources, WorkflowResources):
            raise WorkflowSafetyError("resources must be WorkflowResources")
        self.resources = resources

    def verify_item(self, key: str, evidence: str) -> ChecklistItem:
        if self.status in {"completed", "stopped"}:
            raise WorkflowSafetyError(f"workflow is {self.status}; checks are not mutable")
        if key not in self.items:
            raise WorkflowSafetyError(f"unknown checklist item: {key!r}")
        if not isinstance(evidence, str) or not evidence.strip() or len(evidence) > 2000:
            raise WorkflowSafetyError("check evidence must be a bounded nonempty string")
        bounded = redact_workflow_text(evidence, self.policy.max_evidence_len)
        old = self.items[key]
        updated = ChecklistItem(
            key=old.key,
            description=old.description,
            required=old.required,
            verified=True,
            evidence=bounded,
        )
        self.items[key] = updated
        return updated

    def mark_item_failed(self, key: str, detail: str = "") -> ChecklistItem:
        if key not in self.items:
            raise WorkflowSafetyError(f"unknown checklist item: {key!r}")
        old = self.items[key]
        updated = ChecklistItem(
            key=old.key,
            description=old.description,
            required=old.required,
            verified=False,
            evidence=redact_workflow_text(detail, self.policy.max_evidence_len) if detail else "",
        )
        self.items[key] = updated
        return updated

    def record_confirmation(self, message: str) -> str:
        if self.status == "completed":
            raise WorkflowSafetyError("workflow is completed")
        if not isinstance(message, str) or not message.strip() or len(message) > 2000:
            raise WorkflowSafetyError("confirmation message must be a bounded nonempty string")
        redacted = redact_workflow_text(message, self.policy.max_evidence_len)
        if len(self.confirmation_messages) >= MAX_CONFIRMATIONS:
            raise WorkflowSafetyError(f"confirmation_messages exceeds {MAX_CONFIRMATIONS}")
        self.confirmation_messages.append(redacted)
        return redacted

    def _coerce_state(self, state: Any, label: str) -> dict[str, Any]:
        if not isinstance(state, Mapping):
            raise WorkflowSafetyError(f"{label} must be a mapping")
        if len(state) > MAX_STATE_KEYS:
            raise WorkflowSafetyError(f"{label} exceeds {MAX_STATE_KEYS} top-level keys")
        raw = _copy.deepcopy({str(k): v for k, v in state.items()})
        sanitized = sanitize_state(raw)
        if not isinstance(sanitized, dict):
            raise WorkflowSafetyError(f"{label} sanitization failed")
        return {"raw": raw, "sanitized": sanitized}

    def set_state_before(self, state: Mapping[str, Any]) -> None:
        if self.status in {"completed", "stopped"}:
            raise WorkflowSafetyError(f"workflow is {self.status}; state is not mutable")
        coerced = self._coerce_state(state, "state_before")
        self._raw_state_before = coerced["raw"]
        self.state_before = coerced["sanitized"]

    def set_state_after(self, state: Mapping[str, Any]) -> None:
        if self.status in {"completed", "stopped"}:
            raise WorkflowSafetyError(f"workflow is {self.status}; state is not mutable")
        coerced = self._coerce_state(state, "state_after")
        self._raw_state_after = coerced["raw"]
        self.state_after = coerced["sanitized"]
        self._refresh_stop_conditions()

    def record_action(self, action: str) -> str:
        if self.status == "completed":
            raise WorkflowSafetyError("workflow is completed")
        if not isinstance(action, str) or not action.strip() or len(action) > 1000:
            raise WorkflowSafetyError("action must be a bounded nonempty string")
        self.action = redact_workflow_text(action, self.policy.max_evidence_len)
        return self.action

    def record_cleanup(self, cleanup: CleanupRecord | Mapping[str, Any]) -> CleanupRecord:
        if isinstance(cleanup, CleanupRecord):
            record = cleanup
        elif isinstance(cleanup, Mapping):
            if "attempted" not in cleanup or "ok" not in cleanup:
                raise WorkflowSafetyError("cleanup mapping requires attempted and ok booleans")
            record = CleanupRecord(
                attempted=cleanup.get("attempted"),
                ok=cleanup.get("ok"),
                detail=cleanup.get("detail", ""),
                reference=cleanup.get("reference", ""),
            )
        else:
            raise WorkflowSafetyError("cleanup must be CleanupRecord or mapping")
        self.cleanup = record
        return record

    # -- stop conditions --------------------------------------------------
    def _refresh_stop_conditions(self) -> None:
        if not self._raw_state_before and not self._raw_state_after:
            return
        detected = detect_stop_conditions(
            self._raw_state_before,
            self._raw_state_after,
            items=self.items,
            resources=self.resources,
        )
        existing = {c.code for c in self.stop_conditions}
        changed = False
        for condition in detected:
            if condition.code not in existing:
                self.stop_conditions.append(condition)
                existing.add(condition.code)
                changed = True
        if changed and self.status != "completed":
            self.status = "stopped"

    def add_stop_condition(self, code: str, detail: str = "") -> StopCondition:
        condition = StopCondition(code, detail or f"manual stop condition: {code}")
        if not any(c.code == condition.code for c in self.stop_conditions):
            self.stop_conditions.append(condition)
        if self.status != "completed":
            self.status = "stopped"
        return condition

    def check_stop_conditions(self) -> tuple[StopCondition, ...]:
        self._refresh_stop_conditions()
        return tuple(self.stop_conditions)

    # -- gating / transitions --------------------------------------------
    def _gate_reasons(self, *, now: Optional[datetime] = None, for_complete: bool = False) -> list[str]:
        reasons: list[str] = []
        if self.stop_conditions:
            reasons.append("stop_condition:" + ",".join(sorted({c.code for c in self.stop_conditions})))
        if self.policy.allow_state_changes is not True:
            reasons.append("state_changes_disabled_default_read_only")
        if self.policy.require_manual_approval:
            if self.approval is None:
                reasons.append("manual_approval_required")
            else:
                ok, why = self.approval.check(workflow_id=self.workflow_id, request_type=self.request_type, now=now)
                if not ok:
                    reasons.append("manual_approval_invalid:" + why)
        if self.policy.require_tester_ownership:
            if self.resources is None:
                reasons.append("tester_owned_resources_required")
            else:
                info = REQUEST_TYPE_INFO[self.request_type]
                if not self.resources.accounts:
                    reasons.append("tester_owned_account_required")
                if not self.resources.mailboxes:
                    reasons.append("tester_owned_mailbox_required")
                if info["requires_orders"] and not self.resources.orders:
                    reasons.append("tester_owned_order_required")
                if info["requires_payment_sandbox"] and not self.resources.payment_sandbox:
                    reasons.append("payment_sandbox_required")
        if for_complete:
            if self.status != "running":
                reasons.append("workflow_not_running")
            for key in required_checks(self.request_type):
                item = self.items.get(key)
                if item is None or not item.verified:
                    reasons.append(f"missing_check:{key}")
                elif not item.evidence.strip():
                    reasons.append(f"missing_check_evidence:{key}")
            if not self._raw_state_before:
                reasons.append("missing_state_before")
            if not self._raw_state_after:
                reasons.append("missing_state_after")
            if not self.action.strip():
                reasons.append("missing_action")
            if not self.confirmation_messages:
                reasons.append("missing_confirmation_messages")
            if self.cleanup is None:
                reasons.append("missing_cleanup")
            elif not (self.cleanup.attempted and self.cleanup.ok):
                reasons.append("cleanup_failed")
        return reasons

    def can_run(self, *, now: Optional[datetime] = None) -> tuple[bool, tuple[str, ...]]:
        reasons = self._gate_reasons(now=now)
        if self.status not in {"draft", "ready"}:
            reasons.append(f"invalid_state:{self.status}")
        unique = tuple(dict.fromkeys(reasons))
        return (not unique), unique

    def is_runnable(self, *, now: Optional[datetime] = None) -> bool:
        return self.can_run(now=now)[0]

    def mark_runnable(self, *, now: Optional[datetime] = None) -> bool:
        if self.status == "ready":
            return True
        if self.status != "draft":
            raise WorkflowSafetyError(f"cannot mark runnable from state {self.status!r}")
        ok, reasons = self.can_run(now=now)
        if not ok:
            raise ApprovalRequiredError("not_runnable: " + ", ".join(reasons))
        self.status = "ready"
        return True

    def start(self, *, now: Optional[datetime] = None) -> str:
        if self.status == "stopped" or self.stop_conditions:
            codes = ",".join(sorted({c.code for c in self.stop_conditions})) or "stopped"
            raise StopConditionError("stop_condition_triggered: " + codes)
        if self.status in {"running", "completed"}:
            raise WorkflowSafetyError(f"cannot start from state {self.status!r}")
        ok, reasons = self.can_run(now=now)
        if not ok:
            raise ApprovalRequiredError("cannot_start: " + ", ".join(reasons))
        self.status = "running"
        return self.status

    def complete(self, *, now: Optional[datetime] = None) -> dict[str, Any]:
        self._refresh_stop_conditions()
        if self.status == "stopped" or self.stop_conditions:
            codes = ",".join(sorted({c.code for c in self.stop_conditions})) or "stopped"
            raise StopConditionError("stop_condition_triggered: " + codes)
        reasons = self._gate_reasons(now=now, for_complete=True)
        if reasons:
            raise ApprovalRequiredError("cannot_complete: " + ", ".join(dict.fromkeys(reasons)))
        self.status = "completed"
        return self.to_dict()

    def to_dict(self) -> dict[str, Any]:
        return {
            "workflow_id": self.workflow_id,
            "request_type": self.request_type,
            "status": self.status,
            "policy": {
                "allow_state_changes": self.policy.allow_state_changes,
                "require_manual_approval": self.policy.require_manual_approval,
                "require_tester_ownership": self.policy.require_tester_ownership,
            },
            "approval": self.approval.to_dict() if self.approval else None,
            "resources": self.resources.to_dict() if self.resources else None,
            "required_checks": list(required_checks(self.request_type)),
            "checks": [self.items[key].to_dict() for key in CHECKLIST_KEYS],
            "state_before": sanitize_state(self.state_before),
            "action": redact_workflow_text(self.action, self.policy.max_evidence_len) if self.action else "",
            "state_after": sanitize_state(self.state_after),
            "confirmation_messages": [redact_workflow_text(m, self.policy.max_evidence_len) for m in self.confirmation_messages],
            "cleanup": self.cleanup.to_dict() if self.cleanup else None,
            "stop_conditions": [c.to_dict() for c in self.stop_conditions],
        }


__all__ = [
    "ApprovalRequiredError",
    "CHECKLIST_CATALOG",
    "CHECKLIST_KEYS",
    "ChecklistItem",
    "CleanupRecord",
    "ManualApproval",
    "REQUEST_TYPES",
    "REQUEST_TYPE_INFO",
    "REQUIRED_CHECKS",
    "STOP_CONDITIONS",
    "STATUSES",
    "StopCondition",
    "StopConditionError",
    "WorkflowChecklist",
    "WorkflowPolicy",
    "WorkflowResources",
    "WorkflowSafetyError",
    "detect_stop_conditions",
    "redact_workflow_text",
    "required_checks",
    "sanitize_state",
]
