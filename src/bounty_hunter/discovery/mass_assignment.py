"""Deterministic, fail-closed mass-assignment and JSON-merge guardrails.

Pure stdlib, bounded, redacted, offline-first. Live mutations require an
explicit owner-approved grant; live JSON-merge mutations additionally require
an explicit merge grant and reversible tester-owned fields. Accepted/echoed
field names are never impact: only a verified stored role/privilege gain,
tenant change, or owner change is reportable.
"""

from __future__ import annotations

import json
import re
import time
import urllib.parse
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Mapping, Optional, Sequence

from bounty_hunter.security import active_grant
from bounty_hunter.tools.sdk.base import ToolSafetyError, redact_secrets

MAX_INVENTORY_FIELDS = 200
MAX_FIELD_NAME_LEN = 64
MAX_HTML_BYTES = 262144
MAX_JS_BYTES = 262144
MAX_JSON_DEPTH = 10
MAX_VARIANTS = 20
MAX_BODY_BYTES = 65536
MAX_EVIDENCE_LEN = 200
MAX_STATE_ITEMS = 80
MAX_REQUESTS = 50
MAX_TIMEOUT = 30.0

FIELD_NAME_RE = re.compile(r"^[A-Za-z_$][A-Za-z0-9_.\-$]{0,63}$")
_KV_REDACT_RE = re.compile(
    r"(?i)((?:token|secret|password|passwd|session|csrf|auth|api[_-]?key|cookie)"
    r"[\"']?\s*[:=]\s*[\"']?)([^\"'\s,&;]{3,})"
)
_COOKIE_HEADER_RE = re.compile(r"(?i)\b(set-cookie|cookie|authorization)(\s*:\s*)([^\r\n]+)")
_JS_FIELD_RE = re.compile(
    r"""(?:^|[{,])\s*["']?([A-Za-z_$][A-Za-z0-9_$.\-]{0,63})["']?\s*:"""
)
_JS_APPEND_RE = re.compile(
    r"""(?:FormData|URLSearchParams|fd|data|body)\.(?:append|set)\(\s*["']([A-Za-z_$][A-Za-z0-9_$.\-]{0,63})["']"""
)
_JS_RESERVED = frozenset(
    "if else for while return function var let const new true false null undefined "
    "this typeof switch case default catch try finally throw delete in of void do class".split()
)
_TAG_ATTR_RE = re.compile(r"""<[^>]*?\bname\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s"'=<>`]+))""", re.I)
_PRIV_FIELD_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("role", re.compile(r"(?i)^(?:role|roles|user_role|group|groups|is_admin|is_staff|is_superuser|admin|permissions?|privileges?|scopes?|superuser)$")),
    ("tenant", re.compile(r"(?i)^(?:tenant|tenant_id|organization_id|org_id|account_id|workspace_id|company_id|project_id)$")),
    ("owner", re.compile(r"(?i)^(?:owner|owner_id|created_by|assigned_to|author_id|account_owner)$")),
    ("privilege", re.compile(r"(?i)^(?:verified|email_verified|is_verified|approved|active|enabled|status|plan|tier|subscription|credits?|balance|price|amount|discount|limit|quota)$")),
)
_PRIVILEGED_ROLE_VALUES = frozenset(
    {"admin", "administrator", "owner", "superuser", "root", "staff", "manager", "operator"}
)
_TENANT_KEYS = ("tenant_id", "organization_id", "org_id", "account_id", "workspace_id", "company_id", "tenant")
_OWNER_KEYS = ("owner_id", "owner", "user_id", "created_by", "account_owner", "assigned_to")


class MassAssignmentError(ToolSafetyError):
    """Malformed inventory, variant, policy, or evaluation input."""


class PolicyViolation(MassAssignmentError):
    """A mutation was refused by the fail-closed policy."""


def redact_evidence(value: Any, limit: int = MAX_EVIDENCE_LEN) -> str:
    """Single-line, control-free, secret-redacted bounded evidence snippet."""
    text = re.sub(r"\s+", " ", str(value if value is not None else "")).strip()
    text = redact_secrets(text)
    text = _COOKIE_HEADER_RE.sub(r"\1\2[REDACTED]", text)
    text = _KV_REDACT_RE.sub(r"\1[REDACTED]", text)
    return text[: max(1, min(int(limit), MAX_EVIDENCE_LEN))]


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _valid_field(name: Any) -> bool:
    return (
        isinstance(name, str)
        and 0 < len(name) <= MAX_FIELD_NAME_LEN
        and bool(FIELD_NAME_RE.fullmatch(name))
        and "\x00" not in name
    )


def _bounded_text(value: Any, label: str, *, limit: int, allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise MassAssignmentError(f"{label} must be a string")
    if not allow_empty and not value.strip():
        raise MassAssignmentError(f"{label} must be nonempty")
    if len(value) > limit:
        raise MassAssignmentError(f"{label} exceeds {limit} characters")
    return value


def _parse_stamp(value: Any, label: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise PolicyViolation(f"{label} must be an ISO-8601 timestamp")
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        stamp = datetime.fromisoformat(text)
    except ValueError as exc:
        raise PolicyViolation(f"{label} is not ISO-8601") from exc
    if stamp.tzinfo is None:
        raise PolicyViolation(f"{label} must carry a timezone")
    return stamp


# ---------------------------------------------------------------------------
# Field classification / inventory extraction
# ---------------------------------------------------------------------------
def field_category(field_name: str) -> str:
    """Return role|tenant|owner|privilege|harmless (fail-safe: unknown is harmless)."""
    if not isinstance(field_name, str):
        raise MassAssignmentError("field name must be a string")
    name = field_name.strip()
    for category, rx in _PRIV_FIELD_RULES:
        if rx.fullmatch(name):
            return category
    low = name.lower()
    if "role" in low or "admin" in low or "privilege" in low or "permission" in low:
        return "role"
    if "tenant" in low or "organization" in low or low.endswith("_org"):
        return "tenant"
    if low.endswith("owner_id") or low.endswith("user_id") or low.startswith("owner"):
        return "owner"
    return "harmless"


def is_privileged_field(field_name: str) -> bool:
    return field_category(field_name) != "harmless"


def benign_value_for(field_name: str) -> Any:
    """Deterministic benign value that never intentionally escalates privilege."""
    category = field_category(field_name)
    low = field_name.lower()
    if category == "role":
        if low.startswith("is_") or low in {"admin", "verified", "approved", "active", "enabled"}:
            return False
        if low in {"permissions", "privileges", "groups", "roles", "scopes"}:
            return []
        return "cs_tester_role"
    if category == "tenant":
        return "cs-tester-tenant"
    if category == "owner":
        return "cs-tester-owner"
    if category == "privilege":
        if low in {"credits", "balance", "price", "amount", "discount", "limit", "quota"}:
            return 0
        return "cs_tester"
    return "cs_probe"


def _sorted_unique(values: Sequence[str], limit: int = MAX_INVENTORY_FIELDS) -> tuple[str, ...]:
    out: list[str] = []
    seen: set[str] = set()
    for raw in values:
        if not isinstance(raw, str):
            continue
        name = raw.strip()
        if not _valid_field(name) or name in seen:
            continue
        seen.add(name)
        out.append(name)
        if len(out) >= limit:
            break
    return tuple(out)


def extract_form_fields(html_text: str) -> tuple[str, ...]:
    if not isinstance(html_text, str):
        raise MassAssignmentError("html must be a string")
    if len(html_text.encode("utf-8", "ignore")) > MAX_HTML_BYTES:
        raise MassAssignmentError("html exceeds size bound")
    names = [m.group(1) or m.group(2) or m.group(3) or "" for m in _TAG_ATTR_RE.finditer(html_text)]
    return _sorted_unique(names)


def extract_js_fields(js_text: str) -> tuple[str, ...]:
    if not isinstance(js_text, str):
        raise MassAssignmentError("js must be a string")
    if len(js_text.encode("utf-8", "ignore")) > MAX_JS_BYTES:
        raise MassAssignmentError("js exceeds size bound")
    names: list[str] = []
    for m in _JS_FIELD_RE.finditer(js_text):
        name = m.group(1)
        if name.lower() not in _JS_RESERVED:
            names.append(name)
    names.extend(m.group(1) for m in _JS_APPEND_RE.finditer(js_text))
    return _sorted_unique(names)


def _walk_schema_properties(value: Any, out: list[str], depth: int = 0) -> None:
    if depth > MAX_JSON_DEPTH or not isinstance(value, (Mapping, list)):
        return
    if isinstance(value, Mapping):
        props = value.get("properties")
        if isinstance(props, Mapping):
            for key in props:
                if isinstance(key, str):
                    out.append(key)
                if len(out) >= MAX_INVENTORY_FIELDS * 4:
                    return
        for key, item in value.items():
            if key in {"properties"}:
                continue
            if isinstance(item, (Mapping, list)):
                _walk_schema_properties(item, out, depth + 1)


def extract_openapi_fields(document: Mapping[str, Any]) -> tuple[str, ...]:
    if not isinstance(document, Mapping):
        raise MassAssignmentError("OpenAPI document must be an object")
    out: list[str] = []
    _walk_schema_properties(document, out)
    # Request bodies and parameters are the primary mass-assignment surfaces.
    paths = document.get("paths")
    if isinstance(paths, Mapping):
        for item in paths.values():
            if not isinstance(item, Mapping):
                continue
            for method in ("get", "post", "put", "patch", "delete"):
                op = item.get(method)
                if not isinstance(op, Mapping):
                    continue
                params = op.get("parameters")
                if isinstance(params, list):
                    for param in params[:50]:
                        if isinstance(param, Mapping) and isinstance(param.get("name"), str):
                            if param.get("in") in {"query", "formData", "body"}:
                                out.append(param["name"])
                body = op.get("requestBody")
                if isinstance(body, Mapping):
                    _walk_schema_properties(body, out)
    return _sorted_unique(out)


def extract_graphql_schema_fields(document: Mapping[str, Any]) -> tuple[str, ...]:
    if not isinstance(document, Mapping):
        raise MassAssignmentError("GraphQL introspection must be an object")
    root = document.get("data")
    schema = (root if isinstance(root, Mapping) else document).get("__schema")
    if not isinstance(schema, Mapping):
        raise MassAssignmentError("GraphQL introspection missing __schema")
    out: list[str] = []
    types = schema.get("types")
    if not isinstance(types, list):
        raise MassAssignmentError("GraphQL introspection types must be a list")
    for type_obj in types[:200]:
        if not isinstance(type_obj, Mapping):
            continue
        if type_obj.get("kind") in {"INPUT_OBJECT", "OBJECT"} and type_obj.get("name") not in {
            "Query", "Mutation", "Subscription"
        }:
            for field_obj in type_obj.get("inputFields") or []:
                if isinstance(field_obj, Mapping) and isinstance(field_obj.get("name"), str):
                    out.append(field_obj["name"])
        if type_obj.get("name") == "Mutation":
            for field_obj in type_obj.get("fields") or []:
                if not isinstance(field_obj, Mapping):
                    continue
                for arg in field_obj.get("args") or []:
                    if isinstance(arg, Mapping) and isinstance(arg.get("name"), str):
                        out.append(arg["name"])
                arg_type = field_obj.get("type")
                if isinstance(arg_type, Mapping):
                    _walk_schema_properties(arg_type, out)
        if len(out) >= MAX_INVENTORY_FIELDS * 4:
            break
    return _sorted_unique(out)


def extract_json_object_keys(value: Any, *, depth: int = 0, limit: int = MAX_INVENTORY_FIELDS) -> tuple[str, ...]:
    out: list[str] = []
    seen: set[str] = set()

    def walk(node: Any, level: int) -> None:
        if level > MAX_JSON_DEPTH or len(out) >= limit:
            return
        if isinstance(node, Mapping):
            for key, item in node.items():
                if isinstance(key, str):
                    name = key.strip()
                    if _valid_field(name) and name not in seen:
                        seen.add(name)
                        out.append(name)
                        if len(out) >= limit:
                            return
                if isinstance(item, (Mapping, list)):
                    walk(item, level + 1)
        elif isinstance(node, list):
            for item in node[:50]:
                if isinstance(item, (Mapping, list)):
                    walk(item, level + 1)

    walk(value, depth)
    return tuple(out)


@dataclass(frozen=True)
class FieldInventory:
    fields: tuple[str, ...]
    sources: Mapping[str, tuple[str, ...]]
    truncated: bool = False

    def privileged_fields(self) -> tuple[str, ...]:
        return tuple(f for f in self.fields if is_privileged_field(f))

    def by_category(self) -> dict[str, tuple[str, ...]]:
        groups: dict[str, list[str]] = {}
        for name in self.fields:
            groups.setdefault(field_category(name), []).append(name)
        return {k: tuple(v) for k, v in sorted(groups.items())}


def build_field_inventory(
    *,
    html: str = "",
    js: str = "",
    openapi: Optional[Mapping[str, Any]] = None,
    graphql_schema: Optional[Mapping[str, Any]] = None,
    json_samples: Sequence[Any] = (),
) -> FieldInventory:
    """Merge bounded deterministic field sources into one sorted inventory."""
    collected: dict[str, set[str]] = {}
    truncated = False

    def add(source: str, names: Sequence[str]) -> None:
        nonlocal truncated
        for name in names:
            if not _valid_field(name):
                continue
            bucket = collected.setdefault(name, set())
            if len(collected) >= MAX_INVENTORY_FIELDS and name not in collected:
                truncated = True
                continue
            bucket.add(source)

    if html:
        add("html", extract_form_fields(html))
    if js:
        add("js", extract_js_fields(js))
    if openapi is not None:
        add("openapi", extract_openapi_fields(openapi))
    if graphql_schema is not None:
        add("graphql", extract_graphql_schema_fields(graphql_schema))
    if len(json_samples) > 20:
        raise MassAssignmentError("json_samples exceeds 20 entries")
    for index, sample in enumerate(json_samples):
        add(f"json[{index}]", extract_json_object_keys(sample))
    ordered = sorted(collected)[:MAX_INVENTORY_FIELDS]
    return FieldInventory(
        fields=tuple(ordered),
        sources={name: tuple(sorted(collected[name])) for name in ordered},
        truncated=truncated or len(collected) > MAX_INVENTORY_FIELDS,
    )


# ---------------------------------------------------------------------------
# Variant generation
# ---------------------------------------------------------------------------
VARIANT_KINDS = frozenset({"json", "form", "graphql", "merge"})
HARMLESS_PROBE_FIELD = "cs_benign_probe"
HARMLESS_PROBE_VALUE = "cs_probe_ok"


@dataclass(frozen=True)
class MassAssignmentVariant:
    field: str
    value: Any
    phase: str  # "harmless" | "privileged"
    category: str
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "field": self.field,
            "phase": self.phase,
            "category": self.category,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class VariantPlan:
    kind: str
    harmless: tuple[MassAssignmentVariant, ...]
    privileged: tuple[MassAssignmentVariant, ...]
    notes: tuple[str, ...] = ()

    def all_variants(self) -> tuple[MassAssignmentVariant, ...]:
        return self.harmless + self.privileged


def generate_variants(
    fields: Sequence[str],
    *,
    kind: str = "json",
    max_variants: int = MAX_VARIANTS,
) -> VariantPlan:
    """Harmless extra field first, then benign-valued privileged-looking names."""
    if kind not in VARIANT_KINDS:
        raise MassAssignmentError(f"unsupported variant kind: {kind!r}")
    if not _is_int(max_variants) or not (1 <= max_variants <= MAX_VARIANTS):
        raise MassAssignmentError(f"max_variants must be 1..{MAX_VARIANTS}")
    if not isinstance(fields, Sequence) or isinstance(fields, (str, bytes)):
        raise MassAssignmentError("fields must be a sequence of strings")
    if len(fields) > MAX_INVENTORY_FIELDS * 2:
        raise MassAssignmentError("fields input too large")
    harmless = (
        MassAssignmentVariant(
            field=HARMLESS_PROBE_FIELD,
            value=HARMLESS_PROBE_VALUE,
            phase="harmless",
            category="harmless",
            reason="learn ignore-vs-reject behavior first",
        ),
    )
    privileged: list[MassAssignmentVariant] = []
    seen: set[str] = {HARMLESS_PROBE_FIELD}
    for raw in fields:
        if not _valid_field(raw):
            continue
        name = raw.strip()
        if name in seen or not is_privileged_field(name):
            continue
        seen.add(name)
        privileged.append(
            MassAssignmentVariant(
                field=name,
                value=benign_value_for(name),
                phase="privileged",
                category=field_category(name),
                reason="benign value only; synthetic account; verify stored state",
            )
        )
        if len(harmless) + len(privileged) >= max_variants:
            break
    notes = (
        "Send the harmless probe first to distinguish ignored from rejected fields.",
        "Privileged-looking fields use benign values only and require synthetic tester accounts.",
        "Accepted or echoed field names are not impact; verify stored role/tenant/owner/permission state.",
        f"kind={kind}",
    )
    return VariantPlan(kind=kind, harmless=harmless, privileged=tuple(privileged), notes=notes)


def build_request_payload(
    kind: str,
    field_name: str,
    value: Any,
    *,
    base: Optional[Mapping[str, Any]] = None,
    mutation_name: str = "CsProbe",
    input_key: str = "input",
) -> tuple[str, str]:
    """Return (content_type, body) for json/form/graphql/merge requests."""
    if kind not in VARIANT_KINDS:
        raise MassAssignmentError(f"unsupported request kind: {kind!r}")
    if not _valid_field(field_name):
        raise MassAssignmentError(f"invalid field name: {field_name!r}")
    if base is not None and not isinstance(base, Mapping):
        raise MassAssignmentError("base must be an object")
    merged = dict(base or {})
    merged[field_name] = value
    try:
        encoded = json.dumps(merged, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    except (TypeError, ValueError) as exc:
        raise MassAssignmentError(f"payload is not JSON serializable: {exc}") from exc
    if len(encoded.encode("utf-8")) > MAX_BODY_BYTES:
        raise MassAssignmentError("payload exceeds body size bound")
    if kind == "json":
        return "application/json", encoded
    if kind == "merge":
        return "application/merge-patch+json", encoded
    if kind == "form":
        pairs = [(str(k), "" if v is None else str(v)) for k, v in sorted(merged.items())]
        return "application/x-www-form-urlencoded", urllib.parse.urlencode(pairs)
    # GraphQL mutation with bounded deterministic query placeholder
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,40}", mutation_name):
        raise MassAssignmentError("invalid GraphQL mutation_name")
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,40}", input_key):
        raise MassAssignmentError("invalid GraphQL input_key")
    type_name = f"{mutation_name}Input"
    query = f"mutation {mutation_name}(${input_key}: {type_name}!) {{ {mutation_name[0].lower() + mutation_name[1:]}({input_key}: ${input_key}) {{ id }} }}"
    body = json.dumps({"query": query, "variables": {input_key: merged}}, sort_keys=True, separators=(",", ":"))
    return "application/json", body


# ---------------------------------------------------------------------------
# Policy / grants
# ---------------------------------------------------------------------------
POLICY_MODES = frozenset({"read_only", "dry_run", "live"})


def _validate_grant(grant: Any, *, now: datetime, workspace: Any = ".") -> dict[str, Any]:
    if not isinstance(grant, Mapping):
        raise PolicyViolation("grant_denied: explicit grant mapping is required")
    if grant.get("owner_approved") is not True:
        raise PolicyViolation("grant_denied: owner_approved must be true")
    program_key = grant.get("program_key")
    if not isinstance(program_key, str) or not program_key.strip() or len(program_key) > 128:
        raise PolicyViolation("grant_denied: program_key is required")
    has_persistent_marker = (
        grant.get("persistent") is True
        or grant.get("approval_source") is not None
        or grant.get("blanket_approval") is not None
    )
    if "expires_at" in grant:
        if has_persistent_marker:
            raise PolicyViolation(
                "grant_denied: grant cannot mix expires_at with persistent/blanket markers"
            )
        if active_grant.blanket_approval_present(workspace):
            raise PolicyViolation(
                "grant_denied: persistent blanket approval is active; expiring grant fallback is disabled"
            )
        expires_at = _parse_stamp(grant.get("expires_at"), "grant.expires_at")
        if expires_at <= now:
            raise PolicyViolation("grant_denied: grant is expired")
    else:
        if grant.get("persistent") is not True:
            raise PolicyViolation("grant_denied: persistent grant must carry persistent: true")
        if (
            grant.get("approval_source") != active_grant.BLANKET_APPROVAL_NAME
            and grant.get("blanket_approval") != active_grant.BLANKET_APPROVAL_NAME
        ):
            raise PolicyViolation(
                f"grant_denied: persistent grant must reference {active_grant.BLANKET_APPROVAL_NAME}"
            )
        try:
            active_grant.validate_persistent_grant(
                grant,
                workspace=workspace,
                now=now,
                assets=([] if grant.get("eligible_http_assets") is None else None),
            )
        except active_grant.GrantError as exc:
            raise PolicyViolation(f"grant_denied: {exc}") from exc
    allowed_fields = grant.get("allowed_fields")
    if allowed_fields is not None:
        if not isinstance(allowed_fields, (list, tuple)) or len(allowed_fields) > MAX_INVENTORY_FIELDS:
            raise PolicyViolation("grant_denied: allowed_fields must be a bounded list")
        if any(not _valid_field(item) for item in allowed_fields):
            raise PolicyViolation("grant_denied: allowed_fields contains an invalid field")
    return dict(grant)


@dataclass(frozen=True)
class CleanupResult:
    attempted: bool = False
    ok: bool = True
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "attempted": bool(self.attempted),
            "ok": bool(self.ok),
            "detail": redact_evidence(self.detail, 120) if self.detail else "",
        }


@dataclass(frozen=True)
class MassAssignmentPolicy:
    """Fail-closed defaults: read_only/dry_run never send mutations."""

    mode: str = "read_only"
    owner_approved: bool = False
    grant: Optional[Mapping[str, Any]] = None
    allow_merge: bool = False
    merge_granted: bool = False
    reversible_tester_fields: tuple[str, ...] = ()
    max_requests: int = 10
    min_interval: float = 0.5
    now: Optional[datetime] = None
    workspace: Any = "."

    def __post_init__(self) -> None:
        if self.mode not in POLICY_MODES:
            raise PolicyViolation(f"unsupported policy mode: {self.mode!r}")
        if not isinstance(self.owner_approved, bool) or not isinstance(self.allow_merge, bool) or not isinstance(self.merge_granted, bool):
            raise PolicyViolation("policy flags must be booleans")
        if not _is_int(self.max_requests) or not (1 <= self.max_requests <= MAX_REQUESTS):
            raise PolicyViolation(f"max_requests must be 1..{MAX_REQUESTS}")
        if not isinstance(self.min_interval, (int, float)) or isinstance(self.min_interval, bool):
            raise PolicyViolation("min_interval must be numeric")
        if not (0.0 <= float(self.min_interval) <= 10.0):
            raise PolicyViolation("min_interval must be 0..10 seconds")
        fields = self.reversible_tester_fields
        if not isinstance(fields, tuple):
            object.__setattr__(self, "reversible_tester_fields", tuple(fields))
        if len(self.reversible_tester_fields) > MAX_INVENTORY_FIELDS or any(
            not _valid_field(f) for f in self.reversible_tester_fields
        ):
            raise PolicyViolation("reversible_tester_fields contains invalid field names")
        if self.mode != "live" and (self.allow_merge or self.merge_granted):
            raise PolicyViolation("merge mutations require live mode with explicit grants")

    def _now(self) -> datetime:
        return self.now or datetime.now(timezone.utc)

    def authorize(self, operation: str, *, field_name: Optional[str] = None, url: Optional[str] = None) -> None:
        if operation not in {"mutation", "merge"}:
            raise PolicyViolation(f"unsupported operation: {operation!r}")
        if url is not None:
            if not isinstance(url, str) or not url.strip():
                raise PolicyViolation("target url is required")
            parsed = urllib.parse.urlsplit(url.strip())
            if parsed.scheme not in {"http", "https"} or not parsed.hostname:
                raise PolicyViolation("target url must be http(s) with a host")
        if self.mode == "read_only":
            raise PolicyViolation("policy_read_only: mutations are denied by default")
        if self.mode == "dry_run":
            raise PolicyViolation("dry_run_mode: mutation not sent without live grant")
        if not self.owner_approved:
            raise PolicyViolation("grant_denied: owner_approved policy flag is required")
        grant = _validate_grant(self.grant, now=self._now(), workspace=self.workspace)
        if operation == "merge":
            if not (self.allow_merge and self.merge_granted and grant.get("merge_granted") is True):
                raise PolicyViolation("merge_not_granted: live JSON merge requires explicit merge grant")
            if not field_name or field_name not in self.reversible_tester_fields:
                raise PolicyViolation("field_not_reversible_tester_owned: merge field must be tester-owned")
        allowed_fields = grant.get("allowed_fields")
        if allowed_fields is not None and field_name not in allowed_fields:
            raise PolicyViolation("field_not_in_grant: field is not explicitly allowed")


# ---------------------------------------------------------------------------
# State diff and evaluation
# ---------------------------------------------------------------------------
DECISIONS = ("reportable", "half_finding", "downgraded", "killed_false_positive")


def _flatten_state(state: Mapping[str, Any], *, prefix: str = "", depth: int = 0, out: Optional[dict[str, Any]] = None) -> dict[str, Any]:
    if out is None:
        out = {}
    if depth > 4 or len(out) >= MAX_STATE_ITEMS:
        return out
    for key, value in state.items():
        if len(out) >= MAX_STATE_ITEMS:
            break
        name = f"{prefix}.{key}" if prefix else str(key)
        if isinstance(value, Mapping):
            _flatten_state(value, prefix=name, depth=depth + 1, out=out)
        elif isinstance(value, (list, tuple)):
            if len(value) <= 10 and all(isinstance(v, (str, int, float, bool, type(None))) for v in value):
                out[name] = list(value)
            else:
                out[name] = f"[list:{len(value)}]"
        elif isinstance(value, (str, int, float, bool, type(None))):
            out[name] = value
        else:
            out[name] = str(type(value).__name__)
    return out


def _validate_state(state: Any, label: str) -> dict[str, Any]:
    if state is None:
        raise MassAssignmentError(f"{label} must be a mapping")
    if not isinstance(state, Mapping):
        raise MassAssignmentError(f"{label} must be a mapping")
    if len(state) > MAX_STATE_ITEMS:
        raise MassAssignmentError(f"{label} exceeds {MAX_STATE_ITEMS} top-level keys")
    return {str(k): v for k, v in state.items()}


@dataclass(frozen=True)
class StateChange:
    changed: bool
    changed_keys: tuple[str, ...]
    field_applied: bool
    field_value_is_noop: bool
    role_gain: bool
    permission_gain: bool
    tenant_changed: bool
    owner_changed: bool
    security_impact: bool


def diff_state(
    before: Mapping[str, Any],
    after: Mapping[str, Any],
    *,
    field_name: Optional[str] = None,
) -> StateChange:
    """Compare actual pre/post state (re-fetch or callback), never response echo."""
    b = _flatten_state(_validate_state(before, "state_before"))
    a = _flatten_state(_validate_state(after, "state_after"))
    keys = sorted(set(b) | set(a))[:MAX_STATE_ITEMS]
    changed = [k for k in keys if b.get(k) != a.get(k)]
    role_gain = permission_gain = tenant_changed = owner_changed = False
    for key in changed:
        low = key.lower()
        leaf = low.rsplit(".", 1)[-1]
        bv, av = b.get(key), a.get(key)
        if leaf in {"is_admin", "is_staff", "is_superuser", "admin", "is_owner"}:
            if bool(av) and not bool(bv):
                role_gain = True
        elif leaf in {"role", "roles", "user_role", "group", "groups"}:
            if isinstance(av, list):
                if any(str(v).lower() in _PRIVILEGED_ROLE_VALUES for v in av) and not any(
                    str(v).lower() in _PRIVILEGED_ROLE_VALUES for v in (bv or [])
                ):
                    role_gain = True
            elif isinstance(av, str) and av.lower() in _PRIVILEGED_ROLE_VALUES and str(bv or "").lower() != av.lower():
                role_gain = True
        elif leaf in {"permissions", "privileges", "scopes"}:
            bset = {str(v).lower() for v in (bv if isinstance(bv, list) else [])}
            aset = {str(v).lower() for v in (av if isinstance(av, list) else [])}
            if aset - bset and (aset & {"*", "admin", "write", "all", "manage", "delete"}) or (bset and aset > bset):
                permission_gain = True
        if leaf in _TENANT_KEYS or "tenant" in leaf:
            tenant_changed = True
        if leaf in _OWNER_KEYS or leaf.endswith("owner_id") or leaf.endswith("user_id"):
            owner_changed = True
    field_applied = False
    field_noop = False
    if field_name:
        candidates = [k for k in keys if k == field_name or k.endswith("." + field_name)]
        if candidates:
            k = candidates[0]
            av = a.get(k)
            field_noop = av in (None, "", [], {}) or av == b.get(k)
            field_applied = not field_noop
        else:
            field_noop = True
    return StateChange(
        changed=bool(changed),
        changed_keys=tuple(changed[:MAX_STATE_ITEMS]),
        field_applied=field_applied,
        field_value_is_noop=field_noop,
        role_gain=role_gain,
        permission_gain=permission_gain,
        tenant_changed=tenant_changed,
        owner_changed=owner_changed,
        security_impact=role_gain or permission_gain or tenant_changed or owner_changed,
    )


@dataclass(frozen=True)
class VariantEvaluation:
    field: str
    phase: str
    category: str
    decision: str
    reason: str
    note: str
    accepted: bool
    rejected: bool
    echoed: bool
    stored: bool
    verified_state: bool
    state_change: Optional[StateChange]
    cleanup: CleanupResult
    evidence: tuple[str, ...] = ()

    def to_tip_fields(self) -> dict[str, Any]:
        sc = self.state_change
        state_payload = (
            {
                "verified": True,
                "changed": sc.changed,
                "changed_keys": list(sc.changed_keys),
                "field_applied": sc.field_applied,
                "field_value_is_noop": sc.field_value_is_noop,
                "role_gain": sc.role_gain,
                "permission_gain": sc.permission_gain,
                "tenant_changed": sc.tenant_changed,
                "owner_changed": sc.owner_changed,
                "security_impact": sc.security_impact,
            }
            if sc is not None
            else {"verified": False, "changed": False, "changed_keys": []}
        )
        return {
            "decision": self.decision,
            "note": self.note,
            "reportable": self.decision == "reportable",
            "half_finding": self.decision == "half_finding",
            "downgraded": self.decision == "downgraded",
            "killed_false_positive": self.decision == "killed_false_positive",
            "field": self.field,
            "phase": self.phase,
            "category": self.category,
            "accepted": self.accepted,
            "rejected": self.rejected,
            "echoed": self.echoed,
            "stored": self.stored,
            "state_change": state_payload,
            "cleanup": self.cleanup.to_dict(),
            "confirmed_impact": self.note if self.decision == "reportable" else "",
            "minimized_evidence": list(self.evidence),
        }

    def to_dict(self) -> dict[str, Any]:
        return self.to_tip_fields()


def evaluate_variant(
    *,
    field_name: str,
    phase: str = "harmless",
    status_code: int = 200,
    response_body: str = "",
    echoed: Optional[bool] = None,
    accepted: Optional[bool] = None,
    rejected: Optional[bool] = None,
    state_before: Optional[Mapping[str, Any]] = None,
    state_after: Optional[Mapping[str, Any]] = None,
    cleanup: Optional[CleanupResult] = None,
) -> VariantEvaluation:
    if not _valid_field(field_name):
        raise MassAssignmentError(f"invalid field name: {field_name!r}")
    if phase not in {"harmless", "privileged"}:
        raise MassAssignmentError("phase must be harmless or privileged")
    if not _is_int(status_code) or status_code < 0:
        raise MassAssignmentError("status_code must be a non-negative integer")
    if not isinstance(response_body, str):
        raise MassAssignmentError("response_body must be a string")
    body = response_body[:MAX_BODY_BYTES]
    cleanup = cleanup or CleanupResult()
    if not isinstance(cleanup, CleanupResult):
        raise MassAssignmentError("cleanup must be CleanupResult")
    if echoed is None:
        echoed = bool(field_name and field_name in body)
    if rejected is None:
        rejected = status_code == 0 or status_code >= 400
    if accepted is None:
        accepted = (200 <= status_code < 300) and not rejected
    verified = state_before is not None and state_after is not None
    sc: Optional[StateChange] = None
    if verified:
        sc = diff_state(state_before, state_after, field_name=field_name)
    stored = bool(sc and sc.field_applied)
    category = field_category(field_name)

    if sc is not None and sc.security_impact:
        flags = []
        if sc.role_gain:
            flags.append("role_gain")
        if sc.permission_gain:
            flags.append("permission_gain")
        if sc.tenant_changed:
            flags.append("tenant_changed")
        if sc.owner_changed:
            flags.append("owner_changed")
        decision = "reportable"
        reason = "verified_" + "_and_".join(flags)
        note = "Verified stored state impact via re-fetch/callback: " + ", ".join(flags) + "."
    elif sc is not None and sc.changed:
        if stored and phase == "privileged" and is_privileged_field(field_name):
            decision, reason = "half_finding", "stored_privileged_field_without_verified_impact"
            note = "Field stored in state but no verified role/tenant/owner/permission gain."
        elif stored:
            decision, reason = "downgraded", "stored_non_privileged_field"
            note = "Harmless field stored in state; no security impact proven."
        else:
            decision, reason = "downgraded", "unrelated_state_change"
            note = "State changed but target field was not stored; no impact attributed."
    elif sc is not None:
        if echoed:
            decision, reason = "killed_false_positive", "echoed_but_ignored"
            note = "Field echoed in response but re-fetched state is unchanged."
        elif rejected:
            decision, reason = "killed_false_positive", "rejected_or_ignored"
            note = "Field was ignored or rejected; no stored state change."
        else:
            decision, reason = "killed_false_positive", "accepted_without_state_change"
            note = "Accepted/null/empty/no-op response does not prove permission gain; state unchanged."
    elif rejected:
        decision, reason = "killed_false_positive", "rejected_or_ignored"
        note = "Request rejected; no state verified."
    elif echoed:
        decision, reason = "killed_false_positive", "echoed_response_only_unverified"
        note = "Echoed response field only; re-fetch/injected state verification is required."
    else:
        decision, reason = "killed_false_positive", "accepted_without_verified_impact"
        note = "No verified stored state change; accepted field is not impact."

    if not cleanup.ok:
        note = note + " Cleanup failed; promotion downgraded until cleanup succeeds."
        if decision == "reportable":
            decision = "half_finding"
        reason = reason + "+cleanup_failed"
    evidence = (
        f"status={status_code}",
        f"accepted={accepted} rejected={rejected} echoed={echoed} stored={stored}",
        "changed_keys=" + (",".join(sc.changed_keys[:20]) if sc else "unverified"),
    )
    if cleanup.detail:
        evidence = evidence + (f"cleanup_ok={cleanup.ok}", f"cleanup={redact_evidence(cleanup.detail, 120)}")
    return VariantEvaluation(
        field=field_name,
        phase=phase,
        category=category,
        decision=decision,
        reason=reason,
        note=redact_evidence(note, MAX_EVIDENCE_LEN),
        accepted=bool(accepted),
        rejected=bool(rejected),
        echoed=bool(echoed),
        stored=stored,
        verified_state=verified,
        state_change=sc,
        cleanup=cleanup,
        evidence=tuple(redact_evidence(e, 160) for e in evidence),
    )


# ---------------------------------------------------------------------------
# Injected-transport tester (offline fixtures / granted live only)
# ---------------------------------------------------------------------------
_ALLOWED_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_FORBIDDEN_HEADERS = frozenset({"host", "content-length", "transfer-encoding", "connection", "proxy-authorization"})
_HEADER_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}$")


class MassAssignmentTester:
    """Bounded executor using an injected fetcher and optional state callback."""

    def __init__(
        self,
        policy: MassAssignmentPolicy,
        *,
        fetcher: Callable[..., Any],
        state_callback: Optional[Callable[[str], Optional[Mapping[str, Any]]]] = None,
        cleanup_callback: Optional[Callable[[Mapping[str, Any]], Any]] = None,
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], None] = time.sleep,
        timeout: float = 10.0,
    ) -> None:
        if not isinstance(policy, MassAssignmentPolicy):
            raise PolicyViolation("policy must be MassAssignmentPolicy")
        if not callable(fetcher):
            raise MassAssignmentError("fetcher must be callable")
        if state_callback is not None and not callable(state_callback):
            raise MassAssignmentError("state_callback must be callable")
        if cleanup_callback is not None and not callable(cleanup_callback):
            raise MassAssignmentError("cleanup_callback must be callable")
        if not (0.1 <= float(timeout) <= MAX_TIMEOUT):
            raise MassAssignmentError(f"timeout must be in 0.1..{MAX_TIMEOUT}")
        self.policy = policy
        self.fetcher = fetcher
        self.state_callback = state_callback
        self.cleanup_callback = cleanup_callback
        self.clock = clock
        self.sleeper = sleeper
        self.timeout = float(timeout)
        self._request_count = 0
        self._last_request_at: Optional[float] = None

    def _throttle(self) -> None:
        if self._request_count >= self.policy.max_requests:
            raise PolicyViolation("rate_limit_exceeded: policy max_requests reached")
        now = self.clock()
        if self._last_request_at is not None and self.policy.min_interval > 0:
            elapsed = now - self._last_request_at
            if elapsed < self.policy.min_interval:
                self.sleeper(self.policy.min_interval - elapsed)
                now = self.clock()
        self._last_request_at = now
        self._request_count += 1

    @staticmethod
    def _validate_headers(headers: Optional[Mapping[str, str]], content_type: str) -> dict[str, str]:
        out: dict[str, str] = {}
        if headers is not None:
            if not isinstance(headers, Mapping) or len(headers) > 20:
                raise MassAssignmentError("headers must be a mapping of at most 20 entries")
            for name, value in headers.items():
                if not isinstance(name, str) or not _HEADER_RE.fullmatch(name):
                    raise MassAssignmentError(f"invalid header name: {name!r}")
                if name.lower() in _FORBIDDEN_HEADERS:
                    raise MassAssignmentError(f"header not permitted: {name!r}")
                if not isinstance(value, str) or len(value) > 2048 or any(c in value for c in "\r\n\x00"):
                    raise MassAssignmentError(f"invalid value for header {name!r}")
                out[name] = value
        if not any(k.lower() == "content-type" for k in out):
            out["Content-Type"] = content_type
        return out

    def _read_state(self, stage: str) -> Optional[Mapping[str, Any]]:
        if self.state_callback is None:
            return None
        try:
            state = self.state_callback(stage)
        except Exception as exc:  # noqa: BLE001 - fail closed
            raise MassAssignmentError(f"state_callback_failed: {exc}") from exc
        if state is None:
            return None
        return _validate_state(state, f"state_{stage}")

    def _run_cleanup(self, context: Mapping[str, Any]) -> CleanupResult:
        if self.cleanup_callback is None:
            return CleanupResult(attempted=False, ok=True)
        try:
            result = self.cleanup_callback(context)
        except Exception as exc:  # noqa: BLE001 - cleanup failure recorded
            return CleanupResult(attempted=True, ok=False, detail=f"cleanup_exception: {exc}")
        if isinstance(result, CleanupResult):
            return result
        if isinstance(result, Mapping):
            return CleanupResult(
                attempted=bool(result.get("attempted", True)),
                ok=bool(result.get("ok", False)),
                detail=str(result.get("detail", "")),
            )
        if isinstance(result, bool):
            return CleanupResult(attempted=True, ok=result, detail="cleanup callback result")
        if result is None:
            return CleanupResult(attempted=True, ok=True)
        return CleanupResult(attempted=True, ok=True, detail=str(result))

    def _execute(
        self,
        url: str,
        *,
        operation: str,
        field_name: str,
        value: Any,
        phase: str,
        kind: str,
        method: str,
        base: Optional[Mapping[str, Any]],
        headers: Optional[Mapping[str, str]],
    ) -> VariantEvaluation:
        if method not in _ALLOWED_METHODS:
            raise MassAssignmentError(f"method not permitted: {method!r}")
        self.policy.authorize(operation, field_name=field_name, url=url)
        content_type, body = build_request_payload(kind, field_name, value, base=base)
        request_headers = self._validate_headers(headers, content_type)
        self._throttle()
        before = self._read_state("before")
        try:
            raw = self.fetcher(url, method=method, headers=request_headers, body=body, timeout=self.timeout)
        except Exception as exc:  # noqa: BLE001
            raise MassAssignmentError(f"fetcher_failed: {redact_evidence(exc, 120)}") from exc
        if not isinstance(raw, tuple) or len(raw) != 3:
            raise MassAssignmentError("fetcher must return (status, headers, body)")
        status, _resp_headers, text = raw
        if not _is_int(status):
            raise MassAssignmentError("fetcher status must be an integer")
        body_text = text if isinstance(text, str) else ("" if text is None else str(text))
        after = self._read_state("after")
        cleanup = self._run_cleanup(
            {
                "url": url,
                "field": field_name,
                "kind": kind,
                "operation": operation,
                "status": status,
            }
        )
        return evaluate_variant(
            field_name=field_name,
            phase=phase,
            status_code=status,
            response_body=body_text,
            state_before=before,
            state_after=after,
            cleanup=cleanup,
        )

    def run_variant(
        self,
        url: str,
        variant: MassAssignmentVariant,
        *,
        kind: str = "json",
        method: str = "POST",
        base: Optional[Mapping[str, Any]] = None,
        headers: Optional[Mapping[str, str]] = None,
    ) -> VariantEvaluation:
        if not isinstance(variant, MassAssignmentVariant):
            raise MassAssignmentError("variant must be MassAssignmentVariant")
        if kind not in VARIANT_KINDS:
            raise MassAssignmentError(f"unsupported kind: {kind!r}")
        operation = "merge" if kind == "merge" else "mutation"
        if kind == "merge" and method == "POST":
            method = "PATCH"
        return self._execute(
            url,
            operation=operation,
            field_name=variant.field,
            value=variant.value,
            phase=variant.phase,
            kind=kind,
            method=method,
            base=base,
            headers=headers,
        )

    def run_merge(
        self,
        url: str,
        field_name: str,
        value: Any,
        *,
        base: Optional[Mapping[str, Any]] = None,
        headers: Optional[Mapping[str, str]] = None,
    ) -> VariantEvaluation:
        if not _valid_field(field_name):
            raise MassAssignmentError(f"invalid field name: {field_name!r}")
        phase = "privileged" if is_privileged_field(field_name) else "harmless"
        content_type, body = build_request_payload("merge", field_name, value, base=base)
        del content_type, body  # rebuilt inside _execute after policy/validation
        return self._execute(
            url,
            operation="merge",
            field_name=field_name,
            value=value,
            phase=phase,
            kind="merge",
            method="PATCH",
            base=base,
            headers=headers,
        )


__all__ = [
    "CleanupResult",
    "DECISIONS",
    "FieldInventory",
    "HARMLESS_PROBE_FIELD",
    "HARMLESS_PROBE_VALUE",
    "MassAssignmentError",
    "MassAssignmentPolicy",
    "MassAssignmentTester",
    "MassAssignmentVariant",
    "PolicyViolation",
    "StateChange",
    "VariantEvaluation",
    "VariantPlan",
    "build_field_inventory",
    "build_request_payload",
    "benign_value_for",
    "diff_state",
    "evaluate_variant",
    "extract_form_fields",
    "extract_graphql_schema_fields",
    "extract_js_fields",
    "extract_json_object_keys",
    "extract_openapi_fields",
    "field_category",
    "generate_variants",
    "is_privileged_field",
    "redact_evidence",
]
