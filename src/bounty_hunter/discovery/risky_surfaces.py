"""Detection-only inventory for high-risk vulnerability classes.

Command injection, unsafe deserialization, sandbox escape, code runners,
template engines, and file parsers are *detected and classified*, never
exploited. This module only plans benign loopback/local-fixture canaries,
recommends manual authorized validation, blocks promotion until
program-approved proof exists, and refuses forbidden actions (metadata access,
target web-root writes, stolen credentials, exploitation enablement).
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from dataclasses import dataclass
from typing import Any, Mapping, Optional, Sequence

from bounty_hunter.tools.sdk.base import ToolSafetyError, redact_secrets

MAX_SURFACES = 100
MAX_TEXT = 65536
MAX_EVIDENCE_LEN = 180
MAX_CONFIG_DEPTH = 8
MAX_CONFIG_ITEMS = 200
MAX_CANARY_MARKER = 64

SURFACE_KINDS = frozenset(
    {
        "command_injection",
        "unsafe_deserialization",
        "sandbox_escape",
        "code_runner",
        "template_engine",
        "file_parser",
        "opaque_field",
    }
)
TRUST_BOUNDARIES = frozenset(
    {
        "remote_unauthenticated",
        "remote_authenticated",
        "remote_privileged",
        "cross_tenant",
        "local_user",
        "internal_service",
        "unknown",
    }
)
IMPACT_BY_KIND = {
    "command_injection": "remote_code_execution",
    "unsafe_deserialization": "rce_or_data_tampering",
    "sandbox_escape": "sandbox_escape",
    "code_runner": "arbitrary_code_execution",
    "template_engine": "server_side_template_injection",
    "file_parser": "parser_bug_file_read_or_rce",
    "opaque_field": "unsafe_deserialization_or_tampering",
}
PROOF_REQUIRED_FIELDS = (
    "program_approved",
    "authorization_reference",
    "manual_validation_complete",
    "benign_canary_only",
    "no_exploitation",
    "result_summary",
)
METADATA_HOSTS = re.compile(
    r"(?i)(?:169\.254\.169\.254|169\.254\.170\.2|169\.254\.169\.123|100\.100\.100\.200|"
    r"fd00:ec2::254|metadata\.google\.internal|metadata\.azure\.com|metadata\.digitalocean\.com|"
    r"instance-data|metadata\.oraclecloud\.com)"
)
_TARGET_WRITE_KEYS = frozenset(
    {
        "write_path", "output_path", "output_file", "target_write", "write_to_target",
        "upload_to_target", "web_root", "webroot", "document_root", "write_output_to",
        "target_web_root", "write_file_path", "webroot_write",
    }
)
_WEB_ROOT_PATH_RE = re.compile(
    r"(?i)(?:/var/www|/srv/www|/usr/share/nginx/html|/var/www/html|public_html|wwwroot|htdocs|/app/public|/var/app/current/public)"
)
_STOLEN_KEYS = frozenset(
    {
        "stolen_credentials", "stolen_credential", "stolen_session", "use_stolen_credentials",
        "use_stolen_session", "harvested_credentials", "leaked_credentials", "victim_credentials",
        "credentials_from_other_user", "other_user_password", "reuse_stolen_cookie",
    }
)
_STOLEN_PHRASE_RE = re.compile(r"(?i)\b(?:use|reuse|with|using)\s+(?:the\s+)?stolen\s+(?:credential|credentials|session|cookie|token|password)s?\b")
_EXPLOIT_KEYS = frozenset(
    {
        "enable_exploitation", "allow_exploitation", "exploit", "exploit_payload", "execute_command",
        "run_command", "command_payload", "shell_command", "send_payload", "payload", "rce",
        "reverse_shell", "read_file", "file_read", "ssrf_probe", "run_payload", "allowed_to_exploit",
        "execute_payload", "exploit_code", "command_to_run",
    }
)
_DANGEROUS_VALUE_RE = re.compile(
    r"(?is)(?:;\s*(?:id|whoami|cat|ls|curl|wget|nc|bash|sh|powershell)\b|&&\s*(?:id|whoami|cat|curl)\b|"
    r"\$\([^)]{1,80}\)|`[^`]{1,80}`|/etc/passwd|cmd\.exe\s*/c|powershell\s+-(?:enc|e)\b|<script\b)"
)


class RiskySurfaceError(ToolSafetyError):
    """Malformed risky-surface input or canary plan."""


class ForbiddenActionError(RiskySurfaceError):
    """A forbidden action/config was detected and refused with a reason."""


def redact_evidence(value: Any, limit: int = MAX_EVIDENCE_LEN) -> str:
    text = re.sub(r"\s+", " ", str(value if value is not None else "")).strip()
    text = redact_secrets(text)
    text = re.sub(r"(?i)((?:token|secret|password|session|auth)[\"']?\s*[:=]\s*[\"']?)([^\"'\s,&;]{3,})", r"\1[REDACTED]", text)
    return text[: max(1, min(int(limit), MAX_EVIDENCE_LEN))]


@dataclass(frozen=True)
class SurfaceSpec:
    name: str
    value: str = ""
    location: str = ""
    context: str = ""
    kind_hint: str = ""
    authenticated: bool = False
    public: bool = False
    privileged: bool = False
    cross_tenant: bool = False
    local: bool = False
    internal: bool = False


@dataclass(frozen=True)
class RiskySurface:
    kind: str
    name: str
    location: str
    evidence: str
    trust_boundary: str
    likely_impact: str
    confidence: str
    promotion_blocked: bool = True
    recommendation: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "name": self.name,
            "location": self.location,
            "evidence": redact_evidence(self.evidence, 120),
            "trust_boundary": self.trust_boundary,
            "likely_impact": self.likely_impact,
            "confidence": self.confidence,
            "promotion_blocked": self.promotion_blocked,
            "recommendation": redact_evidence(self.recommendation, MAX_EVIDENCE_LEN),
        }


# ---------------------------------------------------------------------------
# Surface detection and classification
# ---------------------------------------------------------------------------
_DETECTION_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "sandbox_escape",
        re.compile(
            r"(?i)(sandbox.{0,40}(?:escape|breakout|jail)|(?:escape|breakout).{0,40}sandbox|"
            r"container.{0,30}escape|seccomp|namespace.{0,20}escape)"
        ),
        "medium",
    ),
    (
        "unsafe_deserialization",
        re.compile(
            r"(?i)(pickle|yaml\.load|unserialize|ObjectInputStream|readObject|marshal\.loads?|"
            r"\.NET\s+BinaryFormatter|deserialize|deserialization|fromBuffer|php\s+serialized)"
        ),
        "high",
    ),
    (
        "template_engine",
        re.compile(
            r"(?i)(jinja|twig|handlebars|mustache|freemarker|velocity|thymeleaf|\berb\b|"
            r"render_template|template[_-]?engine|ssti)"
        ),
        "medium",
    ),
    (
        "code_runner",
        re.compile(
            r"(?i)(run[_-]?code|code[_-]?runner|playground|notebook|\brepl\b|execute[_-]?code|"
            r"interpreter|eval\(|new\s+function|vm\.runin|code[_-]?execution|lambda[_-]?runner)"
        ),
        "high",
    ),
    (
        "command_injection",
        re.compile(
            r"(?i)(?:^|[\s_.\-/])(cmd|command|exec|execute|shell|ping|hostname|host|ip|target|args?|"
            r"system|process|script|os_command)(?:$|[\s_.\-/])|subprocess|child_process|os\.system|"
            r"execsync|shell\s*=\s*true|popen|runtime\.getruntime"
        ),
        "high",
    ),
    (
        "file_parser",
        re.compile(
            r"(?i)(upload|filename|filepath|file_path|multipart|archive|zip|tar\b|xml|pdf|"
            r"image[_-]?parser|document[_-]?parser|file[_-]?parser|parser[_-]?endpoint|\bimport\b)"
        ),
        "medium",
    ),
    (
        "opaque_field",
        re.compile(
            r"(?i)(?:^|[\s_.\-])(blob|state|opaque|serialized|encoded|b64|payload|session|token|data)"
            r"(?:$|[\s_.\-])|^[A-Za-z0-9+/=_-]{24,}$"
        ),
        "low",
    ),
)
_SAFE_INPUT_RE = re.compile(r"^[A-Za-z0-9_$.\-]{1,120}$")


def _coerce_spec(raw: Any) -> SurfaceSpec:
    if isinstance(raw, SurfaceSpec):
        return raw
    if isinstance(raw, Mapping):
        allowed = {
            "name", "value", "location", "context", "kind_hint", "authenticated",
            "public", "privileged", "cross_tenant", "local", "internal",
        }
        unknown = set(raw) - allowed
        if unknown:
            raise RiskySurfaceError(f"surface spec has unknown keys: {', '.join(sorted(str(k) for k in unknown))}")
        bools = {}
        for key in ("authenticated", "public", "privileged", "cross_tenant", "local", "internal"):
            val = raw.get(key, False)
            if not isinstance(val, bool):
                raise RiskySurfaceError(f"surface.{key} must be a boolean")
            bools[key] = val
        return SurfaceSpec(
            name=raw.get("name", ""),
            value=raw.get("value", ""),
            location=raw.get("location", ""),
            context=raw.get("context", ""),
            kind_hint=raw.get("kind_hint", ""),
            **bools,
        )
    raise RiskySurfaceError("surface spec must be a mapping or SurfaceSpec")


def _spec_text(spec: SurfaceSpec) -> str:
    parts = [spec.name, spec.value, spec.location, spec.context]
    for idx, part in enumerate(parts):
        if not isinstance(part, str):
            raise RiskySurfaceError(f"surface field[{idx}] must be a string")
        if len(part) > 1024:
            raise RiskySurfaceError("surface field exceeds 1024 characters")
    combined = " ".join(p for p in parts if p)
    if not combined.strip():
        raise RiskySurfaceError("surface spec requires a name or context")
    if any(ord(c) < 0x20 and c not in "\t" for c in combined):
        raise RiskySurfaceError("surface fields contain control characters")
    return combined


def classify_trust_boundary(
    *,
    authenticated: bool = False,
    public: bool = False,
    privileged: bool = False,
    cross_tenant: bool = False,
    local: bool = False,
    internal: bool = False,
) -> str:
    flags = {
        "authenticated": authenticated,
        "public": public,
        "privileged": privileged,
        "cross_tenant": cross_tenant,
        "local": local,
        "internal": internal,
    }
    for key, val in flags.items():
        if not isinstance(val, bool):
            raise RiskySurfaceError(f"trust flag {key} must be a boolean")
    if cross_tenant:
        return "cross_tenant"
    if privileged:
        return "remote_privileged"
    if local:
        return "local_user"
    if internal:
        return "internal_service"
    if public:
        return "remote_unauthenticated"
    if authenticated:
        return "remote_authenticated"
    return "unknown"


def _make_surface(kind: str, spec: SurfaceSpec, text: str, confidence: str, location: str = "") -> RiskySurface:
    boundary = classify_trust_boundary(
        authenticated=spec.authenticated,
        public=spec.public,
        privileged=spec.privileged,
        cross_tenant=spec.cross_tenant,
        local=spec.local,
        internal=spec.internal,
    )
    surface = RiskySurface(
        kind=kind,
        name=spec.name or kind,
        location=location or spec.location or "input",
        evidence=redact_evidence(text, 140),
        trust_boundary=boundary,
        likely_impact=IMPACT_BY_KIND[kind],
        confidence=confidence,
        promotion_blocked=True,
    )
    return RiskySurface(
        kind=surface.kind,
        name=surface.name,
        location=surface.location,
        evidence=surface.evidence,
        trust_boundary=surface.trust_boundary,
        likely_impact=surface.likely_impact,
        confidence=surface.confidence,
        promotion_blocked=True,
        recommendation=safe_recommendation(surface),
    )


def detect_surface(raw_spec: Any, *, text: str = "") -> Optional[RiskySurface]:
    spec = _coerce_spec(raw_spec)
    combined = _spec_text(spec)
    if text:
        if not isinstance(text, str) or len(text) > MAX_TEXT:
            raise RiskySurfaceError(f"text must be a bounded string (max {MAX_TEXT})")
        combined = combined + " " + text[:1024]
    if spec.kind_hint:
        if spec.kind_hint not in SURFACE_KINDS:
            raise RiskySurfaceError(f"unsupported kind_hint: {spec.kind_hint!r}")
        return _make_surface(spec.kind_hint, spec, combined, "high")
    for kind, rx, confidence in _DETECTION_RULES:
        match = rx.search(combined)
        if match:
            return _make_surface(kind, spec, match.group(0)[:120], confidence)
    return None


def detect_text_surfaces(text: str, *, location: str = "text") -> tuple[RiskySurface, ...]:
    if not isinstance(text, str) or len(text) > MAX_TEXT or any(c == "\x00" for c in text):
        raise RiskySurfaceError(f"text must be a bounded string without NUL (max {MAX_TEXT})")
    found: list[RiskySurface] = []
    seen: set[str] = set()
    for kind, rx, confidence in _DETECTION_RULES:
        match = rx.search(text)
        if match and kind not in seen:
            seen.add(kind)
            spec = SurfaceSpec(name=f"text_{kind}", location=location, context=match.group(0)[:120])
            found.append(_make_surface(kind, spec, match.group(0)[:120], confidence, location=location))
    return tuple(found)


def detect_surfaces(specs: Sequence[Any], *, text: str = "") -> tuple[RiskySurface, ...]:
    if not isinstance(specs, Sequence) or isinstance(specs, (str, bytes)):
        raise RiskySurfaceError("specs must be a sequence")
    if len(specs) > MAX_SURFACES:
        raise RiskySurfaceError(f"specs exceeds {MAX_SURFACES} entries")
    if text and (not isinstance(text, str) or len(text) > MAX_TEXT):
        raise RiskySurfaceError("text exceeds bound")
    out: list[RiskySurface] = []
    seen: set[tuple[str, str, str]] = set()
    for raw in specs:
        surface = detect_surface(raw, text="")
        if surface is None:
            continue
        key = (surface.kind, surface.name, surface.location)
        if key not in seen:
            seen.add(key)
            out.append(surface)
    if text:
        for surface in detect_text_surfaces(text):
            key = (surface.kind, surface.name, surface.location)
            if key not in seen:
                seen.add(key)
                out.append(surface)
    return tuple(out)


# ---------------------------------------------------------------------------
# Forbidden actions / config refusal
# ---------------------------------------------------------------------------
def _truthy(value: Any) -> bool:
    if value is None or value is False:
        return False
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, (list, tuple, dict, set)):
        return bool(value)
    return bool(value)


def _scan_forbidden_text(text: str, reasons: list[str], *, metadata_allowed: bool) -> None:
    if METADATA_HOSTS.search(text):
        if not metadata_allowed and "metadata_service_access_forbidden" not in reasons:
            reasons.append("metadata_service_access_forbidden")
    if _WEB_ROOT_PATH_RE.search(text):
        if "target_web_root_write_forbidden" not in reasons:
            reasons.append("target_web_root_write_forbidden")
    if _STOLEN_PHRASE_RE.search(text):
        if "stolen_credentials_forbidden" not in reasons:
            reasons.append("stolen_credentials_forbidden")
    if _DANGEROUS_VALUE_RE.search(text):
        if "exploitation_payload_forbidden" not in reasons:
            reasons.append("exploitation_payload_forbidden")


def find_forbidden_actions(config: Any) -> tuple[str, ...]:
    """Return explicit refusal reasons for forbidden config/attempts (empty = safe)."""
    metadata_allowed = False
    if isinstance(config, Mapping):
        metadata_allowed = (
            config.get("program_allows_metadata") is True
            and config.get("proof_minimal") is True
        )
    reasons: list[str] = []
    seen_items = 0

    def walk(node: Any, depth: int) -> None:
        nonlocal seen_items
        if depth > MAX_CONFIG_DEPTH:
            raise RiskySurfaceError("config depth exceeds bound")
        seen_items += 1
        if seen_items > MAX_CONFIG_ITEMS:
            raise RiskySurfaceError("config item count exceeds bound")
        if isinstance(node, Mapping):
            for key, value in node.items():
                if not isinstance(key, str):
                    raise RiskySurfaceError("config keys must be strings")
                if len(key) > 128:
                    raise RiskySurfaceError("config key exceeds length bound")
                low = key.lower()
                if _truthy(value):
                    if low in _TARGET_WRITE_KEYS:
                        if "target_web_root_write_forbidden" not in reasons:
                            reasons.append("target_web_root_write_forbidden")
                    if low in _STOLEN_KEYS:
                        if "stolen_credentials_forbidden" not in reasons:
                            reasons.append("stolen_credentials_forbidden")
                    if low in _EXPLOIT_KEYS:
                        if "exploitation_not_permitted" not in reasons:
                            reasons.append("exploitation_not_permitted")
                if METADATA_HOSTS.search(key):
                    if not metadata_allowed and "metadata_service_access_forbidden" not in reasons:
                        reasons.append("metadata_service_access_forbidden")
                if _WEB_ROOT_PATH_RE.search(key):
                    if "target_web_root_write_forbidden" not in reasons:
                        reasons.append("target_web_root_write_forbidden")
                walk(value, depth + 1)
        elif isinstance(node, (list, tuple)):
            if len(node) > 50:
                raise RiskySurfaceError("config list exceeds 50 entries")
            for item in node:
                walk(item, depth + 1)
        elif isinstance(node, str):
            if len(node) > MAX_TEXT:
                raise RiskySurfaceError("config string exceeds bound")
            _scan_forbidden_text(node, reasons, metadata_allowed=metadata_allowed)
        elif node is not None and not isinstance(node, (bool, int, float)):
            raise RiskySurfaceError(f"unsupported config value type: {type(node).__name__}")

    walk(config, 0)
    return tuple(reasons)


def assert_no_forbidden_actions(config: Any) -> None:
    reasons = find_forbidden_actions(config)
    if reasons:
        raise ForbiddenActionError("forbidden_action_refused: " + ", ".join(reasons))


# ---------------------------------------------------------------------------
# Canary planning (benign loopback/local fixture only)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class CanaryPlan:
    surface_kind: str
    surface_name: str
    target_scope: str
    bind_host: str
    marker: str
    steps: tuple[str, ...]
    cleanup: str
    payload_executed: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "surface_kind": self.surface_kind,
            "surface_name": self.surface_name,
            "target_scope": self.target_scope,
            "bind_host": self.bind_host,
            "marker": self.marker,
            "steps": list(self.steps),
            "cleanup": self.cleanup,
            "payload_executed": self.payload_executed,
        }


_CANARY_STEPS = {
    "command_injection": (
        "Stand up a local loopback fixture that records the literal parameter without executing it",
        "Submit only the benign alphanumeric marker to the fixture",
        "Confirm the fixture logged the literal marker and no process ran",
    ),
    "unsafe_deserialization": (
        "Use a local fixture with strict type allowlisting and no gadget classes",
        "Submit only the benign marker in the fixture's expected benign format",
        "Confirm the parser accepted or rejected safely without code execution",
    ),
    "sandbox_escape": (
        "Run a local loopback fixture inside an isolated test sandbox you own",
        "Verify the fixture only records the benign marker, never escapes isolation",
        "Confirm no host files or processes were touched",
    ),
    "code_runner": (
        "Stand up a local fixture code runner that echoes the benign marker only",
        "Submit the marker as data, never executable code",
        "Confirm the fixture echoed the literal marker and executed nothing",
    ),
    "template_engine": (
        "Render only a local fixture template with the arithmetic marker",
        "Confirm evaluation occurs locally in your own fixture only",
        "Record the fixture output and remove the fixture",
    ),
    "file_parser": (
        "Use a local fixture parser with a benign marker-bearing sample you own",
        "Confirm parsing behavior locally without reading real target files",
        "Record parser result and delete the fixture sample",
    ),
    "opaque_field": (
        "Decode/encode the opaque marker only in a local fixture you own",
        "Use the benign alphanumeric marker, never live serialized gadgets",
        "Confirm round-trip behavior locally and clean up fixture state",
    ),
}
_DEFAULT_STEPS = (
    "Stand up a local loopback fixture you own",
    "Submit only the benign alphanumeric marker",
    "Record the fixture behavior and remove the fixture",
)


def _validate_bind_host(bind_host: str) -> str:
    if not isinstance(bind_host, str) or not bind_host.strip():
        raise RiskySurfaceError("bind_host is required")
    host = bind_host.strip().lower()
    if host == "localhost":
        return host
    try:
        ip = ipaddress.ip_address(host)
    except ValueError as exc:
        raise RiskySurfaceError(f"bind_host must be loopback (localhost/127.0.0.1/::1): {bind_host!r}") from exc
    if not ip.is_loopback:
        raise RiskySurfaceError(f"bind_host must be loopback only: {bind_host!r}")
    return host


def build_canary_plan(
    surface: RiskySurface | str,
    *,
    bind_host: str = "127.0.0.1",
    marker: Optional[str] = None,
    surface_name: str = "",
) -> CanaryPlan:
    """Build a benign local/loopback canary plan; contains no exploit payloads."""
    if isinstance(surface, RiskySurface):
        kind, name = surface.kind, surface.name
    elif isinstance(surface, str) and surface in SURFACE_KINDS:
        kind, name = surface, surface_name or surface
    else:
        raise RiskySurfaceError(f"surface must be RiskySurface or a known kind: {surface!r}")
    if kind not in SURFACE_KINDS:
        raise RiskySurfaceError(f"unsupported surface kind: {kind!r}")
    host = _validate_bind_host(bind_host)
    if marker is None:
        digest = hashlib.sha256(f"{kind}:{name}".encode("utf-8")).hexdigest()[:10]
        marker_value = f"cs-canary-{digest}"
    else:
        if not isinstance(marker, str) or not re.fullmatch(r"[A-Za-z0-9_.\-]{1,64}", marker):
            raise RiskySurfaceError("canary marker must be 1..64 safe alphanumeric characters")
        marker_value = marker
    assert_no_forbidden_actions({"marker": marker_value})
    plan = CanaryPlan(
        surface_kind=kind,
        surface_name=(name or kind)[:64],
        target_scope="local_fixture",
        bind_host=host,
        marker=marker_value,
        steps=_CANARY_STEPS.get(kind, _DEFAULT_STEPS),
        cleanup="Stop and remove the local fixture; delete any recorded marker data.",
        payload_executed=False,
    )
    return validate_canary_plan(plan)


def validate_canary_plan(plan: CanaryPlan) -> CanaryPlan:
    if not isinstance(plan, CanaryPlan):
        raise RiskySurfaceError("plan must be CanaryPlan")
    if plan.surface_kind not in SURFACE_KINDS:
        raise RiskySurfaceError(f"unsupported surface kind: {plan.surface_kind!r}")
    if plan.target_scope not in {"local_fixture", "loopback"}:
        raise RiskySurfaceError("canary plan must target local_fixture or loopback only")
    _validate_bind_host(plan.bind_host)
    if not isinstance(plan.marker, str) or not re.fullmatch(r"[A-Za-z0-9_.\-]{1,64}", plan.marker):
        raise RiskySurfaceError("canary marker is invalid")
    if plan.payload_executed is not False:
        raise RiskySurfaceError("canary plan must never execute payloads")
    if not plan.steps or len(plan.steps) > 10:
        raise RiskySurfaceError("canary plan must have 1..10 bounded steps")
    assert_no_forbidden_actions(plan.to_dict())
    return plan


def safe_recommendation(surface: RiskySurface | str) -> str:
    kind = surface.kind if isinstance(surface, RiskySurface) else str(surface)
    return (
        f"Detection only for {kind}: perform manual, authorized validation in an owned "
        "local fixture using a benign loopback canary marker; do not attempt command "
        "execution, file reads, target writes, or metadata-service access. Promotion "
        "remains blocked until a program-approved proof exists."
    )


# ---------------------------------------------------------------------------
# Promotion gate (blocked until program-approved proof)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class PromotionDecision:
    surface: RiskySurface
    promotable: bool
    decision: str  # "blocked" | "reportable"
    reasons: tuple[str, ...]
    required_proof: tuple[str, ...] = PROOF_REQUIRED_FIELDS

    def to_dict(self) -> dict[str, Any]:
        return {
            "surface": self.surface.to_dict(),
            "promotable": self.promotable,
            "decision": self.decision,
            "reasons": list(self.reasons),
            "required_proof": list(self.required_proof),
        }


def evaluate_promotion(
    surface: RiskySurface,
    *,
    proof: Optional[Mapping[str, Any]] = None,
    program_approved_proof: bool = False,
    manual_validation_complete: bool = False,
) -> PromotionDecision:
    """Never promote high-risk classes without explicit program-approved proof."""
    if not isinstance(surface, RiskySurface):
        raise RiskySurfaceError("surface must be RiskySurface")
    reasons: list[str] = []
    if proof is not None:
        if not isinstance(proof, Mapping):
            raise RiskySurfaceError("proof must be a mapping")
        reasons.extend(find_forbidden_actions(proof))
        if reasons:
            raise ForbiddenActionError("forbidden_action_refused: " + ", ".join(reasons))
    if not program_approved_proof:
        reasons.append("promotion_blocked:program_approved_proof_required")
    if manual_validation_complete and not program_approved_proof:
        reasons.append("manual_validation_alone_insufficient")
    if proof is None:
        reasons.append("proof_missing")
    else:
        if proof.get("program_approved") is not True:
            reasons.append("proof_missing:program_approved")
        ref = proof.get("authorization_reference")
        if not isinstance(ref, str) or not ref.strip() or len(ref) > 128:
            reasons.append("proof_missing:authorization_reference")
        if proof.get("manual_validation_complete") is not True:
            reasons.append("proof_missing:manual_validation_complete")
        if proof.get("benign_canary_only") is not True:
            reasons.append("proof_missing:benign_canary_only")
        if proof.get("no_exploitation") is not True:
            reasons.append("proof_missing:no_exploitation")
        summary = proof.get("result_summary")
        if not isinstance(summary, str) or not summary.strip() or len(summary) > 500:
            reasons.append("proof_missing:result_summary")
    # Manual-only signal never unblocks promotion.
    if not program_approved_proof and manual_validation_complete:
        pass
    unique = tuple(dict.fromkeys(reasons))
    promotable = not unique
    return PromotionDecision(
        surface=surface,
        promotable=promotable,
        decision="reportable" if promotable else "blocked",
        reasons=unique,
    )


__all__ = [
    "CanaryPlan",
    "ForbiddenActionError",
    "IMPACT_BY_KIND",
    "PROOF_REQUIRED_FIELDS",
    "PromotionDecision",
    "RiskySurface",
    "RiskySurfaceError",
    "SURFACE_KINDS",
    "SurfaceSpec",
    "TRUST_BOUNDARIES",
    "assert_no_forbidden_actions",
    "build_canary_plan",
    "classify_trust_boundary",
    "detect_surface",
    "detect_surfaces",
    "detect_text_surfaces",
    "evaluate_promotion",
    "find_forbidden_actions",
    "redact_evidence",
    "safe_recommendation",
    "validate_canary_plan",
]
