"""Deterministic stored-rendering marker workflow (XSS / template / linkification).

Uses unique benign markers only: arithmetic template markers, inert custom
elements without event handlers, and reserved ``.invalid`` links. No data-theft
or exfiltration payloads are generated or accepted. Live rendering requires
explicit authorization plus tester-owned workspace/mailbox; local fixtures are
the default. Promotion requires victim-reachable or privileged render surfaces.
"""

from __future__ import annotations

import hashlib
import html
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Mapping, Optional, Sequence

from bounty_hunter.tools.sdk.base import ToolSafetyError, redact_secrets

MAX_RENDER_BYTES = 262144
MAX_MARKER_LEN = 256
MAX_SEED_LEN = 128
MAX_SURFACES = 32
MAX_FIELDS = 100
MAX_EVIDENCE_LEN = 180

MARKER_KINDS = frozenset({"text", "template", "xss", "link"})
RENDER_CONTEXTS = frozenset(
    {
        "template_evaluated",
        "escaped",
        "stripped",
        "absent_or_stripped",
        "html_comment",
        "script",
        "html_attribute",
        "unsafe_tag",
        "html_text",
        "linkified",
    }
)
SANITIZER_RESULTS = frozenset({"untouched", "sanitized", "stripped", "escaped", "unknown"})
TRUSTED_TYPES_STATES = frozenset({"enforced", "report_only", "none", "unknown"})
DECISIONS = ("reportable", "half_finding", "downgraded", "killed_false_positive")

# Hard safety check for generated/imported marker payloads (no theft/exfil).
_DANGEROUS_MARKER_RE = re.compile(
    r"(?is)<\s*script|javascript\s*:|data\s*:\s*text/html|\bon[a-z]{3,}\s*=|"
    r"document\s*\.\s*cookie|window\s*\.|fetch\s*\(|xmlhttprequest|\beval\s*\(|"
    r"\bimport\s*\(|\bsrc\s*=|\bhref\s*=\s*['\"]?(?:javascript|data):|"
    r"\.send\s*\(|sendbeacon|new\s+image\s*\("
)
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


class StoredMarkerError(ToolSafetyError):
    """Malformed marker, surface, render observation, or report input."""


class StoredMarkerPolicyError(StoredMarkerError):
    """Rendering was refused by authorization/ownership gating."""


class MarkerSafetyError(StoredMarkerError):
    """Marker payload contains unsafe/theft-like constructs."""


def redact_evidence(value: Any, limit: int = MAX_EVIDENCE_LEN) -> str:
    text = re.sub(r"\s+", " ", str(value if value is not None else "")).strip()
    text = redact_secrets(text)
    text = _EMAIL_RE.sub("[REDACTED:EMAIL]", text)
    text = re.sub(r"(?i)((?:token|secret|password|session|csrf|auth)[\"']?\s*[:=]\s*[\"']?)([^\"'\s,&;]{3,})", r"\1[REDACTED]", text)
    return text[: max(1, min(int(limit), MAX_EVIDENCE_LEN))]


# ---------------------------------------------------------------------------
# Surface / stored-field inventory
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class RenderSurface:
    name: str
    field: str
    category: str
    victim_reachable: bool
    privileged: bool = False
    self_only: bool = False
    mail_client: bool = False
    description: str = ""


SURFACE_CATALOG: tuple[RenderSurface, ...] = (
    RenderSurface("profile", "profile_bio", "profile", True, description="Public/other-user profile bio"),
    RenderSurface("display_name", "display_name", "profile", True, description="Display name rendered to other users"),
    RenderSurface("comment", "comment_body", "comment", True, description="Stored comment rendered to readers"),
    RenderSurface("leaderboard", "leaderboard_name", "leaderboard", True, description="Leaderboard label"),
    RenderSurface("ticket", "ticket_subject", "ticket", True, description="Support ticket view for agents"),
    RenderSurface("filename", "attachment_filename", "file", True, description="Stored attachment filename in listings"),
    RenderSurface("email_template", "email_template_body", "email", True, privileged=True, description="Admin-edited template sent to recipients"),
    RenderSurface("chat_linkifier", "chat_message", "chat", True, description="Collaborative chat message linkifier"),
    RenderSurface("admin_preview", "preview_content", "admin", True, privileged=True, description="Privileged admin preview render"),
    RenderSurface("export", "export_cell", "export", True, description="Exported spreadsheet/document cell"),
    RenderSurface("pdf", "pdf_content", "pdf", True, description="Server-side PDF generation output"),
    RenderSurface("email", "email_body", "email", True, mail_client=True, description="Email body rendered in mail client"),
)
_SURFACES_BY_NAME = {surface.name: surface for surface in SURFACE_CATALOG}


def list_surfaces() -> tuple[RenderSurface, ...]:
    return SURFACE_CATALOG


def get_surface(name: str) -> RenderSurface:
    if not isinstance(name, str) or name not in _SURFACES_BY_NAME:
        raise StoredMarkerError(f"unknown render surface: {name!r}")
    return _SURFACES_BY_NAME[name]


@dataclass(frozen=True)
class SurfaceInventory:
    surfaces: tuple[RenderSurface, ...]
    custom_fields: tuple[str, ...]
    stored_fields: tuple[str, ...]


def build_surface_inventory(
    *,
    fields: Sequence[str] = (),
    surfaces: Optional[Sequence[str]] = None,
) -> SurfaceInventory:
    if not isinstance(fields, Sequence) or isinstance(fields, (str, bytes)) or len(fields) > MAX_FIELDS:
        raise StoredMarkerError(f"fields must be a sequence of at most {MAX_FIELDS} strings")
    clean_fields: list[str] = []
    for raw in fields:
        if not isinstance(raw, str) or not raw.strip() or len(raw) > 64 or any(c in raw for c in "\r\n\x00"):
            raise StoredMarkerError(f"invalid stored field name: {raw!r}")
        name = raw.strip()
        if name not in clean_fields:
            clean_fields.append(name)
    if surfaces is None:
        selected = SURFACE_CATALOG
    else:
        if not isinstance(surfaces, Sequence) or isinstance(surfaces, (str, bytes)) or not surfaces or len(surfaces) > MAX_SURFACES:
            raise StoredMarkerError(f"surfaces must be 1..{MAX_SURFACES} surface names")
        selected = tuple(get_surface(name) for name in surfaces)
    stored = [s.field for s in selected]
    for name in clean_fields:
        if name not in stored:
            stored.append(name)
    return SurfaceInventory(surfaces=tuple(selected), custom_fields=tuple(clean_fields), stored_fields=tuple(stored))


# ---------------------------------------------------------------------------
# Safe deterministic markers
# ---------------------------------------------------------------------------
def validate_marker_payload(payload: str) -> None:
    if not isinstance(payload, str) or not payload or len(payload) > MAX_MARKER_LEN:
        raise MarkerSafetyError("marker payload must be a bounded nonempty string")
    if any(ord(ch) < 0x20 and ch not in "\t" for ch in payload) or "\x00" in payload:
        raise MarkerSafetyError("marker payload contains control characters")
    if _DANGEROUS_MARKER_RE.search(payload):
        raise MarkerSafetyError("marker payload contains script/theft/exfiltration constructs")
    if "http://" in payload.lower() or "https://" in payload.lower():
        if not re.fullmatch(r"https://cs-[a-f0-9]{8,32}\.example\.invalid/[A-Za-z0-9_-]{0,32}", payload):
            raise MarkerSafetyError("marker URL must target the reserved .invalid test domain")


@dataclass(frozen=True)
class StoredMarker:
    marker_id: str
    kind: str
    payload: str
    expected: str
    safe: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "marker_id": self.marker_id,
            "kind": self.kind,
            "payload": self.payload,
            "expected": self.expected,
            "safe": self.safe,
        }


def generate_marker(seed: str, *, kind: str = "text", label: str = "") -> StoredMarker:
    """Deterministic unique benign marker: arithmetic template, inert tag, or .invalid link."""
    if not isinstance(seed, str) or not seed.strip() or len(seed) > MAX_SEED_LEN or any(c in seed for c in "\r\n\x00"):
        raise StoredMarkerError(f"seed must be a bounded nonempty string (max {MAX_SEED_LEN})")
    if kind not in MARKER_KINDS:
        raise StoredMarkerError(f"unsupported marker kind: {kind!r}")
    if not isinstance(label, str) or len(label) > 64 or any(c in label for c in "\r\n\x00"):
        raise StoredMarkerError("label must be a bounded string")
    nonce = hashlib.sha256(f"{seed}:{kind}:{label}".encode("utf-8")).hexdigest()[:12]
    marker_id = f"cs-{nonce}"
    if kind == "text":
        payload, expected = marker_id, marker_id
    elif kind == "template":
        payload = f"{{{{7*7}}}}-{marker_id}"
        expected = f"49-{marker_id}"
    elif kind == "xss":
        payload = f'<cs-canary data-cs="{nonce}"></cs-canary>'
        expected = f'data-cs="{nonce}"'
    else:
        payload = f"https://{marker_id}.example.invalid/p"
        expected = f"<a "
    validate_marker_payload(payload)
    return StoredMarker(marker_id=marker_id, kind=kind, payload=payload, expected=expected, safe=True)


def assert_safe_marker(marker: StoredMarker) -> StoredMarker:
    if not isinstance(marker, StoredMarker):
        raise StoredMarkerError("marker must be StoredMarker")
    if marker.kind not in MARKER_KINDS:
        raise StoredMarkerError(f"unsupported marker kind: {marker.kind!r}")
    if not marker.marker_id or len(marker.marker_id) > 64:
        raise StoredMarkerError("invalid marker_id")
    validate_marker_payload(marker.payload)
    return marker


# ---------------------------------------------------------------------------
# Context detection and evaluation
# ---------------------------------------------------------------------------
def classify_render_context(rendered: str, marker: StoredMarker) -> str:
    assert_safe_marker(marker)
    if not isinstance(rendered, str):
        raise StoredMarkerError("rendered output must be a string")
    if len(rendered.encode("utf-8", "ignore")) > MAX_RENDER_BYTES:
        raise StoredMarkerError("rendered output exceeds size bound")
    payload, expected = marker.payload, marker.expected
    if marker.kind == "template" and expected in rendered and payload not in rendered:
        return "template_evaluated"
    if marker.kind == "link" and re.search(
        r"""<a\b[^>]*\bhref\s*=\s*["']?""" + re.escape(payload), rendered, re.I
    ):
        return "linkified"
    if payload and payload in rendered:
        index = rendered.find(payload)
        before = rendered[:index]
        if before.rfind("<!--") > before.rfind("-->"):
            return "html_comment"
        low_before = before.lower()
        if low_before.rfind("<script") > low_before.rfind("</script"):
            return "script"
        if before.rfind("<") > before.rfind(">"):
            return "html_attribute"
        if payload.lstrip().startswith("<"):
            return "unsafe_tag"
        return "html_text"
    escaped = html.escape(payload, quote=True)
    if payload and escaped and escaped != payload and escaped in rendered:
        return "escaped"
    if not rendered.strip():
        return "stripped"
    return "absent_or_stripped"


def csp_mitigates_inline(csp: Sequence[str]) -> bool:
    """True when at least one CSP policy restricts inline script without unsafe-inline."""
    if not csp:
        return False
    if isinstance(csp, str):
        policies: Sequence[Any] = (csp,)
    else:
        policies = csp
    for policy in policies[:10]:
        if not isinstance(policy, str):
            continue
        for part in policy.split(";")[:40]:
            tokens = part.strip().split()
            if not tokens or tokens[0].lower() not in {"script-src", "default-src"}:
                continue
            vals = [t.lower() for t in tokens[1:] if t.strip()]
            if "'unsafe-inline'" in vals or "*" in vals:
                return False
            if any(v in {"'none'", "'self'"} or v.startswith("'nonce-") or v.startswith("'sha") for v in vals):
                return True
    return False


@dataclass(frozen=True)
class RenderCleanup:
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
class RenderObservation:
    surface: str
    marker: StoredMarker
    rendered: str
    context: Optional[str] = None
    sanitizer: str = "untouched"
    csp: tuple[str, ...] = ()
    trusted_types: str = "unknown"
    self_only: Optional[bool] = None
    cleanup: Optional[RenderCleanup] = None
    field: str = ""


@dataclass(frozen=True)
class RenderEvaluation:
    surface: str
    field: str
    marker_id: str
    marker_kind: str
    context: str
    decision: str
    reason: str
    note: str
    sanitizer: str
    csp: tuple[str, ...]
    trusted_types: str
    victim_reachable: bool
    privileged_surface: bool
    self_only: bool
    cleanup: RenderCleanup

    def to_compact_dict(self) -> dict[str, Any]:
        return {
            "surface": self.surface,
            "field": self.field,
            "marker_id": self.marker_id,
            "marker_kind": self.marker_kind,
            "context": self.context,
            "decision": self.decision,
            "reason": redact_evidence(self.reason, 120),
            "note": redact_evidence(self.note, MAX_EVIDENCE_LEN),
            "sanitizer": self.sanitizer,
            "csp": [redact_evidence(p, 120) for p in self.csp[:5]],
            "trusted_types": self.trusted_types,
            "victim_reachable": self.victim_reachable,
            "privileged_surface": self.privileged_surface,
            "self_only": self.self_only,
            "cleanup": self.cleanup.to_dict(),
        }

    def to_tip_fields(self) -> dict[str, Any]:
        data = self.to_compact_dict()
        data.update(
            {
                "reportable": self.decision == "reportable",
                "half_finding": self.decision == "half_finding",
                "downgraded": self.decision == "downgraded",
                "killed_false_positive": self.decision == "killed_false_positive",
                "confirmed_impact": self.note if self.decision == "reportable" else "",
            }
        )
        return data

    def to_dict(self) -> dict[str, Any]:
        return self.to_tip_fields()


def _normalize_csp(csp: Any) -> tuple[str, ...]:
    if csp is None:
        return ()
    if isinstance(csp, str):
        return (csp[:512],) if csp.strip() else ()
    if isinstance(csp, Sequence) and not isinstance(csp, (bytes, bytearray)):
        out = []
        for item in csp[:10]:
            if not isinstance(item, str):
                raise StoredMarkerError("csp entries must be strings")
            out.append(item[:512])
        return tuple(out)
    raise StoredMarkerError("csp must be a string or sequence of strings")


def evaluate_render(observation: RenderObservation) -> RenderEvaluation:
    if not isinstance(observation, RenderObservation):
        raise StoredMarkerError("observation must be RenderObservation")
    surface = get_surface(observation.surface)
    marker = assert_safe_marker(observation.marker)
    if observation.sanitizer not in SANITIZER_RESULTS:
        raise StoredMarkerError(f"unsupported sanitizer result: {observation.sanitizer!r}")
    if observation.trusted_types not in TRUSTED_TYPES_STATES:
        raise StoredMarkerError(f"unsupported trusted_types state: {observation.trusted_types!r}")
    csp = _normalize_csp(observation.csp)
    if observation.context is not None:
        if observation.context not in RENDER_CONTEXTS:
            raise StoredMarkerError(f"unsupported render context: {observation.context!r}")
        context = observation.context
    else:
        context = classify_render_context(observation.rendered, marker)
    if observation.sanitizer == "escaped" and context not in {"escaped", "stripped", "absent_or_stripped"}:
        context = "escaped"
    cleanup = observation.cleanup or RenderCleanup()
    if not isinstance(cleanup, RenderCleanup):
        raise StoredMarkerError("cleanup must be RenderCleanup")
    self_only = surface.self_only if observation.self_only is None else bool(observation.self_only)
    effective_reachable = surface.victim_reachable and not self_only
    privileged = surface.privileged

    if observation.sanitizer in {"sanitized", "stripped"} or context in {"stripped", "absent_or_stripped"}:
        decision, reason = "killed_false_positive", "sanitized_or_stripped"
        if surface.mail_client and observation.sanitizer == "stripped":
            reason = "stripped_by_mail_client"
        note = "Marker was sanitized, stripped, or absent; no exploitable render."
    elif observation.sanitizer == "escaped" or context == "escaped":
        decision, reason = "killed_false_positive", "escaped_output"
        note = "Marker was HTML/context escaped; output is not rendered as markup/template."
    elif marker.kind == "template":
        if context == "template_evaluated":
            if not effective_reachable and not privileged:
                decision, reason = "downgraded", "self_only_template_reflection"
                note = "Template arithmetic evaluated only in self-only context; no victim/privileged surface."
            else:
                decision, reason = "reportable", "template_evaluation_observed"
                note = "Arithmetic template marker evaluated (49 detected) on reachable/privileged surface."
        else:
            decision, reason = "killed_false_positive", "template_not_evaluated"
            note = "Template marker was not evaluated; raw marker only."
    elif marker.kind == "link":
        if context == "linkified":
            decision, reason = "downgraded", "benign_linkification_only"
            note = "Benign .invalid marker linkified; requires authorized dangerous-scheme proof."
        else:
            decision, reason = "killed_false_positive", "not_linkified"
            note = "Marker was not linkified."
    elif marker.kind == "xss":
        if self_only or (not effective_reachable and not privileged):
            decision, reason = "downgraded", "self_only_reflection"
            note = "Unsafe marker only reflected in a self-only surface, not victim-reachable/privileged."
        elif context == "html_comment":
            decision, reason = "downgraded", "html_comment_context"
            note = "Marker rendered inside an HTML comment; impact depends on legacy conditional comments."
        elif context == "html_text":
            decision, reason = "downgraded", "text_context_only"
            note = "Marker appeared as text, not executable markup context."
        elif context in {"unsafe_tag", "html_attribute", "script"}:
            if observation.trusted_types == "enforced":
                decision, reason = "downgraded", "trusted_types_enforced"
                note = "Trusted Types enforced; raw markup injection is mitigated."
            elif csp_mitigates_inline(csp):
                decision, reason = "half_finding", "csp_mitigates_inline_script"
                note = "Strong CSP mitigates inline script execution; markup injection only."
            else:
                decision, reason = "reportable", "unsafe_render_context"
                note = f"Unescaped inert marker rendered in {context} context on reachable/privileged surface."
        else:
            decision, reason = "killed_false_positive", "no_unsafe_render"
            note = "Marker did not reach an unsafe render context."
    else:  # text marker
        if self_only or not effective_reachable:
            decision, reason = "killed_false_positive", "self_only_text_reflection"
            note = "Benign text marker only visible in self-only context; no impact."
        else:
            decision, reason = "killed_false_positive", "no_unsafe_render"
            note = "Benign text marker rendered safely; no injection impact."

    if not cleanup.ok:
        note = note + " Cleanup failed; promotion downgraded until cleanup succeeds."
        if decision == "reportable":
            decision = "half_finding"
        reason = reason + "+cleanup_failed"
    return RenderEvaluation(
        surface=surface.name,
        field=observation.field or surface.field,
        marker_id=marker.marker_id,
        marker_kind=marker.kind,
        context=context,
        decision=decision,
        reason=reason,
        note=redact_evidence(note, MAX_EVIDENCE_LEN),
        sanitizer=observation.sanitizer,
        csp=csp,
        trusted_types=observation.trusted_types,
        victim_reachable=surface.victim_reachable,
        privileged_surface=privileged,
        self_only=self_only,
        cleanup=cleanup,
    )


def compact_report(evaluations: Sequence[RenderEvaluation], *, limit: int = 100) -> dict[str, Any]:
    if not isinstance(evaluations, Sequence) or isinstance(evaluations, (str, bytes)):
        raise StoredMarkerError("evaluations must be a sequence")
    if not isinstance(limit, int) or isinstance(limit, bool) or not (1 <= limit <= 500):
        raise StoredMarkerError("limit must be 1..500")
    rows = []
    counts = {d: 0 for d in DECISIONS}
    for item in evaluations[:limit]:
        if not isinstance(item, RenderEvaluation):
            raise StoredMarkerError("evaluations must contain RenderEvaluation")
        row = item.to_compact_dict()
        rows.append(row)
        counts[item.decision] = counts.get(item.decision, 0) + 1
    return {"total": len(rows), "counts": counts, "rows": rows}


# ---------------------------------------------------------------------------
# Local fixtures and authorization/ownership gating
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class RenderPolicy:
    """Local fixtures are allowed; live rendering requires explicit auth + ownership."""

    live: bool = False
    authorized: bool = False
    owner_approved: bool = False
    owner_reference: str = ""
    tester_owned_workspace: bool = False
    tester_owned_mailbox: bool = False

    def __post_init__(self) -> None:
        for key in ("live", "authorized", "owner_approved", "tester_owned_workspace", "tester_owned_mailbox"):
            if not isinstance(getattr(self, key), bool):
                raise StoredMarkerPolicyError(f"policy.{key} must be a boolean")
        if not isinstance(self.owner_reference, str) or len(self.owner_reference) > 128:
            raise StoredMarkerPolicyError("owner_reference must be a bounded string")

    def authorize(self, surface: RenderSurface, *, live: bool = False) -> None:
        if live is not True and self.live is not True:
            return
        if not (self.authorized and self.owner_approved and self.owner_reference.strip()):
            raise StoredMarkerPolicyError(
                "live_render_requires_explicit_authorization_and_owner_approval"
            )
        needs_mailbox = (
            surface.mail_client or surface.category == "email" or surface.name in {"email", "email_template"}
        )
        if needs_mailbox:
            if not self.tester_owned_mailbox:
                raise StoredMarkerPolicyError("live_render_requires_tester_owned_mailbox")
        elif not self.tester_owned_workspace:
            raise StoredMarkerPolicyError("live_render_requires_tester_owned_workspace")


_FIXTURE_MODES = frozenset({"unescaped", "escaped", "stripped"})


def render_fixture(template: str, marker: StoredMarker, *, mode: str = "unescaped") -> str:
    """Deterministic local fixture renderer (no network, placeholder ``{marker}``)."""
    if not isinstance(template, str) or len(template.encode("utf-8", "ignore")) > MAX_RENDER_BYTES:
        raise StoredMarkerError("template must be a bounded string")
    if "{marker}" not in template:
        raise StoredMarkerError("fixture template must contain the {marker} placeholder")
    assert_safe_marker(marker)
    if mode not in _FIXTURE_MODES:
        raise StoredMarkerError(f"unsupported fixture mode: {mode!r}")
    if mode == "escaped":
        value = html.escape(marker.payload, quote=True)
    elif mode == "stripped":
        value = ""
    else:
        value = marker.payload
    return template.replace("{marker}", value)


class StoredMarkerTester:
    """Offline-first marker runner with injected renderer/cleanup and policy gate."""

    def __init__(
        self,
        policy: Optional[RenderPolicy] = None,
        *,
        renderer: Optional[Callable[[RenderSurface, StoredMarker], str]] = None,
        cleanup_callback: Optional[Callable[[Mapping[str, Any]], Any]] = None,
    ) -> None:
        self.policy = policy or RenderPolicy()
        if not isinstance(self.policy, RenderPolicy):
            raise StoredMarkerPolicyError("policy must be RenderPolicy")
        if renderer is not None and not callable(renderer):
            raise StoredMarkerError("renderer must be callable")
        if cleanup_callback is not None and not callable(cleanup_callback):
            raise StoredMarkerError("cleanup_callback must be callable")
        self.renderer = renderer
        self.cleanup_callback = cleanup_callback

    def _cleanup(self, context: Mapping[str, Any], callback: Optional[Callable[[Mapping[str, Any]], Any]]) -> RenderCleanup:
        fn = callback or self.cleanup_callback
        if fn is None:
            return RenderCleanup(attempted=False, ok=True)
        try:
            result = fn(context)
        except Exception as exc:  # noqa: BLE001
            return RenderCleanup(attempted=True, ok=False, detail=f"cleanup_exception: {exc}")
        if isinstance(result, RenderCleanup):
            return result
        if isinstance(result, Mapping):
            return RenderCleanup(
                attempted=bool(result.get("attempted", True)),
                ok=bool(result.get("ok", False)),
                detail=str(result.get("detail", "")),
            )
        if isinstance(result, bool):
            return RenderCleanup(attempted=True, ok=result, detail="cleanup callback result")
        if result is None:
            return RenderCleanup(attempted=True, ok=True)
        return RenderCleanup(attempted=True, ok=True, detail=str(result))

    def test_surface(
        self,
        surface_name: str,
        marker: StoredMarker,
        *,
        live: bool = False,
        rendered: Optional[str] = None,
        template: Optional[str] = None,
        mode: str = "unescaped",
        context: Optional[str] = None,
        sanitizer: str = "untouched",
        csp: Sequence[str] = (),
        trusted_types: str = "unknown",
        self_only: Optional[bool] = None,
        renderer: Optional[Callable[[RenderSurface, StoredMarker], str]] = None,
        cleanup_callback: Optional[Callable[[Mapping[str, Any]], Any]] = None,
        field: str = "",
    ) -> RenderEvaluation:
        """Render through an injected fixture/callback, then evaluate promotion."""
        surface = get_surface(surface_name)
        assert_safe_marker(marker)
        self.policy.authorize(surface, live=live)
        if rendered is not None:
            if not isinstance(rendered, str):
                raise StoredMarkerError("rendered must be a string")
            output = rendered
        elif renderer is not None or self.renderer is not None:
            fn = renderer or self.renderer
            output = fn(surface, marker)
            if not isinstance(output, str):
                raise StoredMarkerError("renderer must return a string")
            if len(output.encode("utf-8", "ignore")) > MAX_RENDER_BYTES:
                raise StoredMarkerError("renderer output exceeds size bound")
        elif template is not None:
            output = render_fixture(template, marker, mode=mode)
        else:
            raise StoredMarkerError("provide rendered output, renderer, or local fixture template")
        cleanup = self._cleanup(
            {"surface": surface.name, "field": field or surface.field, "marker_id": marker.marker_id, "live": bool(live or self.policy.live)},
            cleanup_callback,
        )
        return evaluate_render(
            RenderObservation(
                surface=surface.name,
                marker=marker,
                rendered=output,
                context=context,
                sanitizer=sanitizer,
                csp=tuple(csp) if not isinstance(csp, str) else (csp,),
                trusted_types=trusted_types,
                self_only=self_only,
                cleanup=cleanup,
                field=field,
            )
        )


__all__ = [
    "DECISIONS",
    "MARKER_KINDS",
    "MarkerSafetyError",
    "RENDER_CONTEXTS",
    "RenderCleanup",
    "RenderEvaluation",
    "RenderObservation",
    "RenderPolicy",
    "RenderSurface",
    "SURFACE_CATALOG",
    "StoredMarker",
    "StoredMarkerError",
    "StoredMarkerPolicyError",
    "StoredMarkerTester",
    "SurfaceInventory",
    "assert_safe_marker",
    "build_surface_inventory",
    "classify_render_context",
    "compact_report",
    "csp_mitigates_inline",
    "evaluate_render",
    "generate_marker",
    "get_surface",
    "list_surfaces",
    "redact_evidence",
    "render_fixture",
    "validate_marker_payload",
]
