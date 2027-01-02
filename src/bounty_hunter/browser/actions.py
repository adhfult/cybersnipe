"""Typed browser job actions, blockers, and owner-gated submission enforcement."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Optional

from bounty_hunter.browser.engine import BrowserEngine, EnginePageResult, select_engine
from bounty_hunter.browser.interceptor import detect_human_action_wall
from bounty_hunter.security import contracts

VALID_ACTIONS: frozenset[str] = frozenset(
    {
        "extract_policy",
        "collect_endpoints",
        "inspect_dom",
        "verify_client_sink",
        "stage_submission_draft",
    }
)
VALID_MODES: frozenset[str] = frozenset({"inspect_and_draft", "scout", "active_test", "submit"})

_URL_OR_PATH_RE = re.compile(r"""(?:https?://[^\s"'<>]+|/[A-Za-z0-9_./?&=%-]{2,})""")


@dataclass(frozen=True)
class BrowserBlocker:
    """Structured non-bypassable blocker returned when human action or gate refusal occurs."""

    kind: str  # e.g. submission_only_human_action | submit_gate_denied | scope_denied | engine_unavailable
    reason: str
    url: str
    marker: str = ""
    details: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class BrowserJob:
    """Typed specification for one scoped browser action."""

    action: str
    url: str
    mode: str = "inspect_and_draft"
    scope: Optional[Mapping[str, Any]] = None
    directory_hosts: tuple[str, ...] = ()
    directory_paths: tuple[str, ...] = ("/",)
    require_visual: bool = False
    require_chromium_parser: bool = False
    zero_js: bool = False
    form_fields: Mapping[str, str] = field(default_factory=dict)
    submit_context: Optional[Mapping[str, Any]] = None
    audit_path: Optional[Path | str] = None
    case_name: str = "browser-default"
    state_dir: Optional[Path | str] = None
    proxy_socket: Optional[Path | str] = None
    proxy_url: Optional[str] = None
    allow_loopback_http: bool = False
    allowed_loopback_ports: tuple[int, ...] = ()
    timeout_seconds: float = 20.0
    sink_expression: str = ""


@dataclass(frozen=True)
class BrowserJobResult:
    """Structured result of running a ``BrowserJob``."""

    ok: bool
    action: str
    url: str
    final_url: str = ""
    status: int = 0
    raw_text: str = ""
    title: str = ""
    html_excerpt: str = ""
    endpoints: tuple[str, ...] = ()
    dom_summary: Mapping[str, Any] = field(default_factory=dict)
    sink_findings: Mapping[str, Any] = field(default_factory=dict)
    staged_draft: Mapping[str, Any] = field(default_factory=dict)
    blocker: Optional[BrowserBlocker] = None
    audit_events: tuple[Mapping[str, Any], ...] = ()
    screenshot_b64: str = ""
    engine_used: str = ""
    error: str = ""
    identity: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Return a bounded, secret-redacted JSON-safe evidence mapping."""
        from bounty_hunter.browser.evidence import sanitize_session_evidence

        blocker_dict = None
        if self.blocker is not None:
            blocker_dict = {
                "kind": self.blocker.kind,
                "reason": self.blocker.reason,
                "url": self.blocker.url,
                "marker": self.blocker.marker,
                "details": dict(self.blocker.details),
            }
        return sanitize_session_evidence(
            {
                "ok": self.ok,
                "action": self.action,
                "url": self.url,
                "final_url": self.final_url,
                "status": self.status,
                "raw_text": self.raw_text,
                "title": self.title,
                "html_excerpt": self.html_excerpt,
                "endpoints": list(self.endpoints),
                "dom_summary": dict(self.dom_summary),
                "sink_findings": dict(self.sink_findings),
                "staged_draft": dict(self.staged_draft),
                "blocker": blocker_dict,
                "audit_events": [dict(e) for e in self.audit_events],
                "screenshot_b64": self.screenshot_b64,
                "engine_used": self.engine_used,
                "error": self.error,
                "identity": self.identity,
            }
        )


def _action_eval_js(job: BrowserJob) -> Optional[str]:
    if job.action == "collect_endpoints":
        return (
            "JSON.stringify({"
            "links: Array.from(document.querySelectorAll('a[href]')).map(a => a.getAttribute('href')).slice(0, 200),"
            "scripts: Array.from(document.querySelectorAll('script[src]')).map(s => s.getAttribute('src')).slice(0, 100),"
            "forms: Array.from(document.querySelectorAll('form')).map(f => ({action: f.getAttribute('action') || '', method: (f.getAttribute('method') || 'GET').toUpperCase()})).slice(0, 50)"
            "})"
        )
    if job.action == "inspect_dom":
        return (
            "JSON.stringify({"
            "title: document.title || '',"
            "forms: Array.from(document.querySelectorAll('form')).map(f => ({"
            "action: f.getAttribute('action') || '',"
            "method: (f.getAttribute('method') || 'GET').toUpperCase(),"
            "inputs: Array.from(f.querySelectorAll('input,textarea,select')).map(i => ({name: i.getAttribute('name') || '', type: i.getAttribute('type') || i.tagName.toLowerCase()})),"
            "submit_buttons: Array.from(f.querySelectorAll('button[type=submit],input[type=submit],button:not([type])')).length"
            "})).slice(0, 25),"
            "headings: Array.from(document.querySelectorAll('h1,h2,h3')).map(h => h.innerText.trim()).slice(0, 30)"
            "})"
        )
    if job.action == "verify_client_sink":
        if job.sink_expression:
            return job.sink_expression
        return (
            "JSON.stringify({"
            "href: location.href,"
            "has_eval_sink: Boolean(window.__sink_hit),"
            "dom_length: document.documentElement ? document.documentElement.outerHTML.length : 0"
            "})"
        )
    if job.action == "stage_submission_draft":
        return (
            "JSON.stringify({"
            "forms: Array.from(document.querySelectorAll('form')).map(f => ({"
            "action: f.getAttribute('action') || '',"
            "method: (f.getAttribute('method') || 'GET').toUpperCase(),"
            "fields: Array.from(f.querySelectorAll('input[name],textarea[name],select[name]')).map(el => el.getAttribute('name'))"
            "})).slice(0, 20)"
            "})"
        )
    return None


def _parse_json_eval(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            obj = json.loads(raw)
            if isinstance(obj, dict):
                return obj
        except ValueError:
            pass
    return {}


def _extract_endpoints(html: str, eval_data: Mapping[str, Any]) -> tuple[str, ...]:
    seen: list[str] = []
    for key in ("links", "scripts"):
        for item in eval_data.get(key) or []:
            val = str(item or "").strip()
            if val and val not in seen:
                seen.append(val)
    for form in eval_data.get("forms") or []:
        if isinstance(form, Mapping):
            act = str(form.get("action") or "").strip()
            if act and act not in seen:
                seen.append(act)
    for match in _URL_OR_PATH_RE.findall(html or ""):
        if match not in seen:
            seen.append(match)
        if len(seen) >= 250:
            break
    return tuple(seen)


def _verify_submit_gate(job: BrowserJob) -> Optional[BrowserBlocker]:
    ctx = job.submit_context
    if not isinstance(ctx, Mapping):
        return BrowserBlocker(
            kind="submit_gate_denied",
            reason="submit mode requires submit_context for contracts.submit_gate()",
            url=job.url,
        )
    required_keys = ("case_dir", "finding_dir", "review", "approval", "case_id", "author")
    missing = [k for k in required_keys if k not in ctx]
    if missing:
        return BrowserBlocker(
            kind="submit_gate_denied",
            reason=f"submit_context missing required keys: {', '.join(missing)}",
            url=job.url,
        )
    try:
        contracts.submit_gate(
            ctx["case_dir"],
            ctx["finding_dir"],
            ctx["review"],
            ctx["approval"],
            str(ctx["case_id"]),
            str(ctx["author"]),
            now=ctx.get("now"),
            second_opinion_required=bool(ctx.get("second_opinion_required", True)),
            researcher_family=ctx.get("researcher_family"),
            require_distinct_family=bool(ctx.get("require_distinct_family", True)),
        )
    except Exception as exc:  # noqa: BLE001 - fail closed on any gate failure
        return BrowserBlocker(
            kind="submit_gate_denied",
            reason=str(exc),
            url=job.url,
        )
    return None


def _page_to_result(job: BrowserJob, page: EnginePageResult) -> BrowserJobResult:
    audit_events = tuple(
        {
            "allowed": d.allowed,
            "url": d.url,
            "method": d.method,
            "resource_type": d.resource_type,
            "reason": d.reason,
            "headers_injected": list(d.headers_injected),
        }
        for d in page.decisions
    )

    wall = page.wall or detect_human_action_wall(
        url=page.final_url or page.url,
        title=page.title,
        body_text=page.raw_text or page.html,
        status_code=page.status or 200,
    )
    if wall is not None:
        return BrowserJobResult(
            ok=False,
            action=job.action,
            url=job.url,
            final_url=page.final_url or job.url,
            status=page.status,
            raw_text=page.raw_text,
            title=page.title,
            html_excerpt=(page.html or "")[:2000],
            blocker=BrowserBlocker(
                kind="submission_only_human_action",
                reason=wall.reason,
                url=wall.url or job.url,
                marker=wall.marker,
            ),
            audit_events=audit_events,
            engine_used=page.engine_name,
            error=f"human action required ({wall.reason}: {wall.marker})",
        )

    denied_doc = next(
        (d for d in page.decisions if not d.allowed and d.resource_type == "Document"),
        None,
    )
    if denied_doc is not None and not page.error:
        return BrowserJobResult(
            ok=False,
            action=job.action,
            url=job.url,
            final_url=page.final_url or job.url,
            status=403,
            raw_text=page.raw_text,
            title=page.title,
            blocker=BrowserBlocker(
                kind="scope_denied",
                reason=f"scope denied: {denied_doc.reason}",
                url=job.url,
            ),
            audit_events=audit_events,
            engine_used=page.engine_name,
            error=f"scope denied: {denied_doc.reason}",
        )

    if page.error:
        kind = "scope_denied" if "scope denied" in page.error.lower() or "blocked" in page.error.lower() else "engine_error"
        return BrowserJobResult(
            ok=False,
            action=job.action,
            url=job.url,
            final_url=page.final_url or job.url,
            status=page.status,
            raw_text=page.raw_text,
            title=page.title,
            blocker=BrowserBlocker(kind=kind, reason=page.error, url=job.url),
            audit_events=audit_events,
            engine_used=page.engine_name,
            error=page.error,
        )

    eval_data = _parse_json_eval(page.eval_result)
    endpoints = _extract_endpoints(page.html, eval_data) if job.action == "collect_endpoints" else ()
    dom_summary = eval_data if job.action == "inspect_dom" else {}
    sink_findings = (
        eval_data
        if job.action == "verify_client_sink" and eval_data
        else ({"raw_eval": page.eval_result} if job.action == "verify_client_sink" else {})
    )
    staged_draft: dict[str, Any] = {}
    if job.action == "stage_submission_draft":
        staged_draft = {
            "status": "draft",
            "mode": job.mode,
            "submit_blocked": job.mode != "submit",
            "url": page.final_url or job.url,
            "form_fields": dict(job.form_fields),
            "detected_forms": eval_data.get("forms") or [],
        }

    return BrowserJobResult(
        ok=True,
        action=job.action,
        url=job.url,
        final_url=page.final_url or job.url,
        status=page.status,
        raw_text=page.raw_text,
        title=page.title,
        html_excerpt=(page.html or "")[:2000],
        endpoints=endpoints,
        dom_summary=dom_summary,
        sink_findings=sink_findings,
        staged_draft=staged_draft,
        audit_events=audit_events,
        screenshot_b64=page.screenshot_b64,
        engine_used=page.engine_name,
    )


async def run_browser_job(
    job: BrowserJob,
    *,
    engine: Optional[BrowserEngine] = None,
) -> BrowserJobResult:
    """Execute one typed ``BrowserJob`` with fail-closed mode, scope, and blocker checks."""
    if job.action not in VALID_ACTIONS:
        return BrowserJobResult(
            ok=False,
            action=job.action,
            url=job.url,
            blocker=BrowserBlocker(kind="invalid_action", reason=f"unknown action: {job.action!r}", url=job.url),
            error=f"unknown action: {job.action!r}",
        )
    if job.mode not in VALID_MODES:
        return BrowserJobResult(
            ok=False,
            action=job.action,
            url=job.url,
            blocker=BrowserBlocker(kind="invalid_mode", reason=f"unknown mode: {job.mode!r}", url=job.url),
            error=f"unknown mode: {job.mode!r}",
        )

    if job.mode == "submit":
        gate_blocker = _verify_submit_gate(job)
        if gate_blocker is not None:
            return BrowserJobResult(
                ok=False,
                action=job.action,
                url=job.url,
                blocker=gate_blocker,
                error=gate_blocker.reason,
            )

    chosen = engine or select_engine(
        require_visual=job.require_visual,
        require_chromium_parser=job.require_chromium_parser,
        zero_js=job.zero_js,
        case_name=job.case_name,
        state_dir=job.state_dir,
        proxy_socket=job.proxy_socket,
        proxy_url=job.proxy_url,
        allow_loopback_http=job.allow_loopback_http,
        allowed_loopback_ports=job.allowed_loopback_ports,
    )
    page = await chosen.fetch_page(
        job.url,
        mode=job.mode,
        scope=job.scope,
        directory_hosts=job.directory_hosts,
        directory_paths=job.directory_paths,
        audit_path=job.audit_path,
        allow_loopback_http=job.allow_loopback_http,
        allowed_loopback_ports=job.allowed_loopback_ports,
        timeout=job.timeout_seconds,
        capture_screenshot=job.require_visual,
        evaluate_js=_action_eval_js(job),
    )
    return _page_to_result(job, page)
