"""Dual-layer CDP ``Fetch.requestPaused`` scope interceptor and audit logger."""

from __future__ import annotations

import json
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence
from urllib.parse import urlsplit

from bounty_hunter.browser.cdp import CDPClient, CDPError
from bounty_hunter.security import scope_guard

TRACKER_HOSTS: frozenset[str] = frozenset(
    {
        "doubleclick.net",
        "googlesyndication.com",
        "googleadservices.com",
        "googletagmanager.com",
        "google-analytics.com",
        "analytics.google.com",
        "connect.facebook.net",
        "segment.io",
        "api.segment.io",
        "cdn.segment.com",
        "mixpanel.com",
        "api.mixpanel.com",
        "hotjar.com",
        "static.hotjar.com",
        "fullstory.com",
        "sentry.io",
        "ingest.sentry.io",
        "intercom.io",
        "widget.intercom.io",
        "amplitude.com",
        "api.amplitude.com",
        "clarity.ms",
        "ads-twitter.com",
        "taboola.com",
        "outbrain.com",
    }
)

BLOCKED_RESOURCE_TYPES: frozenset[str] = frozenset({"Font", "Media"})

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})

_CAPTCHA_MARKERS: tuple[tuple[str, str], ...] = (
    ("cf-chl", "captcha"),
    ("cloudflare turnstile", "captcha"),
    ("attention required! | cloudflare", "captcha"),
    ("just a moment...", "captcha"),
    ("checking your browser before accessing", "captcha"),
    ("verify you are human", "captcha"),
    ("hcaptcha", "captcha"),
    ("g-recaptcha", "captcha"),
    ("recaptcha", "captcha"),
    ("arkose", "captcha"),
    ("two-factor authentication", "2fa"),
    ("2fa code", "2fa"),
    ("verification code", "2fa"),
    ("enter authenticator code", "2fa"),
    ("one-time password", "2fa"),
    ("sign in to continue", "login_wall"),
    ("log in to continue", "login_wall"),
    ("log in to view", "login_wall"),
    ("please sign in", "login_wall"),
    ("login required", "login_wall"),
)


@dataclass(frozen=True)
class InterceptDecision:
    """Result of evaluating one paused CDP request."""

    allowed: bool
    url: str
    method: str
    resource_type: str
    reason: str
    headers_injected: tuple[str, ...] = ()
    error_reason: str = "BlockedByClient"


@dataclass(frozen=True)
class DetectedWall:
    """Structured non-bypassable human-action blocker (CAPTCHA, login wall, 2FA)."""

    reason: str
    marker: str
    url: str
    kind: str = "submission_only_human_action"


def detect_human_action_wall(
    *,
    url: str = "",
    title: str = "",
    body_text: str = "",
    status_code: int = 200,
) -> Optional[DetectedWall]:
    """Detect CAPTCHA, login wall, or 2FA prompt without ever attempting bypass."""
    combined = f"{title}\n{body_text}".lower()
    for marker, reason in _CAPTCHA_MARKERS:
        if marker in combined:
            return DetectedWall(reason=reason, marker=marker, url=url)
    lower_url = (url or "").lower()
    if status_code in (401,) or any(tok in lower_url for tok in ("/login", "/signin", "/users/sign_in", "/2fa", "/mfa")):
        if any(tok in combined for tok in ("password", "sign in", "log in", "authenticator", "passcode")):
            return DetectedWall(reason="login_wall", marker="auth_redirect", url=url)
    return None


def _is_tracker_host(host: str) -> bool:
    low = host.lower().strip(".")
    for tracker in TRACKER_HOSTS:
        if low == tracker or low.endswith("." + tracker):
            return True
    return False


def _sanitize_header_pair(name: str, value: str) -> tuple[str, str]:
    if not name or any(ch in name for ch in ":\r\n\x00 ") or len(name) > 64:
        raise ValueError(f"invalid header name: {name!r}")
    if any(ch in value for ch in "\r\n\x00") or len(value) > 256:
        raise ValueError(f"invalid header value for {name!r}")
    return name, value


class CDPScopeInterceptor:
    """Fail-closed CDP ``Fetch.requestPaused`` gate enforcing scope & safe-harbor headers."""

    def __init__(
        self,
        client: CDPClient,
        *,
        session_id: Optional[str] = None,
        scope: Optional[Mapping[str, Any]] = None,
        directory_hosts: Sequence[str] = (),
        directory_paths: Sequence[str] = ("/",),
        mode: str = "inspect_and_draft",
        audit_path: Optional[Path | str] = None,
        block_images: bool = True,
        allow_loopback_http: bool = False,
        allowed_loopback_ports: Sequence[int] = (),
        now: Optional[datetime] = None,
    ) -> None:
        self.client = client
        self.session_id = session_id
        self.scope = dict(scope) if scope is not None else None
        self.directory_hosts = tuple(h.strip().lower() for h in directory_hosts if str(h).strip())
        self.directory_paths = tuple(directory_paths or ("/",))
        self.mode = mode.strip().lower()
        self.audit_path = Path(audit_path) if audit_path is not None else None
        self.block_images = bool(block_images)
        self.allow_loopback_http = bool(allow_loopback_http)
        self.allowed_loopback_ports = frozenset(int(p) for p in allowed_loopback_ports)
        self._now = now
        self._audit_lock = threading.Lock()
        self.decisions: list[InterceptDecision] = []
        self._enabled = False

    async def enable(self) -> None:
        if self._enabled:
            return
        self.client.on("Fetch.requestPaused", self._on_request_paused)
        await self.client.send(
            "Fetch.enable",
            {"patterns": [{"urlPattern": "*"}]},
            session_id=self.session_id,
        )
        self._enabled = True

    async def disable(self) -> None:
        if not self._enabled:
            return
        self.client.off("Fetch.requestPaused", self._on_request_paused)
        try:
            await self.client.send("Fetch.disable", {}, session_id=self.session_id)
        except (CDPError, Exception):
            pass
        self._enabled = False

    async def _on_request_paused(self, params: dict[str, Any], session_id: Optional[str]) -> None:
        if self.session_id is not None and session_id is not None and session_id != self.session_id:
            return
        await self.handle_request_paused(params, session_id=session_id or self.session_id)

    def evaluate(
        self,
        *,
        url: str,
        method: str = "GET",
        resource_type: str = "Document",
    ) -> InterceptDecision:
        """Synchronously evaluate whether ``url``/``method``/``resource_type`` is permitted."""
        norm_method = (method or "").strip().upper()
        rtype = str(resource_type or "Other")

        if self.mode not in ("scout", "inspect_and_draft", "active_test", "submit"):
            return InterceptDecision(
                allowed=False,
                url=str(url),
                method=norm_method,
                resource_type=rtype,
                reason=f"unsupported interceptor mode: {self.mode!r}",
            )

        if rtype in BLOCKED_RESOURCE_TYPES or (self.block_images and rtype == "Image"):
            return InterceptDecision(
                allowed=False,
                url=url,
                method=norm_method,
                resource_type=rtype,
                reason=f"blocked resourceType={rtype}",
            )

        if not isinstance(url, str) or not url.strip():
            return InterceptDecision(
                allowed=False,
                url=str(url),
                method=norm_method,
                resource_type=rtype,
                reason="empty request URL",
            )

        parsed = urlsplit(url)
        host = (parsed.hostname or "").lower()
        if not host:
            return InterceptDecision(
                allowed=False,
                url=url,
                method=norm_method,
                resource_type=rtype,
                reason="request URL missing hostname",
            )

        if _is_tracker_host(host):
            return InterceptDecision(
                allowed=False,
                url=url,
                method=norm_method,
                resource_type=rtype,
                reason=f"blocked third-party tracker/analytics host: {host}",
            )

        if self.mode == "scout":
            return self._evaluate_scout(url=url, parsed=parsed, host=host, method=norm_method, rtype=rtype)

        return self._evaluate_scoped(url=url, parsed=parsed, host=host, method=norm_method, rtype=rtype)

    def _normalize_url_for_scope_guard(self, url: str, parsed: Any) -> str:
        if (
            self.allow_loopback_http
            and parsed.scheme == "http"
            and (parsed.hostname or "").lower() in _LOOPBACK_HOSTS
        ):
            if parsed.port is not None and parsed.port not in self.allowed_loopback_ports:
                raise ValueError(
                    f"loopback port {parsed.port} is not in allowed_loopback_ports"
                )
            path = parsed.path or "/"
            rebuilt = f"https://{parsed.hostname.lower()}{path}"
            if parsed.query:
                rebuilt += f"?{parsed.query}"
            return rebuilt
        return url

    def _evaluate_scout(
        self,
        *,
        url: str,
        parsed: Any,
        host: str,
        method: str,
        rtype: str,
    ) -> InterceptDecision:
        if not self.directory_hosts:
            return InterceptDecision(
                allowed=False,
                url=url,
                method=method,
                resource_type=rtype,
                reason="scout mode requires non-empty directory_hosts",
            )
        if method not in ("GET", "HEAD"):
            return InterceptDecision(
                allowed=False,
                url=url,
                method=method,
                resource_type=rtype,
                reason=f"scout mode allows GET/HEAD only, got {method}",
            )
        is_loopback = self.allow_loopback_http and parsed.scheme == "http" and host in _LOOPBACK_HOSTS
        if parsed.scheme != "https" and not is_loopback:
            return InterceptDecision(
                allowed=False,
                url=url,
                method=method,
                resource_type=rtype,
                reason=f"scout mode requires https://, got {parsed.scheme!r}",
            )
        if parsed.username is not None or parsed.password is not None or parsed.fragment:
            return InterceptDecision(
                allowed=False,
                url=url,
                method=method,
                resource_type=rtype,
                reason="URL credentials or fragment disallowed",
            )
        if parsed.port is not None:
            if not is_loopback or parsed.port not in self.allowed_loopback_ports:
                return InterceptDecision(
                    allowed=False,
                    url=url,
                    method=method,
                    resource_type=rtype,
                    reason=f"port {parsed.port} is not permitted",
                )
        if not any(scope_guard.matches(host, pat) for pat in self.directory_hosts):
            return InterceptDecision(
                allowed=False,
                url=url,
                method=method,
                resource_type=rtype,
                reason=f"host {host!r} not in scout directory_hosts",
            )
        try:
            path = scope_guard.safe_path(parsed)
        except ValueError as exc:
            return InterceptDecision(
                allowed=False,
                url=url,
                method=method,
                resource_type=rtype,
                reason=f"unsafe path: {exc}",
            )
        if not any(path.startswith(prefix) for prefix in self.directory_paths):
            return InterceptDecision(
                allowed=False,
                url=url,
                method=method,
                resource_type=rtype,
                reason=f"path {path!r} outside directory_paths",
            )
        return InterceptDecision(
            allowed=True,
            url=url,
            method=method,
            resource_type=rtype,
            reason="scout_directory_allow",
        )

    def _evaluate_scoped(
        self,
        *,
        url: str,
        parsed: Any,
        host: str,
        method: str,
        rtype: str,
    ) -> InterceptDecision:
        if self.scope is None:
            return InterceptDecision(
                allowed=False,
                url=url,
                method=method,
                resource_type=rtype,
                reason="missing scope (fail closed)",
            )
        try:
            auth_url = self._normalize_url_for_scope_guard(url, parsed)
            scope_guard.authorize(
                self.scope,
                auth_url,
                now=self._now,
                method=method,
            )
        except (ValueError, TypeError) as exc:
            return InterceptDecision(
                allowed=False,
                url=url,
                method=method,
                resource_type=rtype,
                reason=str(exc),
            )

        if self.mode == "inspect_and_draft" and method in _MUTATING_METHODS:
            return InterceptDecision(
                allowed=False,
                url=url,
                method=method,
                resource_type=rtype,
                reason=f"{method} blocked in inspect_and_draft mode",
            )

        injected: list[str] = []
        req_headers = self.scope.get("required_headers") or {}
        if isinstance(req_headers, Mapping):
            in_scope = self.scope.get("in_scope") or []
            if any(scope_guard.matches(host, entry) for entry in in_scope):
                for k, v in req_headers.items():
                    if not isinstance(k, str) or not isinstance(v, str):
                        continue
                    try:
                        clean_k, _clean_v = _sanitize_header_pair(k.strip(), v)
                    except ValueError:
                        continue
                    injected.append(clean_k)

        return InterceptDecision(
            allowed=True,
            url=url,
            method=method,
            resource_type=rtype,
            reason="scope_authorized",
            headers_injected=tuple(injected),
        )

    def _build_continue_headers(
        self,
        original_headers: Mapping[str, Any],
        decision: InterceptDecision,
    ) -> list[dict[str, str]]:
        merged: dict[str, tuple[str, str]] = {}
        for k, v in (original_headers or {}).items():
            if not isinstance(k, str) or not isinstance(v, str):
                continue
            try:
                ck, cv = _sanitize_header_pair(k.strip(), v)
            except ValueError:
                continue
            merged[ck.lower()] = (ck, cv)

        if self.scope is not None and decision.headers_injected:
            req_headers = self.scope.get("required_headers") or {}
            if isinstance(req_headers, Mapping):
                for k, v in req_headers.items():
                    if not isinstance(k, str) or not isinstance(v, str):
                        continue
                    try:
                        ck, cv = _sanitize_header_pair(k.strip(), v)
                    except ValueError:
                        continue
                    merged[ck.lower()] = (ck, cv)

        return [{"name": name, "value": value} for name, value in merged.values()]

    def _write_audit(self, decision: InterceptDecision) -> None:
        if self.audit_path is None:
            return
        record = {
            "at": time.time(),
            "decision": "allow" if decision.allowed else "deny",
            "layer": "cdp_fetch",
            "mode": self.mode,
            "method": decision.method,
            "url": decision.url,
            "resource_type": decision.resource_type,
            "reason": decision.reason,
            "headers_injected": list(decision.headers_injected),
        }
        with self._audit_lock:
            self.audit_path.parent.mkdir(parents=True, exist_ok=True)
            with self.audit_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record) + "\n")

    async def handle_request_paused(
        self,
        params: dict[str, Any],
        *,
        session_id: Optional[str] = None,
    ) -> InterceptDecision:
        """Inspect one ``Fetch.requestPaused`` payload and continue or fail it via CDP."""
        request_id = str(params.get("requestId") or "")
        req = params.get("request") or {}
        url = str(req.get("url") or "")
        method = str(req.get("method") or "GET")
        resource_type = str(params.get("resourceType") or "Other")
        orig_headers = req.get("headers") or {}

        decision = self.evaluate(url=url, method=method, resource_type=resource_type)
        self.decisions.append(decision)
        self._write_audit(decision)

        sid = session_id if session_id is not None else self.session_id
        if not request_id:
            return decision

        try:
            if decision.allowed:
                cont_params: dict[str, Any] = {"requestId": request_id}
                if decision.headers_injected:
                    cont_params["headers"] = self._build_continue_headers(orig_headers, decision)
                await self.client.send("Fetch.continueRequest", cont_params, session_id=sid)
            else:
                await self.client.send(
                    "Fetch.failRequest",
                    {"requestId": request_id, "errorReason": decision.error_reason},
                    session_id=sid,
                )
        except (CDPError, Exception):
            # Best effort if session/browser closed mid-flight; fail-closed already logged.
            pass
        return decision
