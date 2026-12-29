"""Base contracts, shared HTTP transport, Layer-3 verification, and helpers for platform adapters."""

from __future__ import annotations

import hashlib
import json
import os
import re
import urllib.error
import urllib.request
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping, Optional, Protocol, runtime_checkable
from urllib.parse import urlsplit

from bounty_hunter.core.models import (
    FindingRecord,
    PayabilityVerdict,
    ProgramDetail,
    ProgramSummary,
    ScopeAsset,
    utc_now,
)
from bounty_hunter.core.payability import (
    DEFAULT_ACCEPTED_CURRENCIES,
    auditable_repos,
    max_payout,
    screen_payability,
    verify_policy_quote,
)

try:
    import httpx as _httpx  # type: ignore[import-not-found]
except ImportError:
    _httpx = None

HttpFetcher = Callable[..., tuple[int, str]]

_DEFAULT_USER_AGENT = "BountyHunter/3.0 (Authorized Security Research; Free-First)"

_HANDLE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")

_CAPTCHA_OR_WALL_MARKERS = (
    "cf-chl",
    "cloudflare turnstile",
    "attention required! | cloudflare",
    "just a moment...",
    "checking your browser before accessing",
    "verify you are human",
    "hcaptcha",
    "g-recaptcha",
    "recaptcha",
    "please enable javascript and cookies",
    "sign in to continue",
    "log in to view",
)

_REPO_PATTERNS = (
    re.compile(r"https?://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?(?:/|$)", re.I),
    re.compile(r"https?://gitlab\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?(?:/|$)", re.I),
    re.compile(r"https?://(?:codeberg|bitbucket)\.org/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?(?:/|$)", re.I),
)


class PlatformError(RuntimeError):
    """Base error for platform adapter operations."""


class CaptchaOrWallError(PlatformError):
    """Raised internally when a WAF, CAPTCHA, or login wall is encountered (never bypassed)."""


@dataclass(frozen=True)
class PlatformIdentity:
    """Host-side identity and env-var reference for a platform (never stores raw secret values)."""

    platform_id: str
    username: str = ""
    pat_env: str = ""
    extra_headers: Mapping[str, str] = field(default_factory=dict)

    def resolved_token(self) -> Optional[str]:
        """Return token from environment if configured, else None."""
        if not self.pat_env:
            return None
        val = os.environ.get(self.pat_env, "").strip()
        return val or None

    def __repr__(self) -> str:
        return (
            f"PlatformIdentity(platform_id={self.platform_id!r}, "
            f"username={self.username!r}, pat_env={self.pat_env!r})"
        )


@dataclass(frozen=True)
class PlatformSubmissionSchema:
    """Platform-native severity taxonomy and required submission draft fields."""

    platform_id: str
    severity_taxonomy: str
    severity_levels: tuple[str, ...]
    required_fields: tuple[str, ...] = ("title", "asset", "severity", "summary", "impact", "reproduction_steps")
    optional_fields: tuple[str, ...] = ("cwe", "cvss_vector", "patch_attached", "evidence")
    supports_patch_attachment: bool = True
    supports_cwe: bool = True
    supports_cvss: bool = True


@dataclass(frozen=True)
class DuplicateHit:
    """Normalized potential duplicate report or security advisory."""

    source: str
    title: str
    url: str
    identifier: str = ""
    severity: str = ""
    status: str = ""
    summary: str = ""
    cwe: str = ""
    bounty_amount: Optional[float] = None
    published_at: Optional[str] = None
    similarity: float = 0.0


@dataclass(frozen=True)
class ObservedPage:
    """Result returned by a Layer-3 browser+LLM page observer (Lightpanda or equivalent)."""

    url: str
    raw_text: str = ""
    extracted_json: Mapping[str, Any] = field(default_factory=dict)
    policy_evidence: str = ""
    captcha_or_wall: bool = False
    error: str = ""


@runtime_checkable
class PageObserver(Protocol):
    """Pluggable Layer-3 website observer hook for JS-rendered or API-less bounty pages."""

    def observe(self, url: str, *, platform_id: str = "", handle: str = "") -> ObservedPage:
        """Fetch and inspect *url*, returning raw page text + extracted fields + verbatim policy quote."""
        ...


def validate_handle(handle: str) -> str:
    """Validate and return a safe platform program handle (rejecting path/query/GQL chars)."""
    if not isinstance(handle, str) or "\n" in handle or "\r" in handle:
        raise ValueError(f"invalid program handle: {handle!r}")
    clean = handle.strip()
    if not _HANDLE_RE.fullmatch(clean):
        raise ValueError(f"invalid program handle: {handle!r}")
    return clean


def coerce_resolved_count(raw: Mapping[str, Any], *keys: str, default: int = 1) -> int:
    """Extract resolved report count preserving explicit 0 values when any key is present."""
    for key in keys:
        val = raw.get(key)
        if val is not None:
            return int(val)
    return int(default)


def evaluate_live_cash_status(
    *,
    platform: str,
    handle: str,
    submission_state: str,
    offers_bounties: bool,
    payout_currency: str,
    resolved_report_count: int,
    max_payout_amount: int,
    policy_text: str,
    accepted_currencies: Iterable[str],
    rejecting_submissions: bool = False,
    archived: bool = False,
    disabled: bool = False,
) -> tuple[bool, bool, str]:
    """Screen live program policy using core/payability.py and enforce non-empty policy_evidence.

    Returns ``(cash_paying, cash_bounty_verified, policy_evidence)``.
    """
    evidence = str(policy_text or "").strip()[:280]
    if not evidence:
        return False, False, ""
    verdict = screen_payability(
        {
            "platform": platform,
            "handle": handle,
            "submission_state": submission_state,
            "offers_bounties": bool(offers_bounties),
            "rejecting_submissions": bool(rejecting_submissions),
            "archived": bool(archived),
            "disabled": bool(disabled),
            "payout_currency": payout_currency,
            "resolved_report_count": int(resolved_report_count),
            "max_payout": int(max_payout_amount),
            "policy": policy_text,
        },
        accepted_currencies=accepted_currencies,
    )
    return bool(verdict.eligible), True, evidence


def detect_captcha_or_wall(text: str) -> Optional[str]:
    """Return the matched CAPTCHA/WAF/login-wall marker if present, else None."""
    if not text:
        return None
    lowered = text.lower()
    for marker in _CAPTCHA_OR_WALL_MARKERS:
        if marker in lowered:
            return marker
    return None


def default_http_fetch(
    url: str,
    *,
    method: str = "GET",
    headers: Optional[Mapping[str, str]] = None,
    json_body: Optional[Any] = None,
    timeout: float = 20.0,
) -> tuple[int, str]:
    """Perform an HTTP(S) request using httpx if installed, else stock Python urllib."""
    parsed = urlsplit(url)
    if parsed.scheme not in ("https", "http") or not parsed.netloc:
        raise ValueError(f"unsupported or invalid URL scheme: {url!r}")
    if parsed.scheme == "http" and parsed.hostname not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError(f"cleartext http:// refused for non-loopback host: {url!r}")

    req_headers: dict[str, str] = {"User-Agent": _DEFAULT_USER_AGENT}
    if headers:
        for k, v in headers.items():
            k_str = str(k)
            v_str = str(v)
            if not k_str or any(ch.isspace() or ch in "\r\n\x00:" for ch in k_str):
                raise ValueError(f"invalid HTTP header name: {k_str!r}")
            if any(ch in v_str for ch in ("\r", "\n", "\x00")):
                raise ValueError(f"invalid HTTP header value for {k_str!r}")
            req_headers[k_str] = v_str
    body_bytes: Optional[bytes] = None
    if json_body is not None:
        req_headers.setdefault("Content-Type", "application/json")
        body_bytes = json.dumps(json_body).encode("utf-8")

    if _httpx is not None:
        try:
            with _httpx.Client(timeout=timeout, follow_redirects=False) as client:
                resp = client.request(method.upper(), url, headers=req_headers, content=body_bytes)
                return int(resp.status_code), resp.text
        except _httpx.RequestError as exc:
            raise PlatformError(f"HTTP request failed ({type(exc).__name__})") from None

    req = urllib.request.Request(
        url,
        data=body_bytes,
        headers=req_headers,
        method=method.upper(),
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            return int(resp.status), raw.decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        raw = exc.read() if exc.fp is not None else b""
        return int(exc.code), raw.decode("utf-8", errors="replace")
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise PlatformError(f"HTTP request failed ({type(exc).__name__})") from None


def normalize_repo_slug(value: str) -> str:
    """Normalize a repository URL or ``owner/repo`` string to lowercase ``owner/repo``."""
    raw = str(value or "").strip()
    if not raw:
        return ""
    for pattern in _REPO_PATTERNS:
        m = pattern.search(raw)
        if m:
            owner, repo = m.group(1), m.group(2)
            if "*" in owner or "*" in repo or not owner or not repo:
                return ""
            return f"{owner}/{repo}".lower()
    if "/" in raw and " " not in raw and "://" not in raw:
        parts = [p for p in raw.strip("/").split("/") if p]
        if len(parts) == 2 and "*" not in parts[0] and "*" not in parts[1]:
            return f"{parts[0]}/{parts[1]}".lower()
    return ""


def normalize_http_origin(value: str) -> str:
    """Extract canonical ``https://host`` origin from a URL or asset identifier."""
    raw = str(value or "").strip()
    if not raw:
        return ""
    if "://" not in raw:
        return ""
    parsed = urlsplit(raw)
    if parsed.scheme not in ("https", "http") or not parsed.hostname:
        return ""
    host = parsed.hostname.lower()
    if parsed.port:
        return f"{parsed.scheme}://{host}:{parsed.port}"
    return f"{parsed.scheme}://{host}"


def extract_repos_from_text(text: str) -> list[str]:
    """Extract sorted, auditable ``owner/repo`` slugs from freeform policy text."""
    found: list[str] = []
    for match in re.findall(
        r"https?://(?:github\.com|gitlab\.com|codeberg\.org|bitbucket\.org)/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)",
        text or "",
        re.I,
    ):
        slug = match.rstrip(".,)").removesuffix(".git")
        if slug not in found:
            found.append(slug)
    return auditable_repos(found)


def compute_scope_hash(
    *,
    platform: str,
    handle: str,
    submission_state: str,
    cash_paying: bool,
    cash_bounty_verified: bool,
    allow_active_testing: bool,
    accepted_payout_currencies: Iterable[str],
    assets: Iterable[ScopeAsset],
    exclusions: Iterable[str] = (),
    required_headers: Optional[Mapping[str, str]] = None,
    rate_limits: Optional[Mapping[str, Any]] = None,
) -> str:
    """Compute a deterministic SHA-256 scope hash binding approvals and cases to exact scope."""
    canonical = {
        "platform": platform,
        "handle": handle,
        "submission_state": submission_state,
        "cash_paying": bool(cash_paying),
        "cash_bounty_verified": bool(cash_bounty_verified),
        "allow_active_testing": bool(allow_active_testing),
        "accepted_payout_currencies": sorted({str(c).upper() for c in accepted_payout_currencies}),
        "assets": sorted(
            [
                {
                    "asset_type": a.asset_type,
                    "identifier": a.identifier,
                    "origin": a.origin,
                    "paths": list(a.paths),
                    "excluded_paths": list(a.excluded_paths),
                    "ref": a.ref,
                    "bounty_eligible": bool(a.bounty_eligible),
                    "max_severity": a.max_severity,
                }
                for a in assets
            ],
            key=lambda item: (item["asset_type"], item["identifier"], item["origin"]),
        ),
        "exclusions": sorted(str(e) for e in exclusions),
        "required_headers": {str(k): str(v) for k, v in sorted((required_headers or {}).items())},
        "rate_limits": dict(sorted((rate_limits or {}).items())),
    }
    encoded = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def build_scope_asset(
    *,
    platform: str,
    program_handle: str,
    raw_type: str,
    identifier: str,
    bounty_eligible: bool = False,
    max_severity: str = "",
    instruction: str = "",
    paths: tuple[str, ...] = (),
    excluded_paths: tuple[str, ...] = (),
    ref: str = "",
) -> ScopeAsset:
    """Normalize raw platform target fields into a typed ``ScopeAsset``."""
    ident = str(identifier or "").strip()
    t_lower = str(raw_type or "").strip().lower()
    repo_slug = normalize_repo_slug(ident)
    origin = ""
    if any(k in t_lower for k in ("smart_contract", "contract", "solidity", "blockchain")):
        asset_type = "contract"
    elif repo_slug or any(k in t_lower for k in ("source", "code", "github", "gitlab", "open-source", "oss")):
        asset_type = "source"
    elif any(k in t_lower for k in ("android", "ios", "mobile", "apk", "ipa")):
        asset_type = "mobile"
    elif ident.startswith(("https://", "http://")) or any(
        k in t_lower for k in ("url", "http", "web", "api", "domain", "website", "wildcard")
    ):
        asset_type = "http"
        origin = normalize_http_origin(ident)
        if not origin and "." in ident and "*" not in ident and " " not in ident:
            origin = f"https://{ident.lstrip('/').lower()}"
        if not paths and origin:
            parsed = urlsplit(ident) if "://" in ident else None
            if parsed and parsed.path and parsed.path != "/":
                path = parsed.path if parsed.path.endswith("/") else f"{parsed.path}/"
                paths = (path,)
            else:
                paths = ("/",)
    else:
        asset_type = "other"

    return ScopeAsset(
        platform=platform,
        program_handle=program_handle,
        asset_type=asset_type,
        identifier=ident,
        origin=origin,
        paths=paths,
        excluded_paths=excluded_paths,
        ref=ref,
        bounty_eligible=bool(bounty_eligible),
        max_severity=str(max_severity or "").lower(),
        instruction=str(instruction or ""),
    )


def unverified_detail(
    *,
    platform: str,
    handle: str,
    name: str = "",
    program_url: str = "",
    policy_url: str = "",
    reason: str = "unverified",
    assets: tuple[ScopeAsset, ...] = (),
    exclusions: tuple[str, ...] = (),
    accepted_payout_currencies: tuple[str, ...] = DEFAULT_ACCEPTED_CURRENCIES,
) -> ProgramDetail:
    """Return a fail-closed unverified ``ProgramDetail`` (never cash-authorized)."""
    summary = ProgramSummary(
        platform=platform,
        handle=handle,
        name=name or handle,
        program_url=program_url,
        policy_url=policy_url or program_url,
        submission_state="unverified",
        offers_bounties=False,
        resolved_report_count=0,
        max_payout=0,
        payout_currency="USD",
        has_live_surface=any(a.asset_type == "http" and a.bounty_eligible for a in assets),
        has_source=any(a.asset_type in ("source", "contract") and a.bounty_eligible for a in assets),
    )
    return ProgramDetail(
        summary=summary,
        policy_text=reason,
        policy_evidence="",
        cash_paying=False,
        cash_bounty_verified=False,
        allow_active_testing=False,
        accepted_payout_currencies=accepted_payout_currencies,
        exclusions=exclusions,
        assets=assets,
        verified_at=None,
        scope_hash="",
    )


def match_canonical_url(pattern: re.Pattern[str], url: str, *, template: Optional[str] = None) -> Optional[str]:
    """Match *url* strictly against *pattern*, rejecting newlines, whitespace, or extra paths."""
    if not isinstance(url, str) or not url:
        return None
    if any(ch in url for ch in ("\r", "\n", "\t", " ")) or url != url.strip():
        return None
    match = pattern.fullmatch(url)
    if not match:
        return None
    if template is not None:
        return template.format(*match.groups())
    return url


def infer_live_surface(policy_text: str, assets: Iterable[ScopeAsset]) -> bool:
    """Return True when the program has at least one eligible HTTP surface."""
    if any(a.asset_type == "http" and a.bounty_eligible for a in assets):
        return True
    lowered = (policy_text or "").lower()
    if any(p in lowered for p in ("in scope", "in-scope", "testing is permitted", "may be tested")):
        return bool(re.search(r"https?://(?!github\.com|gitlab\.com|raw\.)", policy_text or "", re.I))
    return False


class PlatformAdapter(ABC):
    """Unified fail-closed interface implemented by all 8 bounty platform adapters."""

    def __init__(
        self,
        *,
        identity: Optional[PlatformIdentity] = None,
        fetcher: Optional[HttpFetcher] = None,
        page_observer: Optional[PageObserver] = None,
        accepted_payout_currencies: Iterable[str] = DEFAULT_ACCEPTED_CURRENCIES,
    ) -> None:
        self.identity = identity or PlatformIdentity(platform_id=self.platform_id)
        self.fetcher: HttpFetcher = fetcher or default_http_fetch
        self.page_observer = page_observer
        self.accepted_payout_currencies: tuple[str, ...] = tuple(
            str(c).strip().upper() for c in accepted_payout_currencies if str(c).strip()
        ) or DEFAULT_ACCEPTED_CURRENCIES

    @property
    @abstractmethod
    def platform_id(self) -> str:
        """Canonical lowercase platform slug (e.g. ``hackerone``, ``bugcrowd``)."""

    @property
    @abstractmethod
    def display_name(self) -> str:
        """Human-readable platform name."""

    @abstractmethod
    def directory_hosts(self) -> tuple[str, ...]:
        """Hostnames required by Scout's read-only directory proxy for this platform."""

    @abstractmethod
    def sync_catalog(self, *, limit: Optional[int] = None) -> list[ProgramSummary]:
        """Fetch and normalize the platform's public program catalog (Layer 1 -> Layer 2 mirror)."""

    @abstractmethod
    def fetch_program_detail(self, handle: str, *, allow_mirror_fallback: bool = False) -> ProgramDetail:
        """Fetch live program scope & policy (Layer 1 -> Layer 3 observer; NEVER sole Layer 2 auth)."""

    def required_headers(
        self,
        detail: Optional[ProgramDetail] = None,
        identity: Optional[PlatformIdentity] = None,
    ) -> dict[str, str]:
        """Return safe-harbor and researcher identification headers required by this platform/program."""
        merged: dict[str, str] = {}
        ident = identity or self.identity
        if ident and ident.extra_headers:
            merged.update({str(k): str(v) for k, v in ident.extra_headers.items()})
        if detail and detail.required_headers:
            merged.update({str(k): str(v) for k, v in detail.required_headers.items()})
        return merged

    def screen_cash_payability(
        self,
        detail: ProgramDetail,
        *,
        hint: str = "",
        app_logic: Optional[bool] = None,
        accepted_currencies: Optional[Iterable[str]] = None,
    ) -> PayabilityVerdict:
        """Screen *detail* using ``core/payability.py`` plus fail-closed verification checks."""
        if not detail.cash_bounty_verified:
            return PayabilityVerdict(
                eligible=False,
                reason=f"{detail.summary.handle}: cash_bounty_verified=False (unverified or mirror-only)",
                platform=self.platform_id,
                handle=detail.summary.handle,
                accepted_currency=detail.summary.payout_currency,
            )
        if not isinstance(detail.policy_evidence, str) or not detail.policy_evidence.strip():
            return PayabilityVerdict(
                eligible=False,
                reason=f"{detail.summary.handle}: missing policy_evidence",
                platform=self.platform_id,
                handle=detail.summary.handle,
                accepted_currency=detail.summary.payout_currency,
            )
        currencies = tuple(accepted_currencies or detail.accepted_payout_currencies or self.accepted_payout_currencies)
        raw_assets = [
            {
                "asset_type": a.asset_type.upper() if a.asset_type == "source" else a.asset_type,
                "asset_identifier": a.identifier,
                "identifier": a.identifier,
                "eligible_for_bounty": a.bounty_eligible,
                "bounty_eligible": a.bounty_eligible,
                "instruction": a.instruction,
            }
            for a in detail.assets
        ]
        record = {
            "platform": self.platform_id,
            "handle": detail.summary.handle,
            "submission_state": detail.summary.submission_state,
            "offers_bounties": detail.summary.offers_bounties and detail.cash_paying,
            "cash_paying": detail.cash_paying,
            "payout_currency": detail.summary.payout_currency,
            "resolved_report_count": detail.summary.resolved_report_count,
            "max_payout": detail.summary.max_payout,
            "policy": detail.policy_text,
            "assets": raw_assets,
        }
        return screen_payability(
            record,
            accepted_currencies=currencies,
            hint=hint,
            app_logic=app_logic,
        )

    @abstractmethod
    def search_duplicates(self, handle: str, terms: str, *, limit: int = 10) -> list[DuplicateHit]:
        """Search the platform's disclosed reports / advisories for potential duplicates."""

    @abstractmethod
    def canonical_report_url(self, url: str) -> Optional[str]:
        """Validate and normalize a submitted report URL, returning None if invalid or lookalike."""

    @abstractmethod
    def submission_schema(self) -> PlatformSubmissionSchema:
        """Return this platform's severity taxonomy and draft submission schema."""

    def build_submission_draft(
        self,
        detail: ProgramDetail,
        finding: FindingRecord,
        *,
        severity: Optional[str] = None,
        extra: Optional[Mapping[str, Any]] = None,
    ) -> dict[str, Any]:
        """Construct a platform-native submission draft without ever submitting it."""
        schema = self.submission_schema()
        chosen_severity = str(severity or finding.severity or "").strip()
        if chosen_severity not in schema.severity_levels:
            raise ValueError(
                f"invalid severity {chosen_severity!r} for {self.platform_id}; "
                f"expected one of {schema.severity_levels}"
            )
        draft: dict[str, Any] = {
            "status": "draft",
            "platform": self.platform_id,
            "program_key": detail.program_key,
            "handle": detail.summary.handle,
            "scope_hash": detail.scope_hash,
            "finding_id": finding.finding_id,
            "case_id": finding.case_id,
            "title": finding.title,
            "asset": finding.asset,
            "scope_entry": finding.scope_entry,
            "severity_taxonomy": schema.severity_taxonomy,
            "severity": chosen_severity,
            "summary": finding.summary,
            "impact": finding.confirmed_impact,
            "reproduction_steps": list(finding.reproduction_steps),
            "evidence": list(finding.evidence),
            "patch_attached": bool(finding.fix_attached),
            "bounty_eligible": bool(finding.bounty_eligible),
        }
        if extra:
            draft.update({k: v for k, v in extra.items() if k not in ("status", "program_key", "scope_hash")})
        return draft

    # --- Shared Layer-1 / Layer-3 helpers for subclasses ---

    def _fetch_json(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: Optional[Mapping[str, str]] = None,
        json_body: Optional[Any] = None,
        timeout: float = 20.0,
    ) -> Any:
        status, text = self.fetcher(
            url,
            method=method,
            headers=headers,
            json_body=json_body,
            timeout=timeout,
        )
        marker = detect_captcha_or_wall(text)
        if marker is not None:
            raise CaptchaOrWallError(f"CAPTCHA/WAF/login wall detected ({marker}) at {url}")
        if status >= 400:
            raise PlatformError(f"HTTP {status} from {url}")
        try:
            return json.loads(text)
        except ValueError as exc:
            raise PlatformError(f"invalid JSON from {url}: {exc}") from exc

    def _observe_layer3_detail(
        self,
        *,
        handle: str,
        url: str,
        fallback_assets: tuple[ScopeAsset, ...] = (),
        program_url: str = "",
        policy_url: str = "",
        extra_required_headers: Optional[Mapping[str, str]] = None,
        extra_rate_limits: Optional[Mapping[str, Any]] = None,
    ) -> ProgramDetail:
        """Layer-3 Lightpanda+LLM observation with strict mechanical quote & disclaimer verification."""
        if self.page_observer is None:
            return unverified_detail(
                platform=self.platform_id,
                handle=handle,
                program_url=program_url or url,
                policy_url=policy_url or url,
                reason="no live API and no Layer-3 page_observer configured",
                assets=fallback_assets,
                accepted_payout_currencies=self.accepted_payout_currencies,
            )

        observed = self.page_observer.observe(url, platform_id=self.platform_id, handle=handle)
        if observed.error or observed.captcha_or_wall or detect_captcha_or_wall(observed.raw_text):
            return unverified_detail(
                platform=self.platform_id,
                handle=handle,
                program_url=program_url or url,
                policy_url=policy_url or url,
                reason=f"Layer-3 blocked or CAPTCHA/login wall: {observed.error or 'captcha_or_wall'}",
                assets=fallback_assets,
                accepted_payout_currencies=self.accepted_payout_currencies,
            )

        if not verify_policy_quote(observed.raw_text, observed.policy_evidence):
            return unverified_detail(
                platform=self.platform_id,
                handle=handle,
                program_url=program_url or url,
                policy_url=policy_url or url,
                reason="Layer-3 policy quote failed mechanical verify_policy_quote check",
                assets=fallback_assets,
                accepted_payout_currencies=self.accepted_payout_currencies,
            )

        ext = dict(observed.extracted_json or {})
        raw_assets = ext.get("assets") or []
        assets = tuple(
            build_scope_asset(
                platform=self.platform_id,
                program_handle=handle,
                raw_type=str(a.get("asset_type") or a.get("type") or "other"),
                identifier=str(a.get("identifier") or a.get("asset_identifier") or a.get("url") or ""),
                bounty_eligible=bool(a.get("bounty_eligible", True)),
                max_severity=str(a.get("max_severity") or ""),
                instruction=str(a.get("instruction") or ""),
            )
            for a in raw_assets
            if isinstance(a, dict) and (a.get("identifier") or a.get("asset_identifier") or a.get("url"))
        ) or fallback_assets

        currency = str(ext.get("payout_currency") or "USD").strip().upper()
        resolved_count = coerce_resolved_count(ext, "resolved_report_count", "resolvedCount", default=1)
        offers = bool(ext.get("offers_bounties", True))
        state = str(ext.get("submission_state") or "open").lower()
        max_amt = int(ext.get("max_payout") or 0) or max_payout({"policy": observed.raw_text})

        verdict = screen_payability(
            {
                "platform": self.platform_id,
                "handle": handle,
                "submission_state": state,
                "offers_bounties": offers,
                "payout_currency": currency,
                "resolved_report_count": resolved_count,
                "max_payout": max_amt,
                "policy": observed.raw_text,
            },
            accepted_currencies=self.accepted_payout_currencies,
        )
        if not verdict.eligible:
            return unverified_detail(
                platform=self.platform_id,
                handle=handle,
                name=str(ext.get("name") or handle),
                program_url=program_url or url,
                policy_url=policy_url or url,
                reason=verdict.reason,
                assets=assets,
                accepted_payout_currencies=self.accepted_payout_currencies,
            )

        now = utc_now()
        req_headers = dict(extra_required_headers or {})
        rate_limits = dict(extra_rate_limits or {})
        scope_hash = compute_scope_hash(
            platform=self.platform_id,
            handle=handle,
            submission_state=state,
            cash_paying=True,
            cash_bounty_verified=True,
            allow_active_testing=bool(ext.get("allow_active_testing", False)),
            accepted_payout_currencies=self.accepted_payout_currencies,
            assets=assets,
            required_headers=req_headers,
            rate_limits=rate_limits,
        )
        summary = ProgramSummary(
            platform=self.platform_id,
            handle=handle,
            name=str(ext.get("name") or handle),
            program_url=program_url or url,
            policy_url=policy_url or url,
            submission_state=state,
            offers_bounties=True,
            resolved_report_count=resolved_count,
            max_payout=max_amt,
            payout_currency=currency,
            has_live_surface=infer_live_surface(observed.raw_text, assets),
            has_source=any(a.asset_type in ("source", "contract") for a in assets),
            updated_at=now,
        )
        return ProgramDetail(
            summary=summary,
            policy_text=observed.raw_text,
            policy_evidence=observed.policy_evidence,
            cash_paying=True,
            cash_bounty_verified=True,
            allow_active_testing=bool(ext.get("allow_active_testing", False)),
            accepted_payout_currencies=self.accepted_payout_currencies,
            rate_limits=rate_limits,
            required_headers=req_headers,
            assets=assets,
            verified_at=now,
            scope_hash=scope_hash,
        )
