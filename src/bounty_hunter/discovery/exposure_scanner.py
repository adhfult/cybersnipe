"""Scope-gated deterministic exposure scanner: takeover, CORS, OAuth, cache poisoning/deception."""

from __future__ import annotations

import base64
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta
from typing import Any, Callable, Mapping, Optional

from bounty_hunter.core.models import ProgramDetail, utc_now
from bounty_hunter.discovery.cors_proof import CorsProofScanner
from bounty_hunter.discovery.oauth_redirects import (
    RedirectPolicy,
    evaluate_oauth_response,
)
from bounty_hunter.intel._http import Fetcher, default_fetch
from bounty_hunter.tools.sdk.base import ToolSafetyError

EVIL_ORIGIN = "https://evil.example"
POISON_HOST = "poison.evil.example"
DOH_URL = "https://cloudflare-dns.com/dns-query"
MAX_SCOPE_AGE = timedelta(hours=24)

API_PATHS = ("/", "/api", "/api/v1", "/v1", "/graphql", "/api/graphql")
AUTH_PATHS = (
    "/oauth/authorize",
    "/oauth2/authorize",
    "/authorize",
    "/connect/authorize",
    "/auth/authorize",
)

TAKEOVER_FINGERPRINTS: tuple[tuple[str, re.Pattern[str], tuple[str, ...]], ...] = (
    (
        "github-pages",
        re.compile(r"\.github\.io\.?$", re.I),
        (r"There isn't a GitHub Pages site here", r"For root URLs \(like http://example\.com/\)"),
    ),
    (
        "heroku",
        re.compile(r"\.herokuapp\.com\.?$", re.I),
        (r"No such app", r"there is no app configured at that hostname"),
    ),
    (
        "s3",
        re.compile(r"\.s3[.-][a-z0-9-]*\.amazonaws\.com\.?$|\.s3\.amazonaws\.com\.?$", re.I),
        (r"NoSuchBucket", r"The specified bucket does not exist"),
    ),
    (
        "azure",
        re.compile(r"\.(?:azurewebsites\.net|cloudapp\.azure\.com|trafficmanager\.net|blob\.core\.windows\.net)\.?$", re.I),
        (r"Error 404 - Web app not found", r"The resource you are looking for has been removed"),
    ),
    ("cloudfront", re.compile(r"\.cloudfront\.net\.?$", re.I), (r"Bad request", r"ERROR: The request could not be satisfied")),
    ("fastly", re.compile(r"\.fastly\.net\.?$", re.I), (r"Fastly error: unknown domain",)),
    ("surge", re.compile(r"\.surge\.sh\.?$", re.I), (r"project not found",)),
    ("bitbucket", re.compile(r"\.bitbucket\.io\.?$", re.I), (r"Repository not found",)),
    ("netlify", re.compile(r"\.netlify\.app\.?$", re.I), (r"Not found - Request ID",)),
    ("vercel", re.compile(r"\.vercel\.app\.?$", re.I), (r"DEPLOYMENT_NOT_FOUND",)),
    ("unbounce", re.compile(r"\.unbouncepages\.com\.?$", re.I), (r"The requested URL was not found",)),
    ("readme", re.compile(r"\.readme\.io\.?$", re.I), (r"Project doesnt exist",)),
    ("cargo", re.compile(r"\.cargocollective\.com\.?$", re.I), (r"404 Not Found",)),
    ("tumblr", re.compile(r"\.tumblr\.com\.?$", re.I), (r"Whatever you were looking for doesn.t exist",)),
    ("shopify", re.compile(r"\.myshopify\.com\.?$", re.I), (r"Sorry, this shop is currently unavailable",)),
)


def _match_takeover_fingerprint(cname: str) -> tuple[Optional[str], tuple[str, ...]]:
    for service, rx, markers in TAKEOVER_FINGERPRINTS:
        if rx.search(cname):
            return service, markers
    return None, ()


def _path_matches_prefix(path: str, prefix: str) -> bool:
    p = (path or "/").rstrip("/") or "/"
    pref = (prefix or "/").rstrip("/") or "/"
    if pref == "/":
        return True
    return p == pref or p.startswith(pref + "/")


def _url_in_program_scope(url: str, program: ProgramDetail) -> bool:
    parsed = urllib.parse.urlparse(url.strip())
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        return False
    req_host = parsed.hostname.lower()
    req_port = parsed.port
    req_path = parsed.path or "/"

    for asset in program.assets:
        if not asset.bounty_eligible:
            continue
        ident = (asset.origin or asset.identifier or "").strip().lower()
        if "://" in ident:
            ap = urllib.parse.urlparse(ident)
            ident_host = (ap.hostname or "").lower()
            ident_port = ap.port
            if ident_port is not None and req_port != ident_port:
                continue
        else:
            ident_host = ident.split("/")[0].split(":")[0]
        if not ident_host:
            continue

        if asset.asset_type.lower() == "wildcard" or ident_host.startswith("*."):
            base = ident_host.lstrip("*.")
            host_ok = req_host == base or req_host.endswith(f".{base}")
        else:
            host_ok = req_host == ident_host
        if not host_ok:
            continue

        if asset.excluded_paths and any(_path_matches_prefix(req_path, ex) for ex in asset.excluded_paths):
            continue
        if asset.paths and not any(_path_matches_prefix(req_path, allowed) for allowed in asset.paths):
            continue
        return True
    return False


def _host_in_program_scope(host: str, program: ProgramDetail) -> bool:
    clean_host = host.strip().lower().split(":")[0]
    if not clean_host:
        return False
    return _url_in_program_scope(f"https://{clean_host}/", program)


def _default_cname_chain(host: str, *, fetcher: Fetcher = default_fetch, depth: int = 5) -> list[str]:
    chain: list[str] = []
    current = host
    for _ in range(depth):
        status, _hdrs, text = fetcher(
            f"{DOH_URL}?name={urllib.parse.quote(current)}&type=CNAME",
            method="GET",
            headers={"Accept": "application/dns-json"},
            body=None,
            timeout=10,
        )
        if status != 200 or not text:
            break
        try:
            data = json.loads(text)
        except ValueError:
            break
        answers = [a for a in (data.get("Answer") or ()) if a.get("type") == 5]
        if not answers:
            break
        target = str(answers[-1].get("data") or "").rstrip(".")
        if not target or target in chain:
            break
        chain.append(target)
        current = target
    return chain


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, hdrs, newurl):  # noqa: D401
        return None


class _MandatoryProxyHandler(urllib.request.ProxyHandler):
    """ProxyHandler that never bypasses the configured loopback proxy via NO_PROXY."""

    def proxy_open(self, req, proxy, type):  # noqa: A002 - matches urllib signature
        orig_type = req.type
        proxy_type, user, password, hostport = urllib.request._parse_proxy(proxy)
        if proxy_type is None:
            proxy_type = orig_type
        if user and password:
            user_pass = f"{urllib.parse.unquote(user)}:{urllib.parse.unquote(password)}"
            creds = base64.b64encode(user_pass.encode()).decode("ascii")
            req.add_header("Proxy-authorization", "Basic " + creds)
        hostport = urllib.parse.unquote(hostport)
        req.set_proxy(hostport, proxy_type)
        if orig_type == proxy_type or orig_type == "https":
            return None
        return self.parent.open(req, timeout=req.timeout)


class ExposureScanner:
    """Fail-closed, proxy-enforced, scope-gated deterministic exposure checks."""

    def __init__(
        self,
        *,
        http_fetcher: Optional[Fetcher] = None,
        dns_fetcher: Optional[Callable[[str], list[str]]] = None,
        proxy_url: str = "",
        safe_harbor_headers: Optional[Mapping[str, str]] = None,
        throttle_seconds: float = 0.25,
    ) -> None:
        self.proxy_url = proxy_url.strip()
        self.safe_harbor_headers = {
            str(k): str(v) for k, v in (safe_harbor_headers or {}).items() if str(k).strip() and str(v).strip()
        }
        if http_fetcher is not None:
            self.http_fetcher = http_fetcher
        else:
            if not self.proxy_url:
                raise ToolSafetyError(
                    "ExposureScanner refuses unproxied network access: set loopback proxy_url or inject http_fetcher"
                )
            if not self.safe_harbor_headers:
                raise ToolSafetyError(
                    "ExposureScanner requires non-empty safe_harbor_headers when using live proxy transport"
                )
            self.http_fetcher = self._proxied_fetcher(self.proxy_url)

        self.dns_fetcher = dns_fetcher or _default_cname_chain
        self.throttle_seconds = max(0.0, float(throttle_seconds))

    @staticmethod
    def _proxied_fetcher(proxy_url: str) -> Fetcher:
        parsed = urllib.parse.urlparse(proxy_url)
        if parsed.scheme not in ("http", "https") or (parsed.hostname or "").lower() not in (
            "127.0.0.1",
            "localhost",
            "::1",
        ) or not parsed.port:
            raise ToolSafetyError(f"ExposureScanner proxy_url must be loopback with port, got {proxy_url!r}")
        handler = _MandatoryProxyHandler({"http": proxy_url, "https": proxy_url})
        opener = urllib.request.build_opener(handler, _NoRedirectHandler())

        def _fetch(
            url: str,
            *,
            method: str = "GET",
            headers: Optional[Mapping[str, str]] = None,
            body: Optional[bytes | str] = None,
            timeout: int = 12,
        ) -> tuple[int, dict[str, str], str]:
            req = urllib.request.Request(
                url,
                data=body if isinstance(body, bytes) else (body.encode("utf-8") if body else None),
                headers=dict(headers or {}),
                method=method.upper(),
            )
            try:
                with opener.open(req, timeout=timeout) as resp:
                    return int(resp.status), dict(resp.headers.items()), resp.read(65536).decode("utf-8", "replace")
            except urllib.error.HTTPError as exc:
                return int(exc.code), dict((exc.headers or {}).items()), (exc.read(65536) or b"").decode("utf-8", "replace")
            except (urllib.error.URLError, TimeoutError, OSError):
                return 0, {}, ""

        return _fetch

    @staticmethod
    def _require_program_eligible(program: ProgramDetail, *, now: Optional[datetime] = None) -> None:
        if not (program.cash_paying and program.cash_bounty_verified):
            raise ToolSafetyError(f"program {program.program_key!r} is not verified cash-paying")
        if str(program.summary.submission_state).lower() not in ("open", "active"):
            raise ToolSafetyError(f"program {program.program_key!r} submission_state is not open/active")
        if not program.policy_evidence or not program.policy_evidence.strip():
            raise ToolSafetyError(f"program {program.program_key!r} is missing policy_evidence")
        if program.verified_at is None or program.verified_at.tzinfo is None:
            raise ToolSafetyError(f"program {program.program_key!r} missing timezone-aware verified_at")
        age = (now or utc_now()) - program.verified_at
        if age < timedelta(0) or age > MAX_SCOPE_AGE:
            raise ToolSafetyError(f"program {program.program_key!r} scope verification is stale ({age})")

    def _require_in_scope(self, host: str, program: ProgramDetail, *, now: Optional[datetime] = None) -> None:
        self._require_program_eligible(program, now=now)
        if not _host_in_program_scope(host, program):
            raise ToolSafetyError(f"host {host!r} is NOT in scope for {program.program_key!r}")

    def _require_url_in_scope(self, url: str, program: ProgramDetail, *, now: Optional[datetime] = None) -> None:
        self._require_program_eligible(program, now=now)
        if not _url_in_program_scope(url, program):
            raise ToolSafetyError(f"URL {url!r} is NOT in scope for {program.program_key!r}")

    def _req(self, url: str, headers: Optional[Mapping[str, str]] = None) -> tuple[int, dict[str, str], str]:
        merged = {**self.safe_harbor_headers, **dict(headers or {})}
        return self.http_fetcher(url, method="GET", headers=merged, body=None, timeout=12)

    def check_takeover(self, host: str, *, program: ProgramDetail) -> Optional[dict[str, Any]]:
        self._require_in_scope(host, program)
        chain = self.dns_fetcher(host)
        for target in chain:
            service, markers = _match_takeover_fingerprint(target)
            if not service:
                continue
            for scheme in ("https", "http"):
                status, _hdrs, body = self._req(f"{scheme}://{host}/")
                if not status:
                    continue
                for marker in markers:
                    m = re.search(marker, body, re.I)
                    if m:
                        return {
                            "kind": "subdomain-takeover",
                            "host": host,
                            "cname": target,
                            "service": service,
                            "status": status,
                            "evidence": m.group(0)[:120],
                        }
                return None
        return None

    def _cors_fetch(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: Optional[Mapping[str, str]] = None,
        body: Optional[bytes | str] = None,
        timeout: int = 12,
    ) -> tuple[int, dict[str, str], str]:
        merged = {**self.safe_harbor_headers, **dict(headers or {})}
        return self.http_fetcher(
            url,
            method=method.upper(),
            headers=merged,
            body=body,
            timeout=timeout,
        )

    @staticmethod
    def _approved_origins(url: str, program: ProgramDetail) -> list[str]:
        origins: list[str] = []
        try:
            parsed = urllib.parse.urlsplit(str(url or "").strip())
            if parsed.scheme in ("http", "https") and parsed.netloc:
                origins.append(f"{parsed.scheme.lower()}://{parsed.netloc.lower()}")
        except ValueError:
            pass
        for asset in getattr(program, "assets", ()) or ():
            if not getattr(asset, "bounty_eligible", False):
                continue
            ident = (asset.origin or asset.identifier or "").strip()
            if not ident:
                continue
            if "://" not in ident:
                ident = f"https://{ident}"
            if asset.asset_type.lower() == "wildcard" or ident.lower().startswith("https://*."):
                continue
            try:
                ap = urllib.parse.urlsplit(ident)
            except ValueError:
                continue
            if ap.scheme.lower() not in ("http", "https") or not ap.hostname:
                continue
            origin = f"{ap.scheme.lower()}://{ap.netloc.lower()}"
            if origin not in origins:
                origins.append(origin)
        return origins

    def check_cors(
        self,
        url: str,
        *,
        program: ProgramDetail,
        include_notes: bool = False,
    ) -> Optional[dict[str, Any]]:
        self._require_url_in_scope(url, program)
        approved_origins = self._approved_origins(url, program)
        scanner = CorsProofScanner(
            http_fetcher=self._cors_fetch,
            throttle_seconds=self.throttle_seconds,
        )
        report = scanner.check(url, approved_origins=approved_origins)
        verdict = str(report.get("verdict") or "")
        if verdict != "candidate" and not (include_notes and verdict in ("note", "downgraded")):
            return None
        return {
            "kind": report.get("kind", "cors-credentials"),
            "url": url,
            "status": int(report.get("status", 0) or 0),
            "allow_origin": report.get("allow_origin", ""),
            "allow_credentials": report.get("allow_credentials", ""),
            "verdict": verdict,
            "promoted": bool(report.get("promoted")),
            "severity": report.get("severity", "medium"),
            "confidence": report.get("confidence", "medium"),
            "reason": report.get("reason", ""),
            "proof": report.get("proof", {}),
            "evidence": report.get("evidence", {}),
        }

    def _oauth_policy(self, base_url: str, program: ProgramDetail) -> RedirectPolicy:
        approved_origins = self._approved_origins(base_url, program)
        try:
            host = (urllib.parse.urlsplit(base_url).hostname or "").lower()
        except ValueError:
            host = ""
        allow_localhost = host in ("localhost", "127.0.0.1", "::1") or host.endswith(
            (".local", ".localhost", ".test")
        )
        return RedirectPolicy(
            approved_origins=tuple(approved_origins),
            allow_localhost=allow_localhost,
        )

    @staticmethod
    def _oauth_finding(
        *,
        full_url: str,
        status: int,
        evaluation: Mapping[str, Any],
        verdict: str,
    ) -> dict[str, Any]:
        promoted = verdict == "candidate"
        return {
            "kind": "oauth-redirect-uri",
            "url": full_url,
            "status": int(status or 0),
            "location": evaluation.get("location", ""),
            "verdict": verdict,
            "promoted": promoted,
            "severity": evaluation.get("severity", "high" if promoted else "info"),
            "confidence": evaluation.get("confidence", "medium"),
            "reason": evaluation.get("reason", ""),
            "delivery": evaluation.get("delivery"),
            "parser_matrix": evaluation.get("parser_matrix"),
            "parser_disagreement": bool(evaluation.get("parser_disagreement")),
            "evidence": evaluation.get("evidence", {}),
        }

    def check_oauth(self, base_url: str, *, program: ProgramDetail) -> Optional[dict[str, Any]]:
        base = base_url.rstrip("/")
        self._require_url_in_scope(f"{base}/", program)
        policy = self._oauth_policy(base, program)
        best_note: Optional[dict[str, Any]] = None
        for path in AUTH_PATHS:
            full_url = f"{base}{path}"
            if not _url_in_program_scope(full_url, program):
                continue
            query = urllib.parse.urlencode(
                {
                    "client_id": "bounty-probe",
                    "response_type": "code",
                    "redirect_uri": f"{EVIL_ORIGIN}/cb",
                    "scope": "openid profile",
                    "state": "probe",
                }
            )
            request_url = f"{full_url}?{query}"
            status, headers, body = self._req(request_url, {"Accept": "text/html"})
            if not status:
                continue
            evaluation = evaluate_oauth_response(
                request_url=request_url,
                status=status,
                headers=headers,
                body=body,
                policy=policy,
                redirect_uri=f"{EVIL_ORIGIN}/cb",
            )
            verdict = str(evaluation.get("verdict") or "")
            if verdict == "candidate":
                return self._oauth_finding(
                    full_url=full_url,
                    status=status,
                    evaluation=evaluation,
                    verdict="candidate",
                )
            if verdict == "note" and best_note is None:
                best_note = self._oauth_finding(
                    full_url=full_url,
                    status=status,
                    evaluation=evaluation,
                    verdict="note",
                )
            if status >= 400 and re.search(r"redirect_uri", body, re.I):
                continue
        return best_note

    def check_web_cache_poisoning(self, base_url: str, *, program: ProgramDetail) -> Optional[dict[str, Any]]:
        url = f"{base_url.rstrip('/')}/?bhcb=probe91827"
        self._require_url_in_scope(url, program)
        status, headers, body = self._req(url, {"X-Forwarded-Host": POISON_HOST})
        if not status:
            return None
        low = {k.lower(): v for k, v in headers.items()}
        cache_hdr = low.get("x-cache") or low.get("cf-cache-status") or ""
        if POISON_HOST in body and ("hit" in cache_hdr.lower() or "age" in low):
            return {
                "kind": "web-cache-poisoning",
                "url": url,
                "status": status,
                "cache_header": cache_hdr,
                "unkeyed_header": "X-Forwarded-Host",
            }
        return None

    def check_web_cache_deception(self, base_url: str, *, program: ProgramDetail) -> Optional[dict[str, Any]]:
        probe_url = f"{base_url.rstrip('/')}/api/profile.css"
        self._require_url_in_scope(probe_url, program)
        status, headers, body = self._req(probe_url)
        if status != 200:
            return None
        low = {k.lower(): v for k, v in headers.items()}
        cc = low.get("cache-control", "").lower()
        cache_hdr = low.get("x-cache") or low.get("cf-cache-status") or ""
        looks_dynamic_json = body.lstrip().startswith("{") and "no-store" not in cc and "private" not in cc
        if looks_dynamic_json and ("public" in cc or "hit" in cache_hdr.lower()):
            return {
                "kind": "web-cache-deception",
                "url": probe_url,
                "status": status,
                "cache_control": cc,
            }
        return None

    def scan_origin(self, origin: str, *, program: ProgramDetail) -> list[dict[str, Any]]:
        parsed = urllib.parse.urlparse(origin)
        base = f"{parsed.scheme or 'https'}://{parsed.netloc}"
        self._require_url_in_scope(f"{base}/", program)

        findings: list[dict[str, Any]] = []
        for path in API_PATHS:
            target_url = f"{base}{path}"
            if not _url_in_program_scope(target_url, program):
                continue
            hit = self.check_cors(target_url, program=program)
            if hit:
                findings.append(hit)
                break
            if self.throttle_seconds:
                time.sleep(self.throttle_seconds)
        for fn in (self.check_oauth, self.check_web_cache_poisoning, self.check_web_cache_deception):
            hit = fn(base, program=program)
            if hit:
                findings.append(hit)
            if self.throttle_seconds:
                time.sleep(self.throttle_seconds)
        return findings

    def scan_host(self, host: str, *, program: ProgramDetail) -> list[dict[str, Any]]:
        self._require_in_scope(host, program)
        findings = self.scan_origin(f"https://{host}", program=program)
        tk = self.check_takeover(host, program=program)
        if tk:
            findings.append(tk)
        return findings
