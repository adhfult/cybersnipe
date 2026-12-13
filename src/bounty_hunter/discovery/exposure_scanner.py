"""Scope-gated deterministic exposure scanner: takeover, CORS, OAuth, cache poisoning/deception."""

from __future__ import annotations

import json
import re
import time
import urllib.parse
import urllib.request
from typing import Any, Callable, Mapping, Optional

from bounty_hunter.core.models import ProgramDetail
from bounty_hunter.intel._http import Fetcher, default_fetch
from bounty_hunter.tools.sdk.base import ToolSafetyError

EVIL_ORIGIN = "https://evil.example"
POISON_HOST = "poison.evil.example"
DOH_URL = "https://cloudflare-dns.com/dns-query"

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


def _host_in_program_scope(host: str, program: ProgramDetail) -> bool:
    clean_host = host.strip().lower().split(":")[0]
    if not clean_host:
        return False
    for asset in program.assets:
        if not asset.bounty_eligible:
            continue
        ident = (asset.origin or asset.identifier or "").strip().lower()
        if "://" in ident:
            ident_host = (urllib.parse.urlparse(ident).hostname or "").lower()
        else:
            ident_host = ident.split("/")[0].split(":")[0]
        if not ident_host:
            continue
        if asset.asset_type.lower() == "wildcard" or ident_host.startswith("*."):
            base = ident_host.lstrip("*.")
            if clean_host == base or clean_host.endswith(f".{base}"):
                return True
        elif clean_host == ident_host:
            return True
    return False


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


class ExposureScanner:
    """Scope-gated deterministic web & DNS exposure checks."""

    def __init__(
        self,
        *,
        http_fetcher: Optional[Fetcher] = None,
        dns_fetcher: Optional[Callable[[str], list[str]]] = None,
        proxy_url: str = "",
        safe_harbor_headers: Optional[Mapping[str, str]] = None,
        throttle_seconds: float = 0.25,
    ) -> None:
        self.http_fetcher = http_fetcher or (
            self._proxied_fetcher(proxy_url) if proxy_url else default_fetch
        )
        self.dns_fetcher = dns_fetcher or _default_cname_chain
        self.proxy_url = proxy_url
        self.safe_harbor_headers = dict(safe_harbor_headers or {})
        self.throttle_seconds = max(0.0, float(throttle_seconds))

    @staticmethod
    def _proxied_fetcher(proxy_url: str) -> Fetcher:
        parsed = urllib.parse.urlparse(proxy_url)
        if (parsed.hostname or "").lower() not in ("127.0.0.1", "localhost", "::1"):
            raise ToolSafetyError(f"ExposureScanner proxy_url must be loopback, got {proxy_url!r}")
        handler = urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url})
        opener = urllib.request.build_opener(handler)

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

    def _require_in_scope(self, host: str, program: ProgramDetail) -> None:
        if not (program.cash_paying and program.cash_bounty_verified):
            raise ToolSafetyError(f"program {program.program_key!r} is not verified cash-paying")
        if not _host_in_program_scope(host, program):
            raise ToolSafetyError(f"host {host!r} is NOT in scope for {program.program_key!r}")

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

    def check_cors(self, url: str) -> Optional[dict[str, Any]]:
        status, headers, _body = self._req(url, {"Origin": EVIL_ORIGIN, "Accept": "*/*"})
        if not status:
            return None
        low = {k.lower(): v for k, v in headers.items()}
        acao = low.get("access-control-allow-origin", "").strip()
        acac = low.get("access-control-allow-credentials", "").strip().lower()
        if acao in (EVIL_ORIGIN, "*") and acac == "true":
            return {
                "kind": "cors-credentials",
                "url": url,
                "status": status,
                "allow_origin": acao,
                "allow_credentials": acac,
            }
        return None

    def check_oauth(self, base_url: str) -> Optional[dict[str, Any]]:
        base = base_url.rstrip("/")
        for path in AUTH_PATHS:
            query = urllib.parse.urlencode(
                {
                    "client_id": "bounty-probe",
                    "response_type": "code",
                    "redirect_uri": f"{EVIL_ORIGIN}/cb",
                    "scope": "openid profile",
                    "state": "probe",
                }
            )
            status, headers, body = self._req(f"{base}{path}?{query}", {"Accept": "text/html"})
            if not status:
                continue
            low = {k.lower(): v for k, v in headers.items()}
            location = low.get("location", "")
            if location.startswith(EVIL_ORIGIN):
                return {
                    "kind": "oauth-redirect-uri",
                    "url": f"{base}{path}",
                    "status": status,
                    "location": location,
                }
            if status >= 400 and re.search(r"redirect_uri", body, re.I):
                continue
        return None

    def check_web_cache_poisoning(self, base_url: str) -> Optional[dict[str, Any]]:
        url = f"{base_url.rstrip('/')}/?bhcb=probe91827"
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

    def check_web_cache_deception(self, base_url: str) -> Optional[dict[str, Any]]:
        probe_url = f"{base_url.rstrip('/')}/api/profile.css"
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
        host = parsed.hostname or ""
        self._require_in_scope(host, program)
        base = f"{parsed.scheme or 'https'}://{parsed.netloc}"

        findings: list[dict[str, Any]] = []
        for path in API_PATHS:
            hit = self.check_cors(f"{base}{path}")
            if hit:
                findings.append(hit)
                break
            if self.throttle_seconds:
                time.sleep(self.throttle_seconds)
        for fn in (self.check_oauth, self.check_web_cache_poisoning, self.check_web_cache_deception):
            hit = fn(base)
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
