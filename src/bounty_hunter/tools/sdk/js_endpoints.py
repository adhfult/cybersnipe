"""JSEndpointSDK: static extractor for API routes, GraphQL ops, hidden params, and source maps."""

from __future__ import annotations

import re
import urllib.parse
from dataclasses import dataclass

from bounty_hunter.tools.sdk.base import redact_secrets

_ROUTE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"""['"`]((?:/[A-Za-z0-9_.-]+){1,12}(?:\?[^'"`\s]{1,160})?)['"`]"""),
    re.compile(r"""\b(?:fetch|axios\.(?:get|post|put|patch|delete)|router\.(?:get|post|put|patch|delete))\(\s*['"`]([^'"`\s]+)['"`]"""),
)
_API_PATH_HINT = re.compile(
    r"^/(?:api|v\d+|graphql|gql|internal|admin|oauth\d*|auth|rest|rpc|webhook|billing|user|users|account|accounts)(?:/|[?#]|$)",
    re.I,
)
_GRAPHQL_RE = re.compile(
    r"\b(query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:\([^)]{0,200}\))?\s*\{",
    re.M,
)
_URLSEARCH_PARAM_RE = re.compile(r"""new\s+URLSearchParams\(\s*\{([^}]{1,400})\}\s*\)""", re.S)
_OBJ_KEY_RE = re.compile(r"""['"]?([A-Za-z_][A-Za-z0-9_]{1,40})['"]?\s*:""")
_SOURCEMAP_RE = re.compile(r"""[#@]\s*sourceMappingURL\s*=\s*([^\s'"]+)""")
_SECRET_HINT_RE = re.compile(
    r"\b(?:gh[pousr]_[A-Za-z0-9_]{16,}|glpat-[A-Za-z0-9\-_]{16,}|AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9\-_]{20,}|AIza[0-9A-Za-z\-_]{30,})\b"
)


@dataclass(frozen=True)
class JSEndpointReport:
    """Extracted endpoints, GraphQL operations, hidden params, source maps, and redacted secrets."""

    source_url: str
    api_routes: tuple[str, ...] = ()
    graphql_operations: tuple[str, ...] = ()
    hidden_params: tuple[str, ...] = ()
    source_maps: tuple[str, ...] = ()
    potential_secrets: tuple[str, ...] = ()


class JSEndpointSDK:
    """Pure-Python JS bundle endpoint, GraphQL, parameter, and source-map analyzer."""

    def analyze_text(self, js_text: str, *, source_url: str = "") -> JSEndpointReport:
        text = js_text or ""
        routes: list[str] = []
        params: list[str] = []

        for rx in _ROUTE_PATTERNS:
            for m in rx.finditer(text):
                cand = m.group(1).strip()
                if not cand or len(cand) > 220:
                    continue
                if cand.startswith("http"):
                    parsed = urllib.parse.urlparse(cand)
                    path_and_q = parsed.path + (f"?{parsed.query}" if parsed.query else "")
                    if _API_PATH_HINT.search(path_and_q) and cand not in routes:
                        routes.append(cand)
                elif _API_PATH_HINT.search(cand):
                    if cand not in routes:
                        routes.append(cand)
                if "?" in cand:
                    q = urllib.parse.urlparse(cand).query
                    for key in urllib.parse.parse_qs(q, keep_blank_values=True):
                        if key not in params:
                            params.append(key)

        gql_ops: list[str] = []
        for m in _GRAPHQL_RE.finditer(text):
            op = f"{m.group(1)} {m.group(2)}"
            if op not in gql_ops:
                gql_ops.append(op)

        for m in _URLSEARCH_PARAM_RE.finditer(text):
            for km in _OBJ_KEY_RE.finditer(m.group(1)):
                k = km.group(1)
                if k not in params:
                    params.append(k)

        source_maps: list[str] = []
        for m in _SOURCEMAP_RE.finditer(text):
            sm = m.group(1).strip()
            if sm and sm not in source_maps:
                source_maps.append(sm)

        secrets: list[str] = []
        for m in _SECRET_HINT_RE.finditer(text):
            secrets.append(redact_secrets(m.group(0)))

        return JSEndpointReport(
            source_url=source_url,
            api_routes=tuple(routes),
            graphql_operations=tuple(gql_ops),
            hidden_params=tuple(params),
            source_maps=tuple(source_maps),
            potential_secrets=tuple(dict.fromkeys(secrets)),
        )
