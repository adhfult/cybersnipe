"""Deterministic response-signal detection and playbook cue matching.

Adapted from the signal/playbook concept in Full-Chain-Sentinel-System, but
kept strictly local and fail-closed:

* Inputs are untrusted target text.  They are only pattern-matched and never
  executed.
* Matched evidence is bounded, whitespace-collapsed, and redacted before it is
  returned; raw response bodies, cookies, and tokens are never echoed.
* Playbook cards are in-process methodology data (recognise, narrow down,
  verify with the least intrusive check, evidence).  They are hints for the
  agent, not authorization to test a target.  Scope, active-grant, and
  approval rules still apply.

No network access.  No file writes.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Sequence

import re

from bounty_hunter.autonomy.memory import redact_secrets


MAX_INPUT_BYTES = 512 * 1024
MAX_EVIDENCE_CHARS = 140
MAX_SIGNAL_HITS = 80
MAX_CUES = 32
MAX_CARDS = 128
MAX_CARD_TEXT_CHARS = 4000
MAX_PATTERN_CHARS = 240
EVIDENCE_CONTEXT = 36


@dataclass(frozen=True)
class SignalDefinition:
    name: str
    label: str
    pattern: re.Pattern[str]
    request: re.Pattern[str] | None = None


@dataclass(frozen=True)
class SignalHit:
    name: str
    label: str
    snippet: str

    def to_dict(self) -> dict[str, str]:
        return {"name": self.name, "label": self.label, "snippet": self.snippet}


@dataclass(frozen=True)
class PlaybookCue:
    playbook_id: str
    name: str
    when: str
    tags: tuple[str, ...]
    summary: str
    text: str
    related_skills: tuple[str, ...]
    matched_all: tuple[str, ...]
    matched_any: tuple[str, ...]
    evidence: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "playbook_id": self.playbook_id,
            "name": self.name,
            "when": self.when,
            "tags": list(self.tags),
            "summary": self.summary,
            "text": self.text,
            "related_skills": list(self.related_skills),
            "matched_all": list(self.matched_all),
            "matched_any": list(self.matched_any),
            "evidence": self.evidence,
            "untrusted": True,
        }


_URL_PARAMETER = re.compile(
    r"[?&](?:url|uri|link|redirect|redirect_url|redirect_uri|next|return|"
    r"returnurl|return_to|dest|destination|target|callback|callback_url|feed|"
    r"feedurl|host|path|src|img|imgurl|file|page|jump|goto|view|from)=",
    re.I,
)


SIGNAL_DEFINITIONS: tuple[SignalDefinition, ...] = (
    SignalDefinition(
        "java-site",
        "Java site",
        re.compile(
            r"JSESSIONID|\.jspa?\b|\.do\b|\.action\b|Apache-Coyote|Tomcat|Jetty|"
            r"WebLogic|WebSphere|JBoss|WildFly|X-Powered-By:\s*(?:Servlet|JSP|JSF)|"
            r"org\.apache\.(?:catalina|tomcat|struts|shiro|logging|ibatis|mybatis)|"
            r"\b(?:javax|jakarta)\.(?:servlet|sql|naming)\b",
            re.I,
        ),
    ),
    SignalDefinition(
        "spring-boot",
        "Spring Boot",
        re.compile(r"X-Application-Context|Whitelabel Error Page|springframework", re.I),
    ),
    SignalDefinition(
        "java-error",
        "Java exception stack",
        re.compile(
            r"(?:java|javax|jakarta)\.[\w.]+(?:Exception|Error)\b|"
            r"\bat (?:java|javax|jakarta|org|com|sun)\.[\w.$]+\([^)\n]*:\d+\)"
        ),
    ),
    SignalDefinition(
        "log4j", "Log4j", re.compile(r"log4j|org\.apache\.logging", re.I)
    ),
    SignalDefinition(
        "fastjson", "Fastjson", re.compile(r"com\.alibaba\.fastjson|fastjson", re.I)
    ),
    SignalDefinition(
        "shiro", "Apache Shiro", re.compile(r"rememberMe=deleteMe|\bshiro\b", re.I)
    ),
    SignalDefinition(
        "json",
        "JSON request or response",
        re.compile(
            r"content-type[\"']*\s*:\s*application/json|^\s*\[\s*\{|"
            r"^\s*\{\s*\"[^\"\n\\]+\"\s*:",
            re.I | re.M,
        ),
        request=re.compile(
            r"content-type[\"']*\s*:\s*application/json|--json\b|"
            r"(?:-d|--data[\w-]*)\s+[\"'\\]*\{",
            re.I,
        ),
    ),
    SignalDefinition(
        "xml",
        "XML request or response",
        re.compile(
            r"content-type[\"']*\s*:\s*[\w.+-]+/xml|<\?xml |<(?:soapenv|soap|s):Envelope\b",
            re.I,
        ),
        request=re.compile(r"content-type[\"']*\s*:\s*[\w.+-]+/xml", re.I),
    ),
    SignalDefinition(
        "java-serialized",
        "Java serialized data",
        re.compile(r"rO0AB[A-Za-z0-9+/]|aced0005|ObjectInputStream"),
    ),
    SignalDefinition(
        "jwt",
        "JWT",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*"),
    ),
    SignalDefinition(
        "sql-error",
        "Database error",
        re.compile(
            r"You have an error in your SQL syntax|Unclosed quotation mark after the character string|"
            r"ODBC SQL Server Driver|OLE DB Provider for SQL Server|ORA-\d{5}|"
            r"PG::\w*Error|SQLite3?::\w+|unrecognized token:|"
            r"mysqli?_(?:query|fetch)|PDOException",
            re.I,
        ),
    ),
    SignalDefinition(
        "login-form",
        "Login form",
        re.compile(r"type=\\?[\"']?password", re.I),
    ),
    SignalDefinition(
        "upload-form",
        "File upload form",
        re.compile(r"type=\\?[\"']?file", re.I),
    ),
    SignalDefinition(
        "url-param", "Address-like URL parameter", _URL_PARAMETER, request=_URL_PARAMETER
    ),
    SignalDefinition(
        "asp-net",
        "ASP.NET site",
        re.compile(r"X-Powered-By:\s*ASP\.NET|__VIEWSTATE|\.aspx?\b", re.I),
    ),
    SignalDefinition(
        "php",
        "PHP site",
        re.compile(
            r"X-Powered-By:\s*PHP|phpinfo\(|PHP (?:Warning|Notice|Parse error|Fatal error)",
            re.I,
        ),
    ),
    SignalDefinition(
        "python-traceback",
        "Python traceback",
        re.compile(r"Traceback \(most recent call last\)"),
    ),
    SignalDefinition(
        "node",
        "Node.js site",
        re.compile(r"node_modules|Express\b|at .+ \(.+\.js:\d+:\d+\)"),
    ),
    SignalDefinition(
        "wordpress", "WordPress", re.compile(r"/wp-(?:content|includes|admin|json|login)|WordPress", re.I)
    ),
    SignalDefinition(
        "openapi-docs",
        "Swagger / OpenAPI documentation",
        re.compile(r"swagger-ui|/v3/api-docs|openapi\.json|OpenAPI definition", re.I),
    ),
    SignalDefinition(
        "graphql",
        "GraphQL endpoint",
        re.compile(r"__typename|\"errors\"\s*:\s*\[|\"query\"\s*:\s*\"|/graphql\b", re.I),
    ),
)

_SIGNALS_BY_NAME: dict[str, SignalDefinition] = {
    entry.name: entry for entry in SIGNAL_DEFINITIONS
}

_EXTRA_REDACTIONS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)\b(set-cookie|cookie)\s*:\s*[^\r\n]+"),
    re.compile(r"(?i)\bauthorization\s*:\s*[^\r\n]+"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*"),
    re.compile(r"(?i)\b(?:password|passwd|secret|api[_-]?key|token|session|sid|jwt)\s*[:=]\s*[^\s,;&\"']+"),
    re.compile(r"(?i)\b[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s@]+@"),
)


def _redact_evidence(text: str) -> str:
    cleaned = redact_secrets(str(text))
    for pattern in _EXTRA_REDACTIONS:
        cleaned = pattern.sub("[REDACTED]", cleaned)
    return cleaned


def _bounded_text(value: Any, *, label: str, max_bytes: int = MAX_INPUT_BYTES) -> tuple[str, bool]:
    if value is None:
        return "", False
    if not isinstance(value, str):
        raise ValueError(f"{label} must be a string")
    raw = value.encode("utf-8", "replace")
    if len(raw) <= max_bytes:
        return value, False
    truncated = raw[:max_bytes].decode("utf-8", "ignore")
    return truncated, True


def _evidence_snippet(text: str, match: re.Match[str]) -> str:
    start = max(0, match.start() - EVIDENCE_CONTEXT)
    end = min(len(text), match.end() + EVIDENCE_CONTEXT)
    body = re.sub(r"\s+", " ", text[start:end]).strip()
    body = _redact_evidence(body)
    prefix = "..." if start > 0 else ""
    suffix = "..." if end < len(text) else ""
    snippet = f"{prefix}{body}{suffix}"
    if len(snippet) > MAX_EVIDENCE_CHARS:
        snippet = snippet[: MAX_EVIDENCE_CHARS - 3].rstrip() + "..."
    return snippet


def scan_response_signals(
    text: Any,
    *,
    max_hits: int = MAX_SIGNAL_HITS,
) -> list[SignalHit]:
    """Return deterministic signal hits found in *text* (bounded and redacted)."""
    source, _ = _bounded_text(text, label="text")
    limit = max(1, min(int(max_hits), MAX_SIGNAL_HITS))
    hits: list[SignalHit] = []
    for definition in SIGNAL_DEFINITIONS:
        if len(hits) >= limit:
            break
        match = definition.pattern.search(source)
        if match is None:
            continue
        hits.append(
            SignalHit(
                name=definition.name,
                label=definition.label,
                snippet=_evidence_snippet(source, match),
            )
        )
    return hits


def _normalize_trigger_line(line: Any) -> str:
    if not isinstance(line, str):
        raise ValueError("playbook trigger lines must be strings")
    value = line.strip()
    if not value:
        return ""
    if len(value) > MAX_PATTERN_CHARS:
        raise ValueError(f"playbook trigger line exceeds {MAX_PATTERN_CHARS} chars")
    if value.startswith("@"):
        name = value[1:].strip()
        if name not in _SIGNALS_BY_NAME:
            raise ValueError(f"unknown built-in signal: {name!r}")
        return f"@{name}"
    if value.startswith("re:"):
        pattern = value[3:]
        if not pattern:
            raise ValueError("empty re: trigger line")
        try:
            re.compile(pattern, re.I | re.M)
        except re.error as exc:
            raise ValueError(f"invalid re: trigger line: {exc}") from exc
        return value
    return value


def _compile_line(line: str, *, side: str) -> re.Pattern[str] | None:
    if not line:
        return None
    if line.startswith("@"):
        definition = _SIGNALS_BY_NAME[line[1:].strip()]
        if side == "args":
            return definition.request
        return definition.pattern
    if line.startswith("re:"):
        try:
            return re.compile(line[3:], re.I | re.M)
        except re.error:
            return None
    return re.compile(re.escape(line), re.I)


def _match_line(line: str, *, args: str, result: str) -> str | None:
    for side, text in (("result", result), ("args", args)):
        pattern = _compile_line(line, side=side)
        if pattern is None:
            continue
        match = pattern.search(text)
        if match is not None:
            return _evidence_snippet(text, match)
    return None


def _normalize_card(card: Mapping[str, Any], index: int) -> dict[str, Any]:
    if not isinstance(card, Mapping):
        raise ValueError(f"playbook card #{index} must be an object")
    raw_id = str(card.get("id") or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", raw_id):
        raise ValueError(f"invalid playbook id: {raw_id!r}")
    name = str(card.get("name") or raw_id).strip()
    when = str(card.get("when") or "").strip()
    summary = str(card.get("summary") or "").strip()
    text = str(card.get("text") or summary).strip()
    if not summary:
        raise ValueError(f"playbook {raw_id} requires summary")
    if len(text) > MAX_CARD_TEXT_CHARS:
        text = text[:MAX_CARD_TEXT_CHARS]
    tags_raw = card.get("tags") or ()
    if isinstance(tags_raw, str):
        tags_raw = [tags_raw]
    if not isinstance(tags_raw, (list, tuple)):
        raise ValueError(f"playbook {raw_id} tags must be a list")
    tags = tuple(str(item).strip() for item in tags_raw if str(item).strip())[:16]
    skills_raw = card.get("related_skills") or card.get("skills") or ()
    if isinstance(skills_raw, str):
        skills_raw = [skills_raw]
    if not isinstance(skills_raw, (list, tuple)):
        raise ValueError(f"playbook {raw_id} related_skills must be a list")
    related = tuple(str(item).strip() for item in skills_raw if str(item).strip())[:16]
    match = card.get("match") or {}
    if not isinstance(match, Mapping):
        raise ValueError(f"playbook {raw_id} match must be an object")
    all_lines = [_normalize_trigger_line(line) for line in (match.get("all") or ())]
    any_lines = [_normalize_trigger_line(line) for line in (match.get("any") or ())]
    all_lines = [line for line in all_lines if line]
    any_lines = [line for line in any_lines if line]
    if not all_lines and not any_lines:
        raise ValueError(f"playbook {raw_id} must define at least one trigger")
    return {
        "id": raw_id,
        "name": name,
        "when": when,
        "tags": tags,
        "summary": summary,
        "text": text,
        "related_skills": related,
        "match": {"all": all_lines, "any": any_lines},
    }


_BUILTIN_PLAYBOOKS_RAW: tuple[dict[str, Any], ...] = (
    {
        "id": "fastjson-deserialization",
        "name": "Fastjson deserialization review",
        "when": "Java site or JSON API; JSON is accepted or echoed and deserialization has not been ruled out",
        "tags": ("Java", "JSON", "Deserialization", "Fastjson"),
        "match": {"all": ["@java-site"], "any": ["@json", "@fastjson"]},
        "summary": (
            "Fastjson versions with autoType enabled can instantiate attacker-chosen classes. "
            "Fingerprint from parser error text, narrow the version range from documented fixes, "
            "and validate with the least intrusive callback possible."
        ),
        "text": (
            "# Fastjson deserialization review\n"
            "- Scope: only test this on an authorized target; prefer read-only probes.\n"
            "- Fingerprint: send malformed JSON or a benign parser-triggering value and compare "
            "error text for com.alibaba.fastjson or fastjson.\n"
            "- Version: older releases differ in autoType defaults and bypass fixes; record the "
            "observed behaviour instead of guessing.\n"
            "- Minimum proof: a callback to an operator-owned listener is enough to show parsing; "
            "do not execute business-impacting commands.\n"
            "- Evidence: keep the exact request, response error, and callback timestamp."
        ),
        "related_skills": ("exploit-lab",),
    },
    {
        "id": "log4j2-jndi",
        "name": "Log4j2 JNDI review",
        "when": "Java site or Spring-like app where request headers, paths, or parameters may be logged",
        "tags": ("Java", "Log4j", "JNDI"),
        "match": {
            "all": ["@java-site"],
            "any": ["@log4j", "@java-error", "@spring-boot"],
        },
        "summary": (
            "Log4j 2 before 2.15.0 resolves lookups in logged strings. Identify logging sinks "
            "such as headers and parameters, then use an operator-controlled callback as proof."
        ),
        "text": (
            "# Log4j2 JNDI review\n"
            "- Scope: only authorized targets and rate-limited requests.\n"
            "- Sinks: User-Agent, Referer, X-Forwarded-For, path segments, parameters, form and "
            "JSON fields that may be logged.\n"
            "- Minimum proof: an operator-owned callback receiving a DNS/HTTP request confirms "
            "lookup evaluation; there may be no visible page change.\n"
            "- If a WAF blocks a probe, record the block and stop retrying; do not attempt to "
            "evade authorization boundaries.\n"
            "- Evidence: exact request, response, and callback record."
        ),
        "related_skills": ("exploit-lab",),
    },
    {
        "id": "shiro-rememberme",
        "name": "Apache Shiro rememberMe review",
        "when": "rememberMe=deleteMe or Shiro markers appear in responses",
        "tags": ("Java", "Shiro", "Deserialization"),
        "match": {"all": ["@shiro"], "any": []},
        "summary": (
            "Apache Shiro rememberMe cookies encrypt serialized state. Confirm the marker, "
            "distinguish encryption behaviour, and stop at a low-impact proof."
        ),
        "text": (
            "# Apache Shiro rememberMe review\n"
            "- Fingerprint: a request carrying rememberMe state returning rememberMe=deleteMe "
            "indicates Shiro; it does not prove exploitability.\n"
            "- Compare responses to malformed and well-formed values to infer behaviour.\n"
            "- Minimum proof: use a callback-only chain if testing deserialization; never "
            "execute commands as proof.\n"
            "- Deeper gadget work requires operator approval.\n"
            "- Evidence: request/response headers and callback record."
        ),
        "related_skills": ("exploit-lab",),
    },
    {
        "id": "spring-boot-actuator",
        "name": "Spring Boot actuator and error page review",
        "when": "Spring Boot markers or Whitelabel/actuator-like JSON links appear",
        "tags": ("Java", "Spring", "Exposure"),
        "match": {"all": ["@spring-boot"], "any": []},
        "summary": (
            "Spring Boot error pages and actuator endpoints can expose mappings, environment, "
            "or health details. Confirm exposure with read-only requests and minimize data access."
        ),
        "text": (
            "# Spring Boot actuator review\n"
            "- Check only documented, authorized paths; prefer a single read-only request.\n"
            "- Restricted paths may be denied by scope exclusions; do not bypass scope controls.\n"
            "- Record status, redacted keys, and headers; never dump secrets or environment values "
            "into the report beyond proof of exposure.\n"
            "- Escalate to differential authorization checks if endpoints are role-gated."
        ),
        "related_skills": ("high-risk-surfaces", "differential-auth"),
    },
    {
        "id": "sql-error-diagnostics",
        "name": "SQL error diagnostic review",
        "when": "Database error signatures appear in responses",
        "tags": ("Database", "Injection", "Errors"),
        "match": {"all": ["@sql-error"], "any": []},
        "summary": (
            "Verbose SQL errors indicate unsanitized query construction or debug settings. "
            "Confirm with minimal, read-only differential probes and stop before data changes."
        ),
        "text": (
            "# SQL error diagnostic review\n"
            "- Baseline the parameter, then compare a single quoted/boolean toggle without "
            "extracting real data.\n"
            "- Prefer a boolean or timing-free difference; avoid stacked queries and writes.\n"
            "- If a scope exclusion covers the endpoint, stop.\n"
            "- Evidence: baseline and probe responses with secrets redacted."
        ),
        "related_skills": ("response-semantics", "idor-bola"),
    },
    {
        "id": "graphql-surface",
        "name": "GraphQL surface review",
        "when": "GraphQL endpoint or GraphQL response markers appear",
        "tags": ("GraphQL", "API", "Introspection"),
        "match": {"all": ["@graphql"], "any": []},
        "summary": (
            "Map the schema and check authorization on one read-only query per role, using "
            "differential identity semantics before attempting any mutation."
        ),
        "text": (
            "# GraphQL surface review\n"
            "- Start with a read-only query; record whether introspection is enabled.\n"
            "- Test object-level and field-level authorization with owner vs non-owner identities.\n"
            "- Do not run mutations without explicit operator approval; prefer benign no-op "
            "state checks only when authorized.\n"
            "- Evidence: minimized query, response diff, and identity labels."
        ),
        "related_skills": ("graphql", "differential-auth"),
    },
    {
        "id": "jwt-review",
        "name": "JWT handling review",
        "when": "A JWT-shaped bearer value appears in a response, cookie, or request",
        "tags": ("JWT", "Authentication", "Session"),
        "match": {"all": ["@jwt"], "any": []},
        "summary": (
            "Decode header and claims without attacking the secret. Check algorithm handling, "
            "expiry, and authorization differences using controlled test tokens issued to you."
        ),
        "text": (
            "# JWT handling review\n"
            "- Never paste captured real tokens into reports or logs; redact them.\n"
            "- Inspect header alg/kid and claims only after redaction.\n"
            "- Better tests use fresh tokens issued to your own test accounts; check algorithm "
            "confusion, signature verification, and role claim trust.\n"
            "- Keep the number of token variants small and read-only.\n"
            "- Evidence: redacted claim diffs and response statuses."
        ),
        "related_skills": ("auth-oauth", "differential-auth"),
    },
    {
        "id": "upload-surface",
        "name": "File upload surface review",
        "when": "A file upload form or upload endpoint appears",
        "tags": ("Upload", "Files", "Input"),
        "match": {"all": ["@upload-form"], "any": []},
        "summary": (
            "Upload paths need content, filename, storage, and retrieval checks. Use harmless "
            "text markers and verify where files are served before testing risky handlers."
        ),
        "text": (
            "# File upload surface review\n"
            "- Use a harmless uniquely named text marker; do not upload executable payloads "
            "without explicit authorization.\n"
            "- Observe storage URL, content-type, and whether files are served inline.\n"
            "- Check path traversal in filenames only with non-destructive probes limited to "
            "the case workspace.\n"
            "- Pair with stored-rendering marker checks if uploaded content is displayed."
        ),
        "related_skills": ("stored-rendering-markers", "high-risk-surfaces"),
    },
    {
        "id": "openapi-surface",
        "name": "OpenAPI / Swagger surface review",
        "when": "Swagger UI or OpenAPI documents appear",
        "tags": ("API", "OpenAPI", "Mapping"),
        "match": {"all": ["@openapi-docs"], "any": ["@json", "@url-param"]},
        "summary": (
            "Use the published API description to enumerate documented endpoints, then prioritize "
            "authorization boundaries and input-handling differences within scope."
        ),
        "text": (
            "# OpenAPI surface review\n"
            "- Save a redacted copy of documented paths and auth schemes.\n"
            "- Compare documented auth requirements with actual behaviour using test accounts.\n"
            "- Keep probing within active-grant method allowances and excluded paths.\n"
            "- Feed candidate endpoints into targeted differential-auth checks."
        ),
        "related_skills": ("response-semantics", "differential-auth", "idor-bola"),
    },
    {
        "id": "url-parameter-inputs",
        "name": "URL parameter input review",
        "when": "Address-like parameters (url, redirect, path, file, callback) appear",
        "tags": ("Input", "SSRF", "Redirect"),
        "match": {"all": ["@url-param"], "any": []},
        "summary": (
            "Address-like parameters are candidates for SSRF, open redirect, path traversal, or "
            "template inclusion. Test with loopback or operator-owned canary endpoints first."
        ),
        "text": (
            "# URL parameter input review\n"
            "- Identify whether the parameter is fetched server-side, echoed into links, or "
            "used as a local path.\n"
            "- Prefer operator-owned canary hosts and loopback targets; never scan internal "
            "networks outside authorized scope.\n"
            "- For redirects, check parser differentials and exact allowlist behaviour.\n"
            "- Record one minimal request/response pair per accepted variant."
        ),
        "related_skills": ("ssrf", "xss", "oauth-redirect-matrix"),
    },
)


def builtin_playbooks() -> tuple[dict[str, Any], ...]:
    """Return validated copies of the built-in playbook cards."""
    cards: list[dict[str, Any]] = []
    seen: set[str] = set()
    for index, raw in enumerate(_BUILTIN_PLAYBOOKS_RAW):
        card = _normalize_card(raw, index)
        if card["id"] in seen:
            raise ValueError(f"duplicate playbook id: {card['id']}")
        seen.add(card["id"])
        cards.append(card)
    return tuple(cards)


def validate_playbooks(playbooks: Sequence[Mapping[str, Any]]) -> tuple[dict[str, Any], ...]:
    """Validate operator-supplied playbook cards fail-closed."""
    if isinstance(playbooks, (str, bytes)) or not isinstance(playbooks, Sequence):
        raise ValueError("playbooks must be a list of objects")
    if len(playbooks) > MAX_CARDS:
        raise ValueError(f"too many playbooks (max {MAX_CARDS})")
    cards: list[dict[str, Any]] = []
    seen: set[str] = set()
    for index, raw in enumerate(playbooks):
        card = _normalize_card(raw, index)
        if card["id"] in seen:
            raise ValueError(f"duplicate playbook id: {card['id']}")
        seen.add(card["id"])
        cards.append(card)
    return tuple(cards)


def _cues_for(
    cards: Sequence[Mapping[str, Any]],
    *,
    args: str,
    result: str,
    limit: int,
) -> list[PlaybookCue]:
    cues: list[PlaybookCue] = []
    for card in cards:
        if len(cues) >= limit:
            break
        match = card["match"]
        all_lines = match["all"]
        any_lines = match["any"]
        if not all_lines and not any_lines:
            continue
        matched_all: list[str] = []
        evidence = ""
        failed = False
        for line in all_lines:
            found = _match_line(line, args=args, result=result)
            if found is None:
                failed = True
                break
            matched_all.append(line)
            evidence = evidence or found
        if failed:
            continue
        matched_any: list[str] = []
        if any_lines:
            any_evidence = ""
            for line in any_lines:
                found = _match_line(line, args=args, result=result)
                if found is not None:
                    matched_any.append(line)
                    if not any_evidence:
                        any_evidence = found
            if not matched_any:
                continue
            evidence = any_evidence or evidence
        cues.append(
            PlaybookCue(
                playbook_id=str(card["id"]),
                name=str(card["name"]),
                when=str(card["when"]),
                tags=tuple(card["tags"]),
                summary=str(card["summary"]),
                text=str(card["text"]),
                related_skills=tuple(card["related_skills"]),
                matched_all=tuple(matched_all),
                matched_any=tuple(matched_any),
                evidence=evidence,
            )
        )
    return cues


def match_playbook_cues(
    args_text: Any = "",
    result_text: Any = "",
    *,
    playbooks: Sequence[Mapping[str, Any]] | None = None,
    limit: int = MAX_CUES,
) -> list[PlaybookCue]:
    """Return playbook cues whose triggers match the supplied call text."""
    args, _ = _bounded_text(args_text, label="args_text")
    result, _ = _bounded_text(result_text, label="result_text")
    cards = builtin_playbooks() if playbooks is None else validate_playbooks(playbooks)
    cap = max(1, min(int(limit), MAX_CUES))
    return _cues_for(cards, args=args, result=result, limit=cap)


def evaluate_signals(
    text: Any = "",
    *,
    args_text: Any = "",
    result_text: Any = "",
    playbooks: Sequence[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Combined local evaluator used by CLI and the safe typed tool."""
    combined = ""
    truncated = False
    for label, value in (
        ("text", text),
        ("result_text", result_text),
        ("args_text", args_text),
    ):
        part, part_truncated = _bounded_text(value, label=label)
        truncated = truncated or part_truncated
        if part:
            combined = f"{combined}\n{part}" if combined else part
    combined, combined_truncated = _bounded_text(combined, label="combined")
    truncated = truncated or combined_truncated
    hits = scan_response_signals(combined)
    cues = match_playbook_cues(
        args_text, result_text if result_text else text, playbooks=playbooks
    )
    return {
        "ok": True,
        "truncated": truncated,
        "signals": [hit.to_dict() for hit in hits],
        "signal_count": len(hits),
        "cues": [cue.to_dict() for cue in cues],
        "cue_count": len(cues),
        "untrusted_input": True,
    }


__all__ = [
    "MAX_INPUT_BYTES",
    "PlaybookCue",
    "SIGNAL_DEFINITIONS",
    "SignalDefinition",
    "SignalHit",
    "builtin_playbooks",
    "evaluate_signals",
    "match_playbook_cues",
    "scan_response_signals",
    "validate_playbooks",
]
