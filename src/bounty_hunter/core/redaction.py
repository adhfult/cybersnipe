"""Fail-closed deterministic redaction for logs, transcripts, exports, and livestream mode.

The redactor is conservative: it replaces known secret shapes, credentials,
query values, emails, IP addresses, hostnames/domains, and local paths with
stable placeholders. Placeholders are assigned from the original value (never
from a reversible encoding) and reused consistently across calls and streamed
lines. Redaction is idempotent: feeding already-redacted output through the
same (or a fresh default) redactor leaves placeholders untouched.

``Redactor`` works in a balanced mode by default and in a stricter livestream
mode when ``strict=True``. Strict mode additionally redacts every URL path and
query value, all absolute local paths, UUIDs, and high-entropy tokens. Unknown
or malformed URL shapes fail closed by replacing the whole URL.

No exception raised by this module includes raw input, and ``RedactionReport``
contains only category counts, never original values.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Iterator, Mapping, Optional, Sequence

__all__ = [
    "RedactionReport",
    "Redactor",
    "StreamRedactor",
    "redact_for_livestream",
    "redact_json",
    "redact_line",
    "redact_stream",
    "redact_text",
]

_DEFAULT_TOKEN_TEMPLATE = "[REDACTED:{kind}:{n}]"
_DEFAULT_HOST_TEMPLATE = "host-{n}.invalid"

_GENERIC_PLACEHOLDER_RE = re.compile(r"\[REDACTED:[A-Z][A-Z0-9_]*:\d+\]")
_GENERIC_HOST_PLACEHOLDER_RE = re.compile(r"(?i)\bhost-\d+\.invalid\b")

# ---------------------------------------------------------------------------
# Pattern catalogue
# ---------------------------------------------------------------------------

_PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_PRIVATE_KEY_INCOMPLETE_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*"
)
_PRIVATE_KEY_END_RE = re.compile(r"-----END [A-Z0-9 ]*PRIVATE KEY-----")
_PRIVATE_KEY_BEGIN_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("SECRET", re.compile(r"\bsk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{4,}\b")),
    ("SECRET", re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{8,}\b")),
    ("SECRET", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{8,}\b")),
    ("SECRET", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{12,}\b")),
    ("SECRET", re.compile(r"\bglpat-[A-Za-z0-9_-]{12,}\b")),
    ("SECRET", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("SECRET", re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b")),
    ("SECRET", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{8,}\b")),
    ("SECRET", re.compile(r"\b(?:npm_|pypi-)[A-Za-z0-9_-]{12,}\b")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\b")),
)

_BEARER_RE = re.compile(r"(?i)\b(bearer)\s+([A-Za-z0-9._~+/=-]{4,})")
_AUTH_SCHEME_RE = re.compile(
    r"(?i)\b(bearer|basic|digest)\s+([A-Za-z0-9._~+/=-]{4,})"
)
_BARE_SCHEME_RE = re.compile(
    r"(?i)\b[a-z][a-z0-9+.-]{0,20}://(?=$|[\s<>\"'`])"
)

_SENSITIVE_KEY_WORDS = (
    r"proxy[ _-]?authorization",
    r"x[ _-]?auth[ _-]?token",
    r"x[ _-]?api[ _-]?key",
    r"set[ _-]?cookie",
    r"session[ _-]?id",
    r"sessionid",
    r"client[ _-]?secret",
    r"app[ _-]?secret",
    r"secret[ _-]?key",
    r"access[ _-]?key",
    r"private[ _-]?key",
    r"access[ _-]?token",
    r"refresh[ _-]?token",
    r"auth[ _-]?token",
    r"id[ _-]?token",
    r"api[ _-]?key",
    r"apikey",
    r"authorization",
    r"credentials?",
    r"passphrase",
    r"password",
    r"passwd",
    r"pwd",
    r"secret",
    r"signature",
    r"cookie",
    r"bearer",
    r"token",
    r"session",
    r"auth",
    r"sig",
    r"key",
)

_ASSIGNMENT_RE = re.compile(
    r"(?i)(?P<prefix>\b[\"']?(?:"
    + "|".join(_SENSITIVE_KEY_WORDS)
    + r")[\"']?\s*[:=]\s*)"
    r"(?:(?P<q>[\"'])(?P<qval>[^\"']*)(?P=q)|(?P<uval>[^\s,;'\"<>}\)&#]+))"
)

_PROTECTED_MARKER_RE = re.compile(r"\ue000PH\d+\ue001")

_MANGLE_SEP = r"[\s._-]*"


def _leet_extra(char: str) -> str:
    return {
        "a": "4@",
        "b": "8",
        "e": "3",
        "g": "69",
        "i": "1!|",
        "l": "1|",
        "o": "0",
        "s": "5$",
        "t": "7+",
        "z": "2",
    }.get(char, "")


def _mangle_pattern(word: str) -> Optional[str]:
    """Case/leet/separator-tolerant pattern for an operator extra term."""
    core = [c for c in word if not c.isspace() and c not in "._-"]
    if len(core) < 2:
        return None
    parts: list[str] = []
    for char in core:
        lower = char.lower()
        extra = _leet_extra(lower) if lower.isascii() else ""
        if extra:
            parts.append("[" + re.escape(lower) + extra + "]")
        else:
            parts.append(re.escape(lower))
    return _MANGLE_SEP.join(parts)

_URL_RE = re.compile(r"(?i)(?P<url>[a-z][a-z0-9+.-]{0,20}://[^\s<>\"'`]+)")

_EMAIL_RE = re.compile(
    r"(?i)(?<![\w.+-])[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+"
)

_IPV4_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
_IPV6_RE = re.compile(
    r"(?i)(?<![\w:])(?:\[[0-9a-f:.]+\]|(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}"
    r"(?:%[A-Za-z0-9_.-]+)?)(?![\w:])"
)

_DOMAIN_TLDS = tuple(
    sorted(
        {
            "com", "net", "org", "edu", "gov", "mil", "int", "io", "ai", "app",
            "dev", "co", "biz", "info", "me", "tv", "xyz", "online", "site",
            "tech", "cloud", "health", "finance", "bank", "security", "systems",
            "services", "solutions", "email", "digital", "agency", "media",
            "news", "blog", "shop", "store", "pro", "plus", "live", "life",
            "world", "today", "global", "group", "team", "work", "works",
            "zone", "network", "host", "web", "website", "space", "fun", "icu",
            "top", "vip", "club", "art", "design", "software", "computer",
            "codes", "tools", "bot", "uk", "de", "fr", "jp", "cn", "ru", "br",
            "ca", "au", "in", "eu", "nl", "se", "no", "es", "it", "ch", "at",
            "be", "dk", "fi", "pl", "cz", "gr", "pt", "ie", "nz", "za", "mx",
            "ar", "cl", "kr", "tw", "hk", "sg", "my", "th", "vn", "ph", "id",
            "tr", "il", "ae", "sa", "pk", "bd", "ng", "ke", "eg", "ma", "ua",
            "ro", "hu", "sk", "si", "hr", "bg", "lt", "lv", "ee", "is", "lu",
            "mt", "cy", "us", "cc", "la", "ly", "to", "fm", "am", "az", "by",
            "kz", "uz", "ge", "local", "internal", "corp", "lan", "home",
            "test", "example", "invalid",
        },
        key=len,
        reverse=True,
    )
)

_FILE_EXTENSIONS = frozenset(
    """
    py pyc json jsonl md txt yaml yml toml cfg conf ini log sh bash zsh js jsx
    ts tsx css scss html htm xml csv tsv db sqlite sql lock key pem crt cer pub
    zip tar gz tgz bz2 xz pdf png jpg jpeg gif svg webp ico woff woff2 ttf eot
    wasm exe dll so dylib bin out tmp bak ipynb rs go java class jar c h cpp cc
    hpp cs rb php swift kt scala pl lua r m mm env example sample dist egg whl
    """.split()
)

_DOMAIN_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_@.-])"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"(?:" + "|".join(re.escape(t) for t in _DOMAIN_TLDS) + r")"
    r"(?![A-Za-z0-9_-])"
)

_UNIX_HOME_PATH_RE = re.compile(
    r"(?i)(?<![\w:/])/(?:home|Users|root)(?:/[^\s\"'<>|,;:(){}\[\]]*)?"
)
_TILDE_PATH_RE = re.compile(r"(?<![\w/])~/(?:[^\s\"'<>|,;:(){}\[\]]*)")
_WINDOWS_USER_PATH_RE = re.compile(
    r"(?i)(?<![\w])[A-Za-z]:[\\/]+(?:Users|Documents and Settings)[\\/]+[^\s\"'<>|,;]+"
)
_STRICT_UNIX_PATH_RE = re.compile(
    r"(?<![\w:/])/(?:[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*)"
)
_STRICT_WINDOWS_PATH_RE = re.compile(
    r"(?i)(?<![\w])[A-Za-z]:[\\/][^\s\"'<>|,;]+"
)
_UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_HIGH_ENTROPY_RE = re.compile(
    r"(?<![A-Za-z0-9_+/=-])[A-Za-z0-9+/=_-]{32,}(?![A-Za-z0-9_+/=-])"
)

_SENSITIVE_PARAM_EXACT = frozenset(
    {
        "token", "secret", "password", "passwd", "pwd", "key", "apikey",
        "accesskey", "secretkey", "privatekey", "signature", "sig", "auth",
        "authorization", "session", "sessionid", "cookie", "credential",
        "credentials", "bearer",
    }
)
_SENSITIVE_PARAM_PARTS = frozenset(
    {
        "token", "secret", "password", "passwd", "pwd", "key", "keys", "sig",
        "signature", "auth", "session", "cookie", "credential", "credentials",
        "apikey", "bearer",
    }
)


def _is_sensitive_param(name: str) -> bool:
    norm = re.sub(r"[^a-z0-9]+", "_", str(name or "").lower()).strip("_")
    if not norm:
        return False
    if norm.replace("_", "") in _SENSITIVE_PARAM_EXACT:
        return True
    if norm in _SENSITIVE_PARAM_EXACT:
        return True
    parts = [p for p in norm.split("_") if p]
    if any(part in _SENSITIVE_PARAM_PARTS for part in parts):
        return True
    compact = norm.replace("_", "")
    return any(
        needle in compact
        for needle in (
            "apikey", "accesskey", "secretkey", "privatekey", "clientsecret",
            "sessionid", "authtoken", "accesstoken", "refreshtoken",
        )
    )


def _template_to_regex(template: str, *, ignore_case: bool = False) -> re.Pattern[str]:
    escaped = re.escape(template)
    escaped = escaped.replace(re.escape("{n}"), r"\d+")
    escaped = escaped.replace(re.escape("{kind}"), r"[A-Z][A-Z0-9_]*")
    flags = re.I if ignore_case else 0
    return re.compile("(?:" + escaped + ")", flags)


@dataclass(frozen=True)
class RedactionReport:
    """Counts of replacements made; never contains original values."""

    counts: Mapping[str, int] = field(default_factory=dict)
    total_redactions: int = 0

    @property
    def total(self) -> int:
        return self.total_redactions

    def __getitem__(self, category: str) -> int:
        value = self.counts.get(category)
        if value is None:
            value = self.counts.get(str(category).upper(), 0)
        return int(value)

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_redactions": int(self.total_redactions),
            "counts": {str(k): int(v) for k, v in sorted(self.counts.items())},
        }


class Redactor:
    """Deterministic, fail-closed, stateful placeholder redactor.

    ``extra_terms`` may be a single string or an iterable of program names,
    handles, workspace/home paths, case IDs, or other custom terms. Matching is
    case-insensitive unless ``case_sensitive_terms=True``. Same original value
    always maps to the same placeholder within this instance, across calls and
    streamed lines. ``strict=True`` enables livestream fail-closed behavior.
    """

    def __init__(
        self,
        extra_terms: Iterable[str] | str = (),
        *,
        strict: bool = False,
        redact_hosts: bool = True,
        redact_ips: bool = True,
        redact_emails: bool = True,
        redact_paths: bool = True,
        redact_assignments: bool = True,
        redact_url_query: bool = True,
        redact_urls: bool = True,
        redact_extra_terms: bool = True,
        redact_url_paths: Optional[bool] = None,
        redact_all_url_query: Optional[bool] = None,
        redact_uuids: Optional[bool] = None,
        redact_high_entropy: Optional[bool] = None,
        redact_absolute_paths: Optional[bool] = None,
        host_template: str = _DEFAULT_HOST_TEMPLATE,
        token_template: str = _DEFAULT_TOKEN_TEMPLATE,
        case_sensitive_terms: bool = False,
        managed_secrets: Iterable[str] | str = (),
        mangle_extra_terms: bool = False,
    ) -> None:
        self.strict = bool(strict)
        self.redact_hosts = bool(redact_hosts)
        self.redact_ips = bool(redact_ips)
        self.redact_emails = bool(redact_emails)
        self.redact_paths = bool(redact_paths)
        self.redact_assignments = bool(redact_assignments)
        self.redact_url_query = bool(redact_url_query)
        self.redact_urls = bool(redact_urls)
        self.redact_extra_terms = bool(redact_extra_terms)
        self.redact_url_paths = (
            self.strict if redact_url_paths is None else bool(redact_url_paths)
        )
        self.redact_all_url_query = (
            self.strict if redact_all_url_query is None else bool(redact_all_url_query)
        )
        self.redact_uuids = (
            self.strict if redact_uuids is None else bool(redact_uuids)
        )
        self.redact_high_entropy = (
            self.strict if redact_high_entropy is None else bool(redact_high_entropy)
        )
        self.redact_absolute_paths = (
            self.strict if redact_absolute_paths is None else bool(redact_absolute_paths)
        )
        self.host_template = str(host_template)
        self.token_template = str(token_template)
        self.case_sensitive_terms = bool(case_sensitive_terms)
        self.mangle_extra_terms = bool(mangle_extra_terms)
        # Validate templates early without echoing any user input.
        try:
            self._host_placeholder_re = _template_to_regex(
                self.host_template, ignore_case=True
            )
            self._token_placeholder_re = _template_to_regex(self.token_template)
            self.host_template.format(n=1, kind="HOST")
            self.token_template.format(n=1, kind="SECRET")
        except Exception as exc:
            raise ValueError("invalid redaction placeholder template") from exc

        self._terms: list[tuple[str, str]] = []
        self._term_keys: set[str] = set()
        self._terms_regex: Optional[re.Pattern[str]] = None
        if redact_extra_terms:
            self._add_terms(extra_terms, source="extra_terms", ignore_blank=True)
            self._compile_terms_regex()

        self._managed_terms: list[str] = []
        self._managed_keys: set[str] = set()
        self._managed_regex: Optional[re.Pattern[str]] = None
        if managed_secrets:
            self._add_managed_secrets(managed_secrets, strict_validation=False)
            self._compile_managed_regex()

        self._maps: dict[tuple[str, str], str] = {}
        self._counters: dict[str, int] = {}
        self._counts: dict[str, int] = {}
        self._issued_placeholders: set[str] = set()

    # -- term/secret registration ------------------------------------------------

    def _add_terms(
        self,
        extra_terms: Iterable[str] | str,
        *,
        source: str = "extra_terms",
        ignore_blank: bool = True,
    ) -> int:
        raw_terms = (
            [extra_terms]
            if isinstance(extra_terms, (str, os.PathLike))
            else extra_terms
        )
        try:
            iterator = list(raw_terms)
        except TypeError:
            raise TypeError(f"{source} must be a string or iterable of strings") from None
        added = 0
        for raw in iterator:
            if raw is None:
                continue
            if not isinstance(raw, (str, os.PathLike)):
                raise TypeError(f"{source} must contain only strings")
            term = os.fspath(raw) if isinstance(raw, os.PathLike) else raw
            term = term.strip()
            if not term:
                continue
            key = term if self.case_sensitive_terms else term.casefold()
            if key in self._term_keys:
                continue
            self._term_keys.add(key)
            self._terms.append((term, key))
            added += 1
        if added:
            # Longest first avoids a short term masking a longer overlapping term.
            self._terms.sort(key=lambda item: len(item[0]), reverse=True)
            self._compile_terms_regex()
        return added

    def _compile_terms_regex(self) -> None:
        if not self._terms:
            self._terms_regex = None
            return
        parts = [re.escape(term) for term, _ in self._terms]
        if self.mangle_extra_terms and not self.case_sensitive_terms:
            mangled: list[str] = []
            for term, _ in self._terms:
                pattern = _mangle_pattern(term)
                if pattern:
                    mangled.append(pattern)
            mangled.sort(key=len, reverse=True)
            parts.extend(mangled)
        flags = 0 if self.case_sensitive_terms else re.I
        try:
            self._terms_regex = re.compile("|".join(parts), flags)
        except re.error:
            # Fail closed to exact literal matching if an exotic term cannot compile.
            self._terms_regex = re.compile(
                "|".join(re.escape(term) for term, _ in self._terms), flags
            )

    def _add_managed_secrets(
        self, secrets: Iterable[str] | str, *, strict_validation: bool
    ) -> int:
        raw_secrets = (
            [secrets] if isinstance(secrets, (str, os.PathLike)) else secrets
        )
        try:
            iterator = list(raw_secrets)
        except TypeError:
            raise TypeError(
                "managed_secrets must be a string or iterable of strings"
            ) from None
        added = 0
        for raw in iterator:
            if raw is None:
                continue
            if not isinstance(raw, (str, os.PathLike)):
                raise TypeError("managed secrets must contain only strings")
            value = os.fspath(raw) if isinstance(raw, os.PathLike) else raw
            if not value or not value.strip():
                if strict_validation:
                    raise ValueError("managed secret must be non-empty")
                continue
            key = value.casefold()
            if key in self._managed_keys:
                continue
            self._managed_keys.add(key)
            self._managed_terms.append(value)
            added += 1
        if added:
            self._compile_managed_regex()
        return added

    def _compile_managed_regex(self) -> None:
        if not self._managed_terms:
            self._managed_regex = None
            return
        ordered = sorted(self._managed_terms, key=len, reverse=True)
        self._managed_regex = re.compile(
            "|".join(re.escape(item) for item in ordered), re.I
        )

    def add_extra_terms(self, terms: Iterable[str] | str) -> int:
        """Register additional custom terms (case/leet/separator tolerant)."""
        return self._add_terms(terms, source="extra_terms")

    def add_extra_term(self, term: str | os.PathLike[str]) -> bool:
        if not isinstance(term, (str, os.PathLike)):
            raise TypeError("extra term must be a string")
        value = os.fspath(term) if isinstance(term, os.PathLike) else term
        if not value or not value.strip():
            raise ValueError("extra term must be non-empty")
        return self._add_terms([value]) > 0

    def register_secret(self, value: str | os.PathLike[str]) -> bool:
        """Register one managed secret; always masked, even when inactive."""
        if not isinstance(value, (str, os.PathLike)):
            raise TypeError("managed secret must be a string")
        raw = os.fspath(value) if isinstance(value, os.PathLike) else value
        if not raw or not raw.strip():
            raise ValueError("managed secret must be non-empty")
        return self._add_managed_secrets([raw], strict_validation=True) > 0

    def register_secrets(
        self, secrets: Iterable[str] | str
    ) -> int:
        """Register managed secrets (bulk); returns count of newly added values."""
        return self._add_managed_secrets(secrets, strict_validation=True)

    def mask_managed_secrets(self, text: str) -> str:
        """Mask only registered managed secrets (independent of strict mode)."""
        if not isinstance(text, str):
            raise TypeError("redaction input must be a string")
        if self._managed_regex is None:
            return text
        try:
            token, restore = self._protect_placeholders(text)

            def repl(match: re.Match[str]) -> str:
                value = match.group(0)
                if self._is_placeholder(value):
                    return value
                return self._token("SECRET", value)

            return restore(self._managed_regex.sub(repl, token))
        except Exception:
            try:
                return self._token("TEXT", text)
            except Exception:
                return "[REDACTED]"

    # -- placeholder bookkeeping -------------------------------------------------

    @staticmethod
    def _mapping_key(kind: str, value: str) -> tuple[str, str]:
        digest = hashlib.sha256(
            (str(kind) + "\x00" + str(value)).encode("utf-8")
        ).hexdigest()
        return (str(kind), digest)

    def _token(self, kind: str, value: str) -> str:
        # Store only a digest key internally so the placeholder map can never
        # be used to recover an original value.
        key = self._mapping_key(kind, value)
        token = self._maps.get(key)
        if token is None:
            number = self._counters.get(kind, 0) + 1
            self._counters[kind] = number
            try:
                if kind == "HOST":
                    token = self.host_template.format(n=number, kind=kind)
                else:
                    token = self.token_template.format(n=number, kind=kind)
            except Exception as exc:
                raise ValueError("invalid redaction placeholder template") from exc
            self._maps[key] = token
            self._issued_placeholders.add(token)
        self._counts[kind] = self._counts.get(kind, 0) + 1
        return token

    def _is_placeholder(self, text: Any) -> bool:
        if not isinstance(text, str):
            return False
        stripped = text.strip()
        if not stripped:
            return False
        if stripped in self._issued_placeholders:
            return True
        if _PROTECTED_MARKER_RE.fullmatch(stripped):
            return True
        if _GENERIC_PLACEHOLDER_RE.fullmatch(stripped):
            return True
        if _GENERIC_HOST_PLACEHOLDER_RE.fullmatch(stripped):
            return True
        if self._token_placeholder_re.fullmatch(stripped):
            return True
        if self._host_placeholder_re.fullmatch(stripped):
            return True
        return False

    def _is_path_placeholder(self, path: str) -> bool:
        candidate = path[1:] if path.startswith("/") else path
        return self._is_placeholder(candidate) or self._is_placeholder(path)

    def _redact_host_value(self, host: str) -> str:
        host = host.strip()
        if not host or self._is_placeholder(host):
            return host
        candidate = host[1:-1] if host.startswith("[") and host.endswith("]") else host
        if self.redact_ips:
            try:
                ipaddress.ip_address(candidate.split("%", 1)[0])
            except ValueError:
                pass
            else:
                return self._token("IP", candidate.lower())
        if self.redact_hosts:
            return self._token("HOST", host.lower())
        return host

    def _path_token(self, path: str) -> str:
        token = self._token("PATH", path)
        return ("/" + token) if path.startswith("/") else token

    def _count(self, kind: str) -> None:
        self._counts[kind] = self._counts.get(kind, 0) + 1

    def report(self) -> RedactionReport:
        return RedactionReport(
            counts=dict(self._counts), total_redactions=sum(self._counts.values())
        )

    def _delta_report(self, before: Mapping[str, int]) -> RedactionReport:
        counts = {
            kind: self._counts.get(kind, 0) - int(before.get(kind, 0))
            for kind in set(self._counts) | set(before)
        }
        counts = {k: v for k, v in counts.items() if v > 0}
        return RedactionReport(
            counts=counts, total_redactions=sum(counts.values())
        )

    def reset(self) -> None:
        """Forget placeholder mappings and counters (new deterministic stream)."""
        self._maps.clear()
        self._counters.clear()
        self._counts.clear()
        self._issued_placeholders.clear()

    # -- individual redaction phases --------------------------------------------

    def _protect_placeholders(self, text: str):
        protected: list[str] = []

        def protect(match: re.Match[str]) -> str:
            token = match.group(0)
            marker = f"\ue000PH{len(protected)}\ue001"
            protected.append(token)
            return marker

        token = text
        for pattern in (
            _GENERIC_PLACEHOLDER_RE,
            _GENERIC_HOST_PLACEHOLDER_RE,
            self._token_placeholder_re,
            self._host_placeholder_re,
        ):
            token = pattern.sub(protect, token)
        if self._issued_placeholders:
            issued_re = re.compile(
                "|".join(
                    re.escape(p)
                    for p in sorted(self._issued_placeholders, key=len, reverse=True)
                )
            )
            token = issued_re.sub(protect, token)

        def restore(value: str) -> str:
            for index, original in enumerate(protected):
                value = value.replace(f"\ue000PH{index}\ue001", original)
            return value

        return token, restore

    def _redact_terms(self, text: str) -> str:
        if not self._terms:
            return text
        token, restore = self._protect_placeholders(text)
        regex = self._terms_regex
        if regex is None:
            flags = 0 if self.case_sensitive_terms else re.I
            alternation = "|".join(re.escape(term) for term, _ in self._terms)
            regex = re.compile(alternation, flags)

        def replace_term(match: re.Match[str]) -> str:
            matched = match.group(0)
            key = matched if self.case_sensitive_terms else matched.casefold()
            return self._token("TERM", key)

        token = regex.sub(replace_term, token)
        return restore(token)

    def _sub_token(self, pattern: re.Pattern[str], kind: str, text: str) -> str:
        def repl(match: re.Match[str]) -> str:
            value = match.group(0)
            if self._is_placeholder(value):
                return value
            return self._token(kind, value)

        return pattern.sub(repl, text)

    def _redact_url_match(self, match: re.Match[str]) -> str:
        raw = match.group("url")
        trimmed = raw.rstrip(".,;:!?")
        suffix = raw[len(trimmed):]
        # Drop an unmatched trailing closing parenthesis from prose.
        if trimmed.endswith(")") and trimmed.count("(") < trimmed.count(")"):
            trimmed = trimmed[:-1]
            suffix = ")" + suffix
        url = trimmed
        scheme, sep, rest = url.partition("://")
        if not sep:
            return self._token("URL", url)
        split_at = len(rest)
        for marker in ("/", "?", "#"):
            idx = rest.find(marker)
            if idx != -1 and idx < split_at:
                split_at = idx
        authority = rest[:split_at]
        tail = rest[split_at:]

        before_fragment, hash_sep, fragment = tail.partition("#")
        if "?" in before_fragment:
            path, q_sep, query = before_fragment.partition("?")
        else:
            path, q_sep, query = before_fragment, "", ""

        if not authority and not path and not query and not fragment:
            return self._token("URL", url) + suffix
        if not authority and self.strict:
            return self._token("URL", url) + suffix

        userinfo_out: Optional[str] = None
        hostport = authority
        if "@" in authority:
            userinfo, hostport = authority.rsplit("@", 1)
            if not userinfo:
                userinfo_out = self._token("CREDS", "@")
            elif self._is_placeholder(userinfo):
                userinfo_out = userinfo
            else:
                userinfo_out = self._token("CREDS", userinfo)

        host_out = hostport
        if hostport:
            if self._is_placeholder(hostport):
                host_out = hostport
            elif hostport.startswith("[") and "]" not in hostport:
                return self._token("URL", url) + suffix
            elif hostport.startswith("[") and "]" in hostport:
                inside, sep_after, after = hostport[1:].partition("]")
                if not sep_after:
                    host_out = self._token("URL", hostport)
                elif (
                    self._is_placeholder(inside)
                    or self._is_placeholder(f"[{inside}]")
                ):
                    host_out = hostport
                else:
                    host_out = self._redact_host_value(inside) + after
            else:
                host, port = hostport, ""
                if ":" in hostport:
                    maybe_host, maybe_port = hostport.rsplit(":", 1)
                    if maybe_port.isdigit():
                        host, port = maybe_host, ":" + maybe_port
                if self._is_placeholder(host):
                    host_out = host + port
                elif host:
                    host_out = self._redact_host_value(host) + port
                else:
                    host_out = self._token("URL", hostport)

        if path:
            local_sensitive_path = bool(
                self.redact_paths
                and (
                    _UNIX_HOME_PATH_RE.fullmatch(path)
                    or _TILDE_PATH_RE.fullmatch(path)
                    or _WINDOWS_USER_PATH_RE.fullmatch(path)
                    or _STRICT_WINDOWS_PATH_RE.fullmatch(path)
                )
            )
            if self._is_path_placeholder(path):
                path_out = path
            elif (self.redact_url_paths or local_sensitive_path) and path not in ("/", ""):
                path_out = self._path_token(path)
            else:
                path_out = path
        else:
            path_out = ""

        if q_sep:
            if not query:
                query_out = ""
            else:
                parts: list[str] = []
                for part in query.split("&"):
                    if "=" not in part:
                        parts.append(part)
                        continue
                    key, value = part.split("=", 1)
                    if (
                        value
                        and (self.redact_all_url_query or _is_sensitive_param(key))
                        and not self._is_placeholder(value)
                    ):
                        if self.redact_url_query:
                            value = self._token("SECRET", value)
                    parts.append(key + "=" + value)
                query_out = "&".join(parts)
        else:
            query_out = ""

        fragment_out = ""
        if hash_sep:
            if self.redact_url_paths and fragment and not self._is_placeholder(fragment):
                fragment_out = self._token("FRAGMENT", fragment)
            else:
                fragment_out = fragment

        rebuilt = f"{scheme}://"
        if userinfo_out is not None:
            rebuilt += userinfo_out + "@"
        rebuilt += host_out
        rebuilt += path_out
        if q_sep:
            rebuilt += "?" + query_out
        if hash_sep:
            rebuilt += "#" + fragment_out
        return rebuilt + suffix

    def _redact_assignments(self, text: str) -> str:
        shielded, restore = self._protect_placeholders(text)

        def repl(match: re.Match[str]) -> str:
            prefix = match.group("prefix")
            quote = match.group("q")
            value = match.group("qval") if quote else match.group("uval")
            if not value or self._is_placeholder(value):
                return match.group(0)
            token = self._token("SECRET", value)
            if quote:
                return f"{prefix}{quote}{token}{quote}"
            return f"{prefix}{token}"

        return restore(_ASSIGNMENT_RE.sub(repl, shielded))

    def _redact_ipv4(self, text: str) -> str:
        def repl(match: re.Match[str]) -> str:
            value = match.group(0)
            try:
                ipaddress.IPv4Address(value)
            except ValueError:
                return value
            return self._token("IP", value)

        return _IPV4_RE.sub(repl, text)

    def _redact_ipv6(self, text: str) -> str:
        def repl(match: re.Match[str]) -> str:
            value = match.group(0)
            candidate = value[1:-1] if value.startswith("[") and value.endswith("]") else value
            candidate = candidate.split("%", 1)[0]
            try:
                ipaddress.IPv6Address(candidate)
            except ValueError:
                return value
            return self._token("IP", value.strip("[]").lower())

        return _IPV6_RE.sub(repl, text)

    def _redact_domains(self, text: str) -> str:
        def repl(match: re.Match[str]) -> str:
            value = match.group(0)
            if self._is_placeholder(value):
                return value
            lower = value.lower()
            suffix = lower.rsplit(".", 1)[-1]
            if suffix in _FILE_EXTENSIONS:
                return value
            if not self.redact_hosts:
                return value
            return self._token("HOST", lower)

        return _DOMAIN_RE.sub(repl, text)

    def _redact_paths(self, text: str) -> str:
        def repl(match: re.Match[str]) -> str:
            value = match.group(0)
            if self._is_placeholder(value):
                return value
            return self._token("PATH", value)

        text = _WINDOWS_USER_PATH_RE.sub(repl, text)
        text = _UNIX_HOME_PATH_RE.sub(repl, text)
        text = _TILDE_PATH_RE.sub(repl, text)
        if self.redact_absolute_paths:
            text = _STRICT_WINDOWS_PATH_RE.sub(repl, text)
            text = _STRICT_UNIX_PATH_RE.sub(repl, text)
        return text

    def _redact_high_entropy(self, text: str) -> str:
        def repl(match: re.Match[str]) -> str:
            value = match.group(0)
            if self._is_placeholder(value):
                return value
            if not (any(c.isalpha() for c in value) and any(c.isdigit() for c in value)):
                return value
            return self._token("SECRET", value)

        return _HIGH_ENTROPY_RE.sub(repl, text)

    def _redact_text_inner(self, text: str) -> str:
        if not text:
            return ""
        result = (
            self.mask_managed_secrets(text)
            if self._managed_regex is not None
            else text
        )
        result = self._redact_terms(result) if self.redact_extra_terms else result

        def private_key_repl(match: re.Match[str]) -> str:
            value = match.group(0)
            if self._is_placeholder(value):
                return value
            return self._token("PRIVATE_KEY", value)

        result = _PRIVATE_KEY_BLOCK_RE.sub(private_key_repl, result)
        result = _PRIVATE_KEY_INCOMPLETE_RE.sub(private_key_repl, result)
        result = _PRIVATE_KEY_END_RE.sub(private_key_repl, result)

        if self.redact_urls:
            result = _URL_RE.sub(self._redact_url_match, result)
        if self.strict:
            result = _BARE_SCHEME_RE.sub(
                lambda m: m.group(0)
                if self._is_placeholder(m.group(0))
                else self._token("URL", m.group(0)),
                result,
            )

        for kind, pattern in _SECRET_PATTERNS:
            result = self._sub_token(pattern, kind, result)

        def bearer_repl(match: re.Match[str]) -> str:
            token = match.group(2)
            if self._is_placeholder(token):
                return match.group(0)
            return f"{match.group(1)} {self._token('SECRET', token)}"

        result = _BEARER_RE.sub(bearer_repl, result)

        def auth_scheme_repl(match: re.Match[str]) -> str:
            token = match.group(2)
            if self._is_placeholder(token):
                return match.group(0)
            return f"{match.group(1)} {self._token('SECRET', token)}"

        result = _AUTH_SCHEME_RE.sub(auth_scheme_repl, result)

        if self.redact_assignments:
            result = self._redact_assignments(result)
        if self.redact_emails:
            result = _EMAIL_RE.sub(
                lambda m: m.group(0)
                if self._is_placeholder(m.group(0))
                else self._token("EMAIL", m.group(0).casefold()),
                result,
            )
        if self.redact_ips:
            result = self._redact_ipv4(result)
            result = self._redact_ipv6(result)
        result = self._redact_domains(result)
        if self.redact_paths:
            result = self._redact_paths(result)
        if self.redact_uuids:
            result = _UUID_RE.sub(
                lambda m: m.group(0)
                if self._is_placeholder(m.group(0))
                else self._token("ID", m.group(0).lower()),
                result,
            )
        if self.redact_high_entropy:
            result = self._redact_high_entropy(result)
        return result

    # -- public API --------------------------------------------------------------

    def redact_text(self, text: str) -> str:
        """Redact a string fail-closed; never include raw input in errors."""
        if not isinstance(text, str):
            raise TypeError("redaction input must be a string")
        try:
            return self._redact_text_inner(text)
        except Exception:
            # Fail closed: never echo input or leak partially processed data.
            try:
                return self._token("TEXT", text)
            except Exception:
                return "[REDACTED]"

    redact = redact_text

    def redact_text_with_report(self, text: str) -> tuple[str, RedactionReport]:
        before = dict(self._counts)
        redacted = self.redact_text(text)
        return redacted, self._delta_report(before)

    def redact_line(self, line: str) -> str:
        if not isinstance(line, str):
            raise TypeError("redaction input must be a string")
        return self.redact_text(line)

    def redact_json(self, value: Any, *, _depth: int = 0) -> Any:
        """Recursively redact JSON-like values (mapping keys and values)."""
        if _depth > 100:
            raise ValueError("redaction input is too deeply nested")
        if isinstance(value, str):
            return self.redact_text(value)
        if value is None or isinstance(value, (bool, int, float)):
            return value
        if isinstance(value, Mapping):
            result: dict[Any, Any] = {}
            for key, item in value.items():
                if isinstance(key, str):
                    safe_key = self.redact_text(key)
                else:
                    safe_key = self.redact_text(str(key))
                result[safe_key] = self.redact_json(item, _depth=_depth + 1)
            return result
        if isinstance(value, (list, tuple)):
            return [self.redact_json(item, _depth=_depth + 1) for item in value]
        if isinstance(value, (set, frozenset)):
            return [self.redact_json(item, _depth=_depth + 1) for item in value]
        try:
            return self.redact_text(str(value))
        except Exception:
            return "[REDACTED]"

    def stream(self, lines: Iterable[str] | str) -> Iterator[str]:
        if isinstance(lines, str):
            lines = lines.splitlines(keepends=True)
        for item in lines:
            if not isinstance(item, str):
                raise TypeError("redaction input must be a string")
            yield self.redact_text(item)


class StreamRedactor:
    """Line-safe streaming wrapper sharing one :class:`Redactor` mapping.

    ``feed`` buffers until a newline so a secret split across arbitrary chunks
    on the same line is still redacted as one token. Private-key blocks that
    span lines are tracked until their END marker. Placeholders remain
    consistent across all fed lines.
    """

    def __init__(
        self,
        redactor: Optional[Redactor] = None,
        *,
        extra_terms: Iterable[str] | str = (),
        strict: bool = False,
        max_buffer: int = 256 * 1024,
        **kwargs: Any,
    ) -> None:
        if redactor is not None:
            self.redactor = redactor
        else:
            self.redactor = Redactor(
                extra_terms=extra_terms, strict=strict, **kwargs
            )
        self.max_buffer = max(1024, int(max_buffer))
        self._buffer = ""
        self._in_private_key = False
        self._private_key_token = ""
        self._private_key_counter = 0

    def report(self) -> RedactionReport:
        return self.redactor.report()

    def reset(self) -> None:
        self.redactor.reset()
        self._buffer = ""
        self._in_private_key = False
        self._private_key_token = ""
        self._private_key_counter = 0

    def redact_line(self, line: str) -> str:
        if not isinstance(line, str):
            raise TypeError("redaction input must be a string")
        body = line.rstrip("\r\n")
        ending = line[len(body):]
        if self._in_private_key:
            if _PRIVATE_KEY_END_RE.search(body):
                self._in_private_key = False
                self._private_key_token = ""
            return (self._private_key_token or "[REDACTED]") + ending
        if _PRIVATE_KEY_BEGIN_RE.search(body) and not _PRIVATE_KEY_END_RE.search(body):
            self._private_key_counter += 1
            self._private_key_token = self.redactor._token(
                "PRIVATE_KEY", f"stream-key-{self._private_key_counter}"
            )
            self._in_private_key = True
            return self._private_key_token + ending
        return self.redactor.redact_text(line)

    def feed(self, chunk: str) -> str:
        if not isinstance(chunk, str):
            raise TypeError("redaction input must be a string")
        self._buffer += chunk
        output: list[str] = []
        while "\n" in self._buffer:
            line, self._buffer = self._buffer.split("\n", 1)
            output.append(self.redact_line(line + "\n"))
        if len(self._buffer) > self.max_buffer:
            # Fail closed if a single line exceeds the bound: never emit raw bytes.
            try:
                token = self.redactor._token("TEXT", self._buffer)
            except Exception:
                token = "[REDACTED]"
            output.append(token)
            self._buffer = ""
        return "".join(output)

    def flush(self) -> str:
        if not self._buffer:
            return ""
        tail, self._buffer = self._buffer, ""
        if self._in_private_key:
            self._in_private_key = False
            token = self._private_key_token or "[REDACTED]"
            self._private_key_token = ""
            return token
        return self.redactor.redact_text(tail)

    def redact(self, chunk: str) -> str:
        """Alias for :meth:`feed` for streaming integrations."""
        return self.feed(chunk)

    def stream(self, chunks: Iterable[str]) -> Iterator[str]:
        for chunk in chunks:
            piece = self.feed(chunk)
            if piece:
                yield piece
        tail = self.flush()
        if tail:
            yield tail


def redact_text(
    text: str,
    extra_terms: Iterable[str] | str = (),
    *,
    strict: bool = False,
    **kwargs: Any,
) -> str:
    """Convenience single-call redaction. Use a Redactor for stable streams."""
    return Redactor(extra_terms=extra_terms, strict=strict, **kwargs).redact_text(text)


def redact_line(
    line: str,
    extra_terms: Iterable[str] | str = (),
    *,
    strict: bool = False,
    **kwargs: Any,
) -> str:
    return Redactor(extra_terms=extra_terms, strict=strict, **kwargs).redact_line(line)


def redact_json(
    value: Any,
    extra_terms: Iterable[str] | str = (),
    *,
    strict: bool = False,
    **kwargs: Any,
) -> Any:
    return Redactor(extra_terms=extra_terms, strict=strict, **kwargs).redact_json(value)


def redact_for_livestream(
    text: str,
    extra_terms: Iterable[str] | str = (),
    **kwargs: Any,
) -> str:
    """Strict livestream-mode convenience redaction (always fail-closed)."""
    kwargs["strict"] = True
    return Redactor(extra_terms=extra_terms, **kwargs).redact_text(text)


def redact_stream(
    chunks: Iterable[str],
    *,
    extra_terms: Iterable[str] | str = (),
    strict: bool = False,
    **kwargs: Any,
) -> Iterator[str]:
    stream_redactor = StreamRedactor(
        extra_terms=extra_terms, strict=strict, **kwargs
    )
    return stream_redactor.stream(chunks)
