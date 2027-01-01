"""Sticky livestream presentation and redaction surface.

This module wraps the deterministic :mod:`bounty_hunter.core.redaction`
engine with the presentation-side guarantees needed by livestream sinks
(campaign logs, TUI, Telegram, CLI ``redact --present``):

* :class:`RedactionState` is sticky one-way: once activated it can never be
  turned back off. ``deactivate()`` is a documented no-op that returns
  ``False`` while the state stays active.
* :class:`LivestreamChannel` is the single presentation chokepoint. Every
  rendered string (including presentation lines and streamed chunks) is
  redacted *before* any width truncation/wrapping/clipping, so a token cut at
  a pane edge cannot leak. Managed secrets are masked even while inactive.
* :class:`StickyStream` is a streaming adapter that cannot reset or disable
  the sticky state; ``reset()`` only clears buffering/private-key tracking.

No snapshot, report, or exception emitted by this module contains original
secrets, hosts, paths, or tokens.
"""

from __future__ import annotations

import os
import re
import threading
from typing import Any, Iterable, Iterator, Mapping, Optional

from .redaction import RedactionReport, Redactor, StreamRedactor

__all__ = [
    "MASK_GLYPH",
    "LivestreamChannel",
    "RedactionState",
    "StickyStream",
    "redact_presentation",
    "sticky_redactor",
]

MASK_GLYPH = "\u2588"  # full block: equal-length column-preserving mask glyph
_REDACTED_FALLBACK = "[REDACTED]"
_LIVESTREAM_HEADER = "[LIVESTREAM REDACTED]"

_ANSI_RE = re.compile(
    r"\x1b(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~]|\][^\x07]*(?:\x07|\x1b\\))"
)
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

_REL_PATH_CANDIDATE_RE = re.compile(
    r"(?<![\w:./\\-])(?:\.{1,2}[\\/])?"
    r"[A-Za-z0-9._~%+-]+(?:[\\/][A-Za-z0-9._~%+-]+)+"
)
_SENSITIVE_FILENAME_RE = re.compile(
    r"(?<![\w./\\-])(?:"
    r"\.env(?:\.[A-Za-z0-9_-]+)?"
    r"|\.(?:netrc|npmrc|pypirc|htpasswd|git-credentials)"
    r"|id_rsa|id_ed25519|authorized_keys"
    r"|(?:credentials?|secrets?)(?:\.[A-Za-z0-9_-]+)?"
    r"|(?:token|tokens|auth)\.[A-Za-z0-9_-]+"
    r")(?![\w-])",
    re.I,
)

_SENSITIVE_PATH_SEGMENTS = frozenset(
    {
        "secret",
        "secrets",
        "credential",
        "credentials",
        "creds",
        "token",
        "tokens",
        "auth",
        "key",
        "keys",
        "private",
        "session",
        "sessions",
        "cookie",
        "cookies",
        "password",
        "passwords",
        "passwd",
        "shadow",
        "id_rsa",
        "id_ed25519",
        "authorized_keys",
        "known_hosts",
        ".env",
        ".ssh",
        ".aws",
        ".gnupg",
        ".kube",
        ".git",
        ".netrc",
        ".npmrc",
        ".pypirc",
        ".htpasswd",
        ".git-credentials",
    }
)
_SENSITIVE_PATH_EXTENSIONS = frozenset(
    {
        ".env",
        ".pem",
        ".key",
        ".p12",
        ".pfx",
        ".ppk",
        ".kdbx",
        ".keystore",
        ".jks",
        ".crt",
        ".cer",
        ".der",
    }
)
_SENSITIVE_STEMS = frozenset(
    {
        "credential",
        "credentials",
        "secret",
        "secrets",
        "token",
        "tokens",
        "auth",
        "cookie",
        "cookies",
        "session",
        "sessions",
        "password",
        "passwords",
        "apikey",
        "api_key",
        "private_key",
        "id_rsa",
        "id_ed25519",
    }
)


def _strip_ansi(value: str) -> str:
    return _CONTROL_RE.sub("", _ANSI_RE.sub("", value))


def _wrap_line(line: str, width: Optional[int]) -> list[str]:
    if width is None:
        return [line]
    if width <= 0:
        return []
    if not line:
        return [""]
    if len(line) <= width:
        return [line]
    return [line[index : index + width] for index in range(0, len(line), width)]


def _looks_sensitive_path(path: str, *, strict: bool) -> bool:
    text = str(path).strip()
    if not text:
        return False
    normalized = text.replace("\\", "/")
    if normalized.startswith("/") or normalized.startswith("~"):
        return True
    if re.match(r"^[A-Za-z]:/", normalized) or text.startswith("\\\\"):
        return True
    parts = [part for part in normalized.split("/") if part not in ("", ".")]
    if not parts:
        return False
    if any(part == ".." for part in parts):
        return True
    for part in parts:
        lower = part.lower()
        if lower in _SENSITIVE_PATH_SEGMENTS:
            return True
        if lower.startswith(".env"):
            return True
        if lower.startswith(".") and lower not in (".", ".."):
            return True
        if any(lower.endswith(ext) for ext in _SENSITIVE_PATH_EXTENSIONS):
            return True
        stem = lower.rsplit(".", 1)[0] if "." in lower else lower
        if stem in _SENSITIVE_STEMS and "." in lower:
            return True
    if strict and len(parts) >= 2:
        last = parts[-1].lower()
        if "." in last and not last.startswith("."):
            return True
        if len(parts) >= 3:
            return True
    return False


class _MaskRedactor(Redactor):
    """Redactor variant that replaces sensitive spans with equal-length glyphs."""

    def __init__(self, *args: Any, glyph: str = MASK_GLYPH, **kwargs: Any) -> None:
        glyph_text = str(glyph or "")
        self._mask_glyph = glyph_text[0] if glyph_text else MASK_GLYPH
        super().__init__(*args, **kwargs)

    def _is_placeholder(self, text: Any) -> bool:
        if super()._is_placeholder(text):
            return True
        if isinstance(text, str):
            stripped = text.strip()
            if stripped and all(char == self._mask_glyph for char in stripped):
                return True
        return False

    def _token(self, kind: str, value: str) -> str:
        self._counts[kind] = self._counts.get(kind, 0) + 1
        return self._mask_glyph * len(str(value))

    def _path_token(self, path: str) -> str:
        # Equal-length mask replaces the whole path including its leading slash.
        return self._token("PATH", path)


class RedactionState:
    """Thread-safe sticky one-way redaction state.

    Once active, the state stays active for the rest of the process. There is
    deliberately no method that clears it; ``deactivate()`` always returns
    ``False`` and leaves the state unchanged.
    """

    def __init__(self, active: bool = False) -> None:
        self._lock = threading.RLock()
        self._active = bool(active)

    @property
    def active(self) -> bool:
        with self._lock:
            return self._active

    @property
    def sticky_locked(self) -> bool:
        """True once activated (a locked sticky state cannot be turned off)."""
        with self._lock:
            return self._active

    def activate(self) -> bool:
        """Activate permanently; idempotent and always returns True."""
        with self._lock:
            self._active = True
            return True

    def deactivate(self) -> bool:
        """Sticky no-op: never turns redaction off; always returns False."""
        return False

    def snapshot(self) -> dict[str, Any]:
        """Safe state summary (contains no raw secrets, hosts, or paths)."""
        with self._lock:
            return {"active": self._active, "sticky_locked": self._active}

    def __bool__(self) -> bool:
        return self.active


class _ChannelRedactorAdapter:
    """State-aware adapter letting StreamRedactor share a channel chokepoint."""

    def __init__(self, channel: "LivestreamChannel") -> None:
        self._channel = channel

    def redact_text(self, text: str) -> str:
        with self._channel._lock:
            try:
                if self._channel.active:
                    return self._channel._redact_full_locked(text)
                return self._channel._redactor.mask_managed_secrets(text)
            except Exception:
                return _REDACTED_FALLBACK

    def _token(self, kind: str, value: str) -> str:
        with self._channel._lock:
            try:
                return self._channel._redactor._token(kind, value)
            except Exception:
                return _REDACTED_FALLBACK

    def report(self) -> RedactionReport:
        return self._channel.report()

    def reset(self) -> None:
        with self._channel._lock:
            self._channel._redactor.reset()


class LivestreamChannel:
    """Single presentation/redaction chokepoint for livestream surfaces.

    ``render()``/``present()``/``format_lines()`` redact only while active
    (always masking registered managed secrets). Explicit ``redact()``,
    ``redact_json()``, ``redact_path()``, and ``truncate_safe()`` always apply
    full redaction and are safe to call regardless of activation state.
    """

    def __init__(
        self,
        extra_terms: Iterable[str] | str = (),
        *,
        active: bool = False,
        strict: bool = True,
        managed_secrets: Iterable[str] | str = (),
        workspace: Any = None,
        state: Optional[RedactionState] = None,
        style: str = "placeholder",
        mask_glyph: str = MASK_GLYPH,
    ) -> None:
        normalized_style = str(style or "placeholder").strip().lower()
        if normalized_style in ("mask", "masked"):
            normalized_style = "mask"
        elif normalized_style in (
            "placeholder",
            "pseudonym",
            "pseudonyms",
            "alias",
            "default",
        ):
            normalized_style = "placeholder"
        else:
            raise ValueError("unknown redaction style")
        self.style = normalized_style
        self.strict = bool(strict)
        self._lock = threading.RLock()
        self._state = state if state is not None else RedactionState(active=active)
        if state is not None and active:
            self._state.activate()
        self._workspace_configured = workspace is not None

        terms: list[Any]
        if isinstance(extra_terms, (str, os.PathLike)):
            terms = [extra_terms]
        else:
            try:
                terms = list(extra_terms)
            except TypeError:
                raise TypeError(
                    "extra_terms must be a string or iterable of strings"
                ) from None
        if workspace is not None:
            try:
                workspace_text = (
                    os.fspath(workspace)
                    if isinstance(workspace, (str, os.PathLike))
                    else str(workspace)
                )
            except Exception:
                raise ValueError("invalid workspace value") from None
            if workspace_text and workspace_text.strip():
                terms.append(workspace_text)
                absolute = os.path.abspath(workspace_text)
                if absolute != workspace_text:
                    terms.append(absolute)

        common = dict(
            extra_terms=terms,
            strict=self.strict,
            managed_secrets=managed_secrets,
            mangle_extra_terms=True,
        )
        if self.style == "mask":
            self._redactor: Redactor = _MaskRedactor(
                glyph=mask_glyph, **common
            )
        else:
            self._redactor = Redactor(**common)

    # -- sticky state ------------------------------------------------------------

    @property
    def active(self) -> bool:
        return self._state.active

    @property
    def sticky_locked(self) -> bool:
        return self._state.sticky_locked

    @property
    def state(self) -> RedactionState:
        return self._state

    def activate(self) -> bool:
        return self._state.activate()

    def deactivate(self) -> bool:
        return self._state.deactivate()

    def is_on(self) -> bool:
        return self.active

    # -- registration ------------------------------------------------------------

    def register_secret(self, value: str | os.PathLike[str]) -> bool:
        try:
            with self._lock:
                return self._redactor.register_secret(value)
        except (TypeError, ValueError):
            raise
        except Exception:
            raise ValueError("invalid managed secret") from None

    def register_secrets(self, secrets: Iterable[str] | str) -> int:
        try:
            with self._lock:
                return self._redactor.register_secrets(secrets)
        except (TypeError, ValueError):
            raise
        except Exception:
            raise ValueError("invalid managed secrets") from None

    def add_term(self, term: str | os.PathLike[str]) -> bool:
        try:
            with self._lock:
                return self._redactor.add_extra_term(term)
        except (TypeError, ValueError):
            raise
        except Exception:
            raise ValueError("invalid extra term") from None

    # -- text redaction ----------------------------------------------------------

    @staticmethod
    def _coerce_text(value: Any) -> str:
        if isinstance(value, str):
            return value
        if value is None:
            return ""
        try:
            return str(value)
        except Exception:
            raise ValueError("unrenderable text") from None

    def _redact_relative_paths_locked(self, text: str) -> str:
        if not text:
            return text
        try:
            token, restore = self._redactor._protect_placeholders(text)
        except Exception:
            return _REDACTED_FALLBACK

        def filename_repl(match: re.Match[str]) -> str:
            value = match.group(0)
            if self._redactor._is_placeholder(value):
                return value
            return self._redactor._token("PATH", value)

        token = _SENSITIVE_FILENAME_RE.sub(filename_repl, token)

        def path_repl(match: re.Match[str]) -> str:
            value = match.group(0)
            if self._redactor._is_placeholder(value):
                return value
            if _looks_sensitive_path(value, strict=self.strict):
                return self._redactor._token("PATH", value)
            return value

        token = _REL_PATH_CANDIDATE_RE.sub(path_repl, token)
        try:
            return restore(token)
        except Exception:
            return _REDACTED_FALLBACK

    def _redact_full_locked(self, text: str) -> str:
        redacted = self._redactor.redact_text(text)
        if not isinstance(redacted, str):
            return _REDACTED_FALLBACK
        return self._redact_relative_paths_locked(redacted)

    def redact(self, text: Any) -> str:
        """Explicit full redaction (always strict; never raises or leaks)."""
        try:
            safe_text = self._coerce_text(text)
            with self._lock:
                return self._redact_full_locked(safe_text)
        except Exception:
            return _REDACTED_FALLBACK

    def render(self, text: Any) -> str:
        """Presentation render: full redaction when active, else pass-through
        with registered managed secrets always masked and never leaked."""
        try:
            safe_text = self._coerce_text(text)
            with self._lock:
                if self.active:
                    return self._redact_full_locked(safe_text)
                return self._redactor.mask_managed_secrets(safe_text)
        except Exception:
            return _REDACTED_FALLBACK

    def redact_json(self, value: Any) -> Any:
        """Recursively redact JSON-like values with managed/path coverage."""
        return self._redact_json_inner(value, 0)

    def _redact_json_inner(self, value: Any, depth: int) -> Any:
        if depth > 100:
            raise ValueError("redaction input is too deeply nested")
        if isinstance(value, str):
            return self.redact(value)
        if value is None or isinstance(value, (bool, int, float)):
            return value
        if isinstance(value, Mapping):
            result: dict[Any, Any] = {}
            for key, item in value.items():
                try:
                    safe_key = self.redact(key if isinstance(key, str) else str(key))
                except Exception:
                    safe_key = _REDACTED_FALLBACK
                result[safe_key] = self._redact_json_inner(item, depth + 1)
            return result
        if isinstance(value, (list, tuple)):
            return [self._redact_json_inner(item, depth + 1) for item in value]
        if isinstance(value, (set, frozenset)):
            return [self._redact_json_inner(item, depth + 1) for item in value]
        try:
            return self.redact(str(value))
        except Exception:
            return _REDACTED_FALLBACK

    def redact_path(self, path: Any) -> str:
        """Redact a filesystem path; absolute/sensitive/workspace-relative
        paths are masked while simple safe relative labels may survive."""
        try:
            if isinstance(path, os.PathLike):
                path = os.fspath(path)
            if not isinstance(path, str):
                path = self._coerce_text(path)
            with self._lock:
                if not path:
                    return ""
                if self._redactor._is_placeholder(path):
                    return path
                normalized = path.replace("\\", "/")
                sensitive = _looks_sensitive_path(path, strict=self.strict)
                if (
                    sensitive
                    or self.strict
                    and ("/" in normalized or "\\" in path)
                ):
                    return self._redactor._token("PATH", path)
                return self._redactor.redact_text(path)
        except Exception:
            return _REDACTED_FALLBACK

    def truncate_safe(self, text: Any, max_chars: int) -> str:
        """Redact first, then truncate to ``max_chars`` characters (UTF-8 safe)."""
        try:
            limit = int(max_chars)
        except Exception:
            return _REDACTED_FALLBACK
        if limit <= 0:
            return ""
        try:
            redacted = self.redact(text)
        except Exception:
            redacted = _REDACTED_FALLBACK
        return redacted[:limit]

    # -- streaming ---------------------------------------------------------------

    def stream(self, chunks: Iterable[str] | str) -> Iterator[str]:
        """Line-safe streaming redaction sharing this channel's mappings."""
        if isinstance(chunks, str):
            chunks = chunks.splitlines(keepends=True)
        stream_redactor = StreamRedactor(redactor=_ChannelRedactorAdapter(self))
        try:
            for chunk in chunks:
                if not isinstance(chunk, str):
                    try:
                        chunk = str(chunk)
                    except Exception:
                        yield _REDACTED_FALLBACK
                        continue
                with self._lock:
                    try:
                        piece = stream_redactor.feed(chunk)
                    except Exception:
                        piece = _REDACTED_FALLBACK
                if piece:
                    yield piece
            with self._lock:
                try:
                    tail = stream_redactor.flush()
                except Exception:
                    tail = _REDACTED_FALLBACK
            if tail:
                yield tail
        except Exception:
            yield _REDACTED_FALLBACK

    # -- presentation ------------------------------------------------------------

    def format_lines(
        self,
        lines: Iterable[str] | str,
        *,
        width: Optional[int] = None,
        height: Optional[int] = None,
        header: bool = True,
    ) -> list[str]:
        """Render bounded livestream lines, redacting before any clipping."""
        width_norm: Optional[int]
        height_norm: Optional[int]
        try:
            width_norm = int(width) if width is not None else None
        except Exception:
            width_norm = None
        try:
            height_norm = int(height) if height is not None else None
        except Exception:
            height_norm = None
        try:
            if isinstance(lines, str):
                raw_items: list[Any] = [lines]
            else:
                raw_items = list(lines)
            expanded: list[str] = []
            for item in raw_items:
                text = _strip_ansi(self._coerce_text(item))
                split = text.splitlines()
                if split:
                    expanded.extend(split)
                else:
                    expanded.append("")
            if not expanded:
                expanded = [""]
            # Redact the complete logical line BEFORE wrapping/clipping.
            rendered = [_strip_ansi(self.render(line)) for line in expanded]

            if width_norm is not None and width_norm <= 0:
                return []
            output: list[str] = []
            if header and self.active:
                banner = _LIVESTREAM_HEADER
                if width_norm is not None and len(banner) > width_norm:
                    banner = banner[:width_norm]
                output.append(banner)
            for line in rendered:
                output.extend(_wrap_line(line, width_norm))
            if height_norm is not None:
                if height_norm <= 0:
                    return []
                output = output[:height_norm]
            return output
        except Exception:
            if height_norm is not None and height_norm <= 0:
                return []
            return [_REDACTED_FALLBACK]

    def present(
        self,
        text: Any,
        *,
        width: Optional[int] = None,
        height: Optional[int] = None,
        header: bool = True,
    ) -> str:
        """Present text for a livestream sink as a bounded, redacted string."""
        try:
            return "\n".join(
                self.format_lines(
                    [text], width=width, height=height, header=header
                )
            )
        except Exception:
            return _REDACTED_FALLBACK

    # -- reporting / fail-closed -------------------------------------------------

    def report(self) -> RedactionReport:
        """Counts only; never contains original values."""
        with self._lock:
            return self._redactor.report()

    def snapshot(self) -> dict[str, Any]:
        """Safe channel state summary (counts only, no raw terms/secrets/paths)."""
        with self._lock:
            report = self._redactor.report()
            return {
                "active": self.active,
                "sticky_locked": self.sticky_locked,
                "style": self.style,
                "strict": self.strict,
                "state": self._state.snapshot(),
                "report": report.to_dict(),
                "term_count": len(self._redactor._terms),
                "managed_secret_count": len(self._redactor._managed_terms),
                "workspace_configured": self._workspace_configured,
            }

    def worst_case_fail_closed(self, text: Any = None) -> str:
        """Fail-closed fallback: never raises and never echoes raw input."""
        if text is None:
            return _REDACTED_FALLBACK
        try:
            result = self.redact(text)
            return result if isinstance(result, str) else _REDACTED_FALLBACK
        except Exception:
            return _REDACTED_FALLBACK


class StickyStream:
    """Streaming adapter over a :class:`LivestreamChannel`.

    ``feed``/``chunks`` are line-safe and honor split secrets/private-key
    blocks through :class:`StreamRedactor`. ``reset()`` only clears stream
    buffering; it never deactivates the sticky channel state.
    """

    def __init__(
        self,
        channel: Optional[LivestreamChannel] = None,
        **channel_kwargs: Any,
    ) -> None:
        if channel is None:
            channel = LivestreamChannel(**channel_kwargs)
        elif channel_kwargs:
            raise TypeError("pass either a channel or channel keyword arguments")
        if not isinstance(channel, LivestreamChannel):
            raise TypeError("channel must be a LivestreamChannel")
        self._channel = channel
        self._lock = threading.RLock()
        self._stream = StreamRedactor(redactor=_ChannelRedactorAdapter(channel))

    @property
    def channel(self) -> LivestreamChannel:
        return self._channel

    @property
    def state(self) -> RedactionState:
        return self._channel.state

    @property
    def active(self) -> bool:
        return self._channel.active

    @property
    def sticky_locked(self) -> bool:
        return self._channel.sticky_locked

    def activate(self) -> bool:
        return self._channel.activate()

    def deactivate(self) -> bool:
        return False

    def feed(self, chunk: Any) -> str:
        try:
            with self._lock:
                if not isinstance(chunk, str):
                    try:
                        chunk = str(chunk)
                    except Exception:
                        return _REDACTED_FALLBACK
                return self._stream.feed(chunk)
        except Exception:
            return _REDACTED_FALLBACK

    write = feed

    def flush(self) -> str:
        try:
            with self._lock:
                return self._stream.flush()
        except Exception:
            return _REDACTED_FALLBACK

    def chunks(self, chunks: Iterable[str] | str) -> Iterator[str]:
        if isinstance(chunks, str):
            chunks = chunks.splitlines(keepends=True)
        try:
            for chunk in chunks:
                piece = self.feed(chunk)
                if piece:
                    yield piece
            tail = self.flush()
            if tail:
                yield tail
        except Exception:
            yield _REDACTED_FALLBACK

    stream = chunks

    def reset(self) -> None:
        """Reset stream buffering only; sticky state is never deactivated."""
        with self._lock:
            self._stream = StreamRedactor(
                redactor=_ChannelRedactorAdapter(self._channel)
            )

    def report(self) -> RedactionReport:
        return self._channel.report()

    def snapshot(self) -> dict[str, Any]:
        result = self._channel.snapshot()
        result["stream"] = "sticky"
        return result


def redact_presentation(
    text: Any,
    *,
    active: bool = True,
    width: Optional[int] = None,
    height: Optional[int] = None,
    header: bool = True,
    extra_terms: Iterable[str] | str = (),
    managed_secrets: Iterable[str] | str = (),
    workspace: Any = None,
    style: str = "placeholder",
    strict: bool = True,
    **kwargs: Any,
) -> str:
    """Convenience one-shot livestream presentation redaction."""
    channel = LivestreamChannel(
        extra_terms=extra_terms,
        active=active,
        strict=strict,
        managed_secrets=managed_secrets,
        workspace=workspace,
        style=style,
        **kwargs,
    )
    return channel.present(text, width=width, height=height, header=header)


def sticky_redactor(*args: Any, **kwargs: Any) -> LivestreamChannel:
    """Build an active (sticky one-way) :class:`LivestreamChannel`."""
    kwargs.setdefault("active", True)
    return LivestreamChannel(*args, **kwargs)
