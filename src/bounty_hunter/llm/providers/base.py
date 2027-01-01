"""Base provider contract, typed LLM errors, and zero-dependency async HTTP transport."""

from __future__ import annotations

import asyncio
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from abc import ABC, abstractmethod
from typing import Any, Mapping, Optional, Sequence

from bounty_hunter import __version__
from bounty_hunter.llm.types import ChatMessage, Completion, ProviderConfig, ToolDef

_TRANSIENT_STATUSES = frozenset({408, 425, 429, 500, 502, 503, 504, 529})
_DEFAULT_USER_AGENT = f"CyberSnipe/{__version__}"
_AUTH_STATUSES = frozenset({401, 403})
_BEARER_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9._\-+/=]{6,}", re.IGNORECASE)


class LLMError(RuntimeError):
    """Base exception for all LLM provider, budget, and routing failures."""

    def __init__(
        self,
        message: str,
        *,
        provider: str = "",
        model: str = "",
        status_code: Optional[int] = None,
    ) -> None:
        super().__init__(message)
        self.provider = provider
        self.model = model
        self.status_code = status_code


class TransientLLMError(LLMError):
    """Retryable LLM failure (HTTP 429, 5xx, timeout, or connection reset)."""

    def __init__(
        self,
        message: str,
        *,
        provider: str = "",
        model: str = "",
        status_code: Optional[int] = None,
        retry_after: Optional[float] = None,
    ) -> None:
        super().__init__(message, provider=provider, model=model, status_code=status_code)
        self.retry_after = retry_after


class AuthLLMError(LLMError):
    """Authentication or authorization failure (401/403 or missing env credential)."""


class PermanentLLMError(LLMError):
    """Non-retryable client, configuration, or policy failure."""


class BudgetExceededError(LLMError):
    """Hard USD or token budget cap reached (fail closed)."""


def validate_http_url(url: str, *, allow_empty: bool = False) -> str:
    """Validate that a provider endpoint uses HTTP or HTTPS only."""
    cleaned = url.strip()
    if not cleaned:
        if allow_empty:
            return ""
        raise PermanentLLMError("Provider base_url must not be empty")
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise PermanentLLMError(f"Invalid provider URL scheme or host: {cleaned!r}")
    return cleaned.rstrip("/")


def redact_secrets(text: str, secrets: Sequence[str] = ()) -> str:
    """Scrub secret values and bearer tokens before surfacing upstream errors."""
    out = _BEARER_RE.sub(r"\1[REDACTED]", text or "")
    for secret in secrets:
        if secret and len(secret) >= 4:
            out = out.replace(secret, "[REDACTED]")
    return out[:500]


def _parse_retry_after(headers: Mapping[str, str]) -> Optional[float]:
    for key, value in headers.items():
        if key.lower() == "retry-after":
            try:
                return max(0.0, float(value.strip()))
            except ValueError:
                return None
    return None


def _raise_for_http_status(
    status: int,
    headers: Mapping[str, str],
    raw_body: str,
    *,
    provider: str,
    model: str,
    secrets: Sequence[str],
) -> None:
    snippet = redact_secrets(raw_body, secrets)
    msg = f"{provider or 'llm'} HTTP {status}: {snippet}" if snippet else f"{provider or 'llm'} HTTP {status}"
    if status in _AUTH_STATUSES:
        raise AuthLLMError(msg, provider=provider, model=model, status_code=status)
    if status in _TRANSIENT_STATUSES:
        raise TransientLLMError(
            msg,
            provider=provider,
            model=model,
            status_code=status,
            retry_after=_parse_retry_after(headers),
        )
    raise PermanentLLMError(msg, provider=provider, model=model, status_code=status)


def _urllib_request_sync(
    method: str,
    url: str,
    headers: Mapping[str, str],
    body_bytes: Optional[bytes],
    timeout_seconds: float,
) -> tuple[int, dict[str, str], str]:
    req = urllib.request.Request(url, data=body_bytes, headers=dict(headers), method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            text = resp.read().decode("utf-8", errors="replace")
            return int(resp.status), resp_headers, text
    except urllib.error.HTTPError as exc:
        resp_headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        text = exc.read().decode("utf-8", errors="replace") if exc.fp else str(exc.reason)
        return int(exc.code), resp_headers, text


async def request_json(
    method: str,
    url: str,
    *,
    headers: Optional[Mapping[str, str]] = None,
    payload: Optional[Mapping[str, Any]] = None,
    timeout_seconds: float = 120.0,
    provider: str = "",
    model: str = "",
    secrets: Sequence[str] = (),
    raise_for_status: bool = True,
) -> tuple[int, dict[str, str], Any, float]:
    """Perform an async HTTP JSON request via httpx if installed, else stdlib urllib."""
    validate_http_url(url)
    req_headers: dict[str, str] = {"Accept": "application/json"}
    if headers:
        for k, v in headers.items():
            ks, vs = str(k), str(v)
            if not ks or ":" in ks or "\r" in ks or "\n" in ks or "\r" in vs or "\n" in vs:
                raise PermanentLLMError(
                    f"Invalid HTTP header {ks!r}",
                    provider=provider,
                    model=model,
                )
            req_headers[ks] = vs
    if not any(key.lower() == "user-agent" for key in req_headers):
        # Cloudflare-fronted providers (e.g. OpenCode Go) reject Python's
        # default urllib/httpx signatures with Error 1010. Always identify
        # the application unless a caller explicitly overrides it.
        req_headers["User-Agent"] = _DEFAULT_USER_AGENT
    body_bytes: Optional[bytes] = None
    if payload is not None:
        req_headers.setdefault("Content-Type", "application/json")
        body_bytes = json.dumps(payload).encode("utf-8")

    started = time.perf_counter()
    try:
        try:
            import httpx  # type: ignore[import-not-found]
        except ImportError:
            httpx = None

        if httpx is not None:
            async with httpx.AsyncClient(timeout=timeout_seconds) as client:
                resp = await client.request(method, url, headers=req_headers, content=body_bytes)
                status = int(resp.status_code)
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                raw_text = resp.text
        else:
            status, resp_headers, raw_text = await asyncio.to_thread(
                _urllib_request_sync,
                method,
                url,
                req_headers,
                body_bytes,
                timeout_seconds,
            )
    except LLMError:
        raise
    except (TimeoutError, asyncio.TimeoutError, urllib.error.URLError, OSError) as exc:
        raise TransientLLMError(
            redact_secrets(f"{provider or 'llm'} transport error: {exc}", secrets),
            provider=provider,
            model=model,
        ) from exc
    except Exception as exc:
        if "httpx" in type(exc).__module__:
            raise TransientLLMError(
                redact_secrets(f"{provider or 'llm'} httpx error: {exc}", secrets),
                provider=provider,
                model=model,
            ) from exc
        raise

    latency_ms = (time.perf_counter() - started) * 1000.0
    if raise_for_status and status >= 400:
        _raise_for_http_status(
            status,
            resp_headers,
            raw_text,
            provider=provider,
            model=model,
            secrets=secrets,
        )

    if not raw_text.strip():
        parsed: Any = {}
    else:
        try:
            parsed = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            if status >= 400:
                parsed = {"raw": redact_secrets(raw_text, secrets)}
            else:
                raise PermanentLLMError(
                    f"{provider or 'llm'} returned invalid JSON: {exc}",
                    provider=provider,
                    model=model,
                    status_code=status,
                ) from exc
    return status, resp_headers, parsed, latency_ms


def safe_json_loads(raw: Any) -> dict[str, Any]:
    """Parse tool-call JSON arguments safely without crashing on partial strings."""
    if isinstance(raw, Mapping):
        return dict(raw)
    if not isinstance(raw, str) or not raw.strip():
        return {}
    try:
        parsed = json.loads(raw)
        return dict(parsed) if isinstance(parsed, Mapping) else {"value": parsed}
    except json.JSONDecodeError:
        return {}


_REASONING_TEXT_KEYS = (
    "text",
    "reasoning_content",
    "reasoning",
    "content",
    "thinking",
    "thought",
    "summary",
)


def reasoning_to_text(value: Any, *, depth: int = 0) -> str:
    """Extract plausible reasoning text from provider-specific string/mapping/list fields.

    Local OpenAI-compatible servers disagree on whether reasoning is emitted as
    ``message.reasoning_content`` (string), ``message.reasoning`` (string), or
    richer mapping/list shapes.  Only text-like values are accepted; everything
    else is ignored rather than stringified into noisy JSON blobs.
    """
    if depth > 6:
        return ""
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, Mapping):
        for key in _REASONING_TEXT_KEYS:
            if key in value:
                text = reasoning_to_text(value[key], depth=depth + 1)
                if text:
                    return text
        return ""
    if isinstance(value, (list, tuple)):
        parts: list[str] = []
        for item in value:
            text = reasoning_to_text(item, depth=depth + 1)
            if text:
                parts.append(text)
        return "\n".join(parts).strip()
    return ""


def message_reasoning_metadata(msg: ChatMessage) -> str:
    """Return replayable reasoning text stored on an assistant message, if any."""
    if msg.role != "assistant" or not isinstance(msg.metadata, Mapping):
        return ""
    for key in ("reasoning_content", "reasoning"):
        if key in msg.metadata:
            text = reasoning_to_text(msg.metadata.get(key))
            if text:
                return text
    return ""


def messages_to_openai_dicts(messages: Sequence[ChatMessage]) -> list[dict[str, Any]]:
    """Convert normalized ``ChatMessage`` objects into OpenAI-compatible wire dicts."""
    converted: list[dict[str, Any]] = []
    for msg in messages:
        entry: dict[str, Any] = {"role": msg.role, "content": msg.content}
        if msg.name is not None:
            entry["name"] = msg.name
        if msg.tool_call_id is not None:
            entry["tool_call_id"] = msg.tool_call_id
        if msg.tool_calls:
            entry["tool_calls"] = [
                {
                    "id": tc.id,
                    "type": "function",
                    "function": {
                        "name": tc.name,
                        "arguments": tc.raw_arguments or json.dumps(dict(tc.arguments)),
                    },
                }
                for tc in msg.tool_calls
            ]
        reasoning = message_reasoning_metadata(msg)
        if reasoning:
            entry["reasoning_content"] = reasoning
        converted.append(entry)
    return converted


def tools_to_openai_dicts(tools: Sequence[ToolDef]) -> list[dict[str, Any]]:
    """Convert normalized ``ToolDef`` objects into OpenAI-compatible tool specs."""
    return [
        {
            "type": "function",
            "function": {
                "name": t.name,
                "description": t.description,
                "parameters": dict(t.parameters) or {"type": "object", "properties": {}},
            },
        }
        for t in tools
    ]


class LLMProvider(ABC):
    """Abstract base class implemented by every local and cloud LLM provider adapter."""

    def __init__(self, config: ProviderConfig) -> None:
        self.config = config

    @property
    def provider_name(self) -> str:
        return self.config.name

    @property
    def family(self) -> str:
        return self.config.family

    @property
    def is_local(self) -> bool:
        return bool(self.config.local)

    def _resolve_api_key(self, *, required: bool = True) -> str:
        env_name = self.config.api_key_env.strip()
        if not env_name:
            return ""
        value = os.environ.get(env_name, "").strip()
        if required and not self.config.local and not value:
            raise AuthLLMError(
                f"Missing required API key environment variable: {env_name}",
                provider=self.provider_name,
            )
        return value

    @abstractmethod
    async def complete(
        self,
        messages: Sequence[ChatMessage],
        tools: Sequence[ToolDef] = (),
        *,
        model: str = "",
        temperature: float = 0.1,
        max_tokens: Optional[int] = None,
        response_format: Optional[Mapping[str, Any]] = None,
        extra_headers: Optional[Mapping[str, str]] = None,
        metadata: Optional[Mapping[str, Any]] = None,
    ) -> Completion:
        """Execute a chat completion and return a normalized ``Completion``."""

    @abstractmethod
    async def health_check(self) -> bool:
        """Return True if the provider endpoint is reachable and ready."""
