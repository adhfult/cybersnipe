"""Optional LiteLLM provider adapter that cleanly degrades when litellm is absent."""

from __future__ import annotations

import json
import time
from typing import Any, Awaitable, Callable, Mapping, Optional, Sequence

from bounty_hunter.llm.providers.base import (
    AuthLLMError,
    LLMProvider,
    PermanentLLMError,
    TransientLLMError,
    messages_to_openai_dicts,
    redact_secrets,
    safe_json_loads,
    tools_to_openai_dicts,
    validate_http_url,
)
from bounty_hunter.llm.types import ChatMessage, Completion, ProviderConfig, ToolCall, ToolDef, UsageCost


def _get_field(obj: Any, name: str, default: Any = None) -> Any:
    if isinstance(obj, Mapping):
        return obj.get(name, default)
    return getattr(obj, name, default)


class LiteLLMProvider(LLMProvider):
    """Optional adapter delegating to litellm.acompletion or an injected async callable."""

    def __init__(
        self,
        config: ProviderConfig,
        *,
        acompletion_fn: Optional[Callable[..., Awaitable[Any]]] = None,
    ) -> None:
        super().__init__(config)
        self.base_url = validate_http_url(config.base_url, allow_empty=True)
        self._acompletion_fn = acompletion_fn

    def _resolve_acompletion(self) -> Callable[..., Awaitable[Any]]:
        if self._acompletion_fn is not None:
            return self._acompletion_fn
        try:
            import litellm  # type: ignore[import-not-found]
        except ImportError as exc:
            raise PermanentLLMError(
                "litellm is not installed; install optional extra 'bounty-hunter[litellm]' or pass acompletion_fn",
                provider=self.provider_name,
            ) from exc
        fn = getattr(litellm, "acompletion", None)
        if fn is None:
            raise PermanentLLMError("litellm.acompletion is unavailable", provider=self.provider_name)
        return fn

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
        if not model:
            raise PermanentLLMError("Model name is required for LiteLLMProvider", provider=self.provider_name)
        acompletion = self._resolve_acompletion()
        api_key = self._resolve_api_key(required=True)

        kwargs: dict[str, Any] = {
            "model": model,
            "messages": messages_to_openai_dicts(messages),
            "temperature": temperature,
            "timeout": self.config.timeout_seconds,
        }
        if api_key:
            kwargs["api_key"] = api_key
        if self.base_url:
            kwargs["api_base"] = self.base_url
        if max_tokens is not None:
            kwargs["max_tokens"] = int(max_tokens)
        if tools:
            kwargs["tools"] = tools_to_openai_dicts(tools)
        if response_format:
            kwargs["response_format"] = dict(response_format)
        merged_headers = {**dict(self.config.headers), **(dict(extra_headers) if extra_headers else {})}
        if merged_headers:
            kwargs["extra_headers"] = merged_headers

        secrets = (api_key,) if api_key else ()
        started = time.perf_counter()
        try:
            resp = await acompletion(**kwargs)
        except Exception as exc:
            status = getattr(exc, "status_code", None)
            msg = redact_secrets(str(exc), secrets)
            if status in (401, 403):
                raise AuthLLMError(msg, provider=self.provider_name, model=model, status_code=status) from exc
            if status in (408, 425, 429, 500, 502, 503, 504, 529) or isinstance(exc, TimeoutError):
                raise TransientLLMError(msg, provider=self.provider_name, model=model, status_code=status) from exc
            raise PermanentLLMError(msg, provider=self.provider_name, model=model, status_code=status) from exc
        latency_ms = (time.perf_counter() - started) * 1000.0

        choices = _get_field(resp, "choices", ()) or ()
        if not choices:
            raise PermanentLLMError(f"{self.provider_name} returned no choices", provider=self.provider_name, model=model)
        choice = choices[0]
        message = _get_field(choice, "message", {})
        content = _get_field(message, "content", "") or ""
        raw_calls = _get_field(message, "tool_calls", ()) or ()
        tool_calls: list[ToolCall] = []
        for idx, tc in enumerate(raw_calls):
            fn = _get_field(tc, "function", {})
            raw_args = _get_field(fn, "arguments", "")
            raw_args_str = raw_args if isinstance(raw_args, str) else json.dumps(raw_args)
            tool_calls.append(
                ToolCall(
                    id=str(_get_field(tc, "id", f"call_{idx}")),
                    name=str(_get_field(fn, "name", "")),
                    arguments=safe_json_loads(raw_args),
                    raw_arguments=raw_args_str,
                )
            )
        usage_obj = _get_field(resp, "usage", {}) or {}
        usage = UsageCost(
            input_tokens=int(_get_field(usage_obj, "prompt_tokens", 0) or 0),
            output_tokens=int(_get_field(usage_obj, "completion_tokens", 0) or 0),
            cached_tokens=int(_get_field(usage_obj, "cached_tokens", 0) or 0),
            cost_usd=0.0 if self.config.local else float(_get_field(usage_obj, "cost", 0.0) or 0.0),
            latency_ms=latency_ms,
        )
        return Completion(
            content=str(content),
            tool_calls=tuple(tool_calls),
            finish_reason=str(_get_field(choice, "finish_reason", "stop") or "stop"),
            model=str(_get_field(resp, "model", model) or model),
            provider=self.provider_name,
            family=self.family,
            usage=usage,
        )

    async def health_check(self) -> bool:
        try:
            self._resolve_acompletion()
        except PermanentLLMError:
            return False
        if not self.config.local and self.config.api_key_env:
            return bool(self._resolve_api_key(required=False))
        return True
