"""Universal OpenAI-compatible provider (llama.cpp llama-server, OpenRouter, OpenCode Go, DeepSeek, etc.)."""

from __future__ import annotations

import json
import os
import urllib.parse
import uuid
from typing import Any, Mapping, Optional, Sequence

from bounty_hunter.llm.providers.base import (
    LLMError,
    LLMProvider,
    PermanentLLMError,
    messages_to_openai_dicts,
    reasoning_to_text,
    request_json,
    safe_json_loads,
    tools_to_openai_dicts,
    validate_http_url,
)
from bounty_hunter.llm.types import ChatMessage, Completion, ProviderConfig, ToolCall, ToolDef, UsageCost


def _default_health_url(base_url: str, local: bool) -> str:
    if not local:
        return f"{base_url}/models"
    parsed = urllib.parse.urlparse(base_url)
    path = parsed.path.rstrip("/")
    if path.endswith("/v1"):
        path = path[:-3]
    root = urllib.parse.urlunparse((parsed.scheme, parsed.netloc, path, "", "", "")).rstrip("/")
    return f"{root}/health"


class OpenAICompatProvider(LLMProvider):
    """Adapter for local llama.cpp (llama-server), vLLM, LM Studio, and cloud OpenAI-compat APIs."""

    def __init__(self, config: ProviderConfig) -> None:
        super().__init__(config)
        self.base_url = validate_http_url(config.base_url)
        self.health_url = (
            validate_http_url(config.health_url)
            if config.health_url.strip()
            else _default_health_url(self.base_url, config.local)
        )
        lower_headers = {k.lower(): v for k, v in config.headers.items()}
        self._opencode_session_id = (
            lower_headers.get("x-opencode-session")
            or os.environ.get("OPENCODE_SESSION_ID", "").strip()
            or f"bounty-hunter-{uuid.uuid4()}"
        )

    def _is_opencode_go(self, metadata: Optional[Mapping[str, Any]] = None) -> bool:
        name = self.provider_name.lower()
        url = self.base_url.lower()
        if "opencode" in name or "opencode.ai" in url or "/zen/go" in url:
            return True
        if any(k.lower() == "x-opencode-session" for k in self.config.headers):
            return True
        return bool(metadata and "opencode_session" in metadata)

    def _is_openrouter(self) -> bool:
        name = self.provider_name.lower()
        url = self.base_url.lower()
        return "openrouter" in name or "openrouter.ai" in url

    def _build_headers(
        self,
        api_key: str,
        extra_headers: Optional[Mapping[str, str]],
        metadata: Optional[Mapping[str, Any]],
    ) -> dict[str, str]:
        headers = dict(self.config.headers)
        if api_key:
            headers.setdefault("Authorization", f"Bearer {api_key}")
        if self._is_openrouter():
            lower = {k.lower() for k in headers}
            if "http-referer" not in lower:
                headers["HTTP-Referer"] = "https://github.com/bounty-hunter"
            if "x-title" not in lower:
                headers["X-Title"] = "bounty-hunter"
        if self._is_opencode_go(metadata):
            session_override = (metadata or {}).get("opencode_session")
            if session_override:
                headers["x-opencode-session"] = str(session_override)
            elif not any(k.lower() == "x-opencode-session" for k in headers):
                headers["x-opencode-session"] = self._opencode_session_id
        if extra_headers:
            headers.update(extra_headers)
        return headers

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
        api_key = self._resolve_api_key(required=True)
        headers = self._build_headers(api_key, extra_headers, metadata)
        chosen_model = model or ("default" if self.config.local else "")
        if not chosen_model:
            raise PermanentLLMError("Model name is required for OpenAI-compatible provider", provider=self.provider_name)

        body: dict[str, Any] = {
            "model": chosen_model,
            "messages": messages_to_openai_dicts(messages),
            "temperature": temperature,
        }
        if max_tokens is not None:
            body["max_tokens"] = int(max_tokens)
        if tools:
            body["tools"] = tools_to_openai_dicts(tools)
        if response_format:
            body["response_format"] = dict(response_format)
        if metadata:
            if "id_slot" in metadata:
                body["id_slot"] = metadata["id_slot"]
            if "cache_prompt" in metadata:
                body["cache_prompt"] = bool(metadata["cache_prompt"])
            if "provider_prefs" in metadata and isinstance(metadata["provider_prefs"], Mapping):
                body["provider"] = dict(metadata["provider_prefs"])

        _, _, data, latency_ms = await request_json(
            "POST",
            f"{self.base_url}/chat/completions",
            headers=headers,
            payload=body,
            timeout_seconds=self.config.timeout_seconds,
            provider=self.provider_name,
            model=chosen_model,
            secrets=(api_key,) if api_key else (),
        )
        return self._parse_response(data, chosen_model, latency_ms)

    def _parse_response(self, data: Mapping[str, Any], requested_model: str, latency_ms: float) -> Completion:
        choices = data.get("choices")
        if not isinstance(choices, list) or not choices:
            raise PermanentLLMError(
                f"{self.provider_name} returned no choices",
                provider=self.provider_name,
                model=requested_model,
            )
        choice = choices[0] if isinstance(choices[0], Mapping) else {}
        message = choice.get("message") if isinstance(choice.get("message"), Mapping) else {}
        content = message.get("content") or ""
        if isinstance(content, list):
            content = "".join(str(part.get("text", "")) for part in content if isinstance(part, Mapping))

        reasoning = reasoning_to_text(message.get("reasoning_content"))
        if not reasoning:
            reasoning = reasoning_to_text(message.get("reasoning"))

        raw_calls = message.get("tool_calls") or ()
        parsed_calls: list[ToolCall] = []
        for idx, raw_call in enumerate(raw_calls):
            if not isinstance(raw_call, Mapping):
                continue
            fn = raw_call.get("function") if isinstance(raw_call.get("function"), Mapping) else {}
            raw_args = fn.get("arguments", "")
            raw_args_str = raw_args if isinstance(raw_args, str) else json.dumps(raw_args)
            parsed_calls.append(
                ToolCall(
                    id=str(raw_call.get("id") or f"call_{idx}"),
                    name=str(fn.get("name") or ""),
                    arguments=safe_json_loads(raw_args),
                    raw_arguments=raw_args_str,
                )
            )

        usage_raw = data.get("usage") if isinstance(data.get("usage"), Mapping) else {}
        details = usage_raw.get("prompt_tokens_details")
        cached = 0
        if isinstance(details, Mapping):
            cached = int(details.get("cached_tokens") or 0)
        elif isinstance(data.get("timings"), Mapping):
            cached = int(data["timings"].get("cache_n") or 0)

        reported_cost = 0.0 if self.config.local else float(usage_raw.get("cost") or 0.0)
        usage = UsageCost(
            input_tokens=int(usage_raw.get("prompt_tokens") or 0),
            output_tokens=int(usage_raw.get("completion_tokens") or 0),
            cached_tokens=cached,
            cost_usd=reported_cost,
            latency_ms=latency_ms,
        )
        finish_reason = str(choice.get("finish_reason") or ("tool_calls" if parsed_calls else "stop"))
        return Completion(
            content=str(content),
            tool_calls=tuple(parsed_calls),
            finish_reason=finish_reason,
            model=str(data.get("model") or requested_model),
            provider=self.provider_name,
            family=self.family,
            usage=usage,
            raw=dict(data),
            reasoning=reasoning,
        )

    async def health_check(self) -> bool:
        api_key = self._resolve_api_key(required=False)
        headers = self._build_headers(api_key, None, None)
        try:
            status, _, data, _ = await request_json(
                "GET",
                self.health_url,
                headers=headers,
                timeout_seconds=min(self.config.timeout_seconds, 10.0),
                provider=self.provider_name,
                secrets=(api_key,) if api_key else (),
                raise_for_status=False,
            )
        except LLMError:
            return False
        if status != 200:
            return False
        if isinstance(data, Mapping) and "status" in data:
            return str(data["status"]).lower() in {"ok", "ready", "healthy"}
        return True
