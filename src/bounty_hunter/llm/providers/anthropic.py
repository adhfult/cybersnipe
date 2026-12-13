"""Direct Anthropic Messages API provider with tool calling and ephemeral prompt caching."""

from __future__ import annotations

import json
from typing import Any, Mapping, Optional, Sequence

from bounty_hunter.llm.providers.base import (
    LLMError,
    LLMProvider,
    PermanentLLMError,
    request_json,
    validate_http_url,
)
from bounty_hunter.llm.types import ChatMessage, Completion, ProviderConfig, ToolCall, ToolDef, UsageCost

_DEFAULT_ANTHROPIC_VERSION = "2023-06-01"


class AnthropicProvider(LLMProvider):
    """Direct Anthropic Messages API adapter supporting ephemeral cache_control."""

    def __init__(self, config: ProviderConfig) -> None:
        super().__init__(config)
        self.base_url = validate_http_url(config.base_url or "https://api.anthropic.com")

    def _endpoint(self, suffix: str) -> str:
        root = self.base_url[:-3] if self.base_url.endswith("/v1") else self.base_url
        return f"{root}/v1/{suffix.lstrip('/')}"

    def _build_headers(
        self,
        api_key: str,
        extra_headers: Optional[Mapping[str, str]],
    ) -> dict[str, str]:
        headers = {
            "anthropic-version": _DEFAULT_ANTHROPIC_VERSION,
            **dict(self.config.headers),
        }
        if api_key:
            headers["x-api-key"] = api_key
        if extra_headers:
            headers.update(extra_headers)
        return headers

    def _convert_messages(
        self,
        messages: Sequence[ChatMessage],
        *,
        enable_cache: bool,
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        system_blocks: list[dict[str, Any]] = []
        converted: list[dict[str, Any]] = []

        for msg in messages:
            if msg.role == "system":
                if msg.content:
                    block: dict[str, Any] = {"type": "text", "text": msg.content}
                    if enable_cache or msg.metadata.get("cache_control"):
                        block["cache_control"] = {"type": "ephemeral"}
                    system_blocks.append(block)
                continue

            if msg.role == "tool":
                tool_block = {
                    "type": "tool_result",
                    "tool_use_id": msg.tool_call_id or "",
                    "content": msg.content,
                }
                if converted and converted[-1]["role"] == "user" and isinstance(converted[-1]["content"], list):
                    converted[-1]["content"].append(tool_block)
                else:
                    converted.append({"role": "user", "content": [tool_block]})
                continue

            if msg.role == "assistant":
                blocks: list[dict[str, Any]] = []
                if msg.content:
                    blocks.append({"type": "text", "text": msg.content})
                for tc in msg.tool_calls:
                    blocks.append(
                        {
                            "type": "tool_use",
                            "id": tc.id,
                            "name": tc.name,
                            "input": dict(tc.arguments),
                        }
                    )
                converted.append({"role": "assistant", "content": blocks or [{"type": "text", "text": ""}]})
                continue

            user_block: dict[str, Any] = {"type": "text", "text": msg.content}
            if msg.metadata.get("cache_control"):
                user_block["cache_control"] = {"type": "ephemeral"}
            converted.append({"role": "user", "content": [user_block]})

        return system_blocks, converted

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
            raise PermanentLLMError("Model name is required for AnthropicProvider", provider=self.provider_name)
        api_key = self._resolve_api_key(required=True)
        headers = self._build_headers(api_key, extra_headers)
        enable_cache = True if not metadata else bool(metadata.get("cache_control", True))

        system_blocks, anthropic_messages = self._convert_messages(messages, enable_cache=enable_cache)
        body: dict[str, Any] = {
            "model": model,
            "messages": anthropic_messages,
            "max_tokens": int(max_tokens or 4096),
            "temperature": temperature,
        }
        if system_blocks:
            body["system"] = system_blocks
        if tools:
            tool_defs = [
                {
                    "name": t.name,
                    "description": t.description,
                    "input_schema": dict(t.parameters) or {"type": "object", "properties": {}},
                }
                for t in tools
            ]
            if enable_cache:
                tool_defs[-1]["cache_control"] = {"type": "ephemeral"}
            body["tools"] = tool_defs

        _, _, data, latency_ms = await request_json(
            "POST",
            self._endpoint("messages"),
            headers=headers,
            payload=body,
            timeout_seconds=self.config.timeout_seconds,
            provider=self.provider_name,
            model=model,
            secrets=(api_key,) if api_key else (),
        )
        return self._parse_response(data, model, latency_ms)

    def _parse_response(self, data: Mapping[str, Any], requested_model: str, latency_ms: float) -> Completion:
        blocks = data.get("content")
        if not isinstance(blocks, list):
            raise PermanentLLMError(
                f"{self.provider_name} returned invalid content blocks",
                provider=self.provider_name,
                model=requested_model,
            )
        text_parts: list[str] = []
        tool_calls: list[ToolCall] = []
        for idx, block in enumerate(blocks):
            if not isinstance(block, Mapping):
                continue
            btype = block.get("type")
            if btype == "text":
                text_parts.append(str(block.get("text") or ""))
            elif btype == "tool_use":
                raw_input = block.get("input")
                args = dict(raw_input) if isinstance(raw_input, Mapping) else {}
                tool_calls.append(
                    ToolCall(
                        id=str(block.get("id") or f"toolu_{idx}"),
                        name=str(block.get("name") or ""),
                        arguments=args,
                        raw_arguments=json.dumps(args),
                    )
                )

        stop_reason = str(data.get("stop_reason") or "stop")
        finish_map = {"end_turn": "stop", "tool_use": "tool_calls", "max_tokens": "length"}
        usage_raw = data.get("usage") if isinstance(data.get("usage"), Mapping) else {}
        usage = UsageCost(
            input_tokens=int(usage_raw.get("input_tokens") or 0),
            output_tokens=int(usage_raw.get("output_tokens") or 0),
            cached_tokens=int(usage_raw.get("cache_read_input_tokens") or 0),
            cost_usd=0.0,
            latency_ms=latency_ms,
        )
        return Completion(
            content="".join(text_parts),
            tool_calls=tuple(tool_calls),
            finish_reason=finish_map.get(stop_reason, stop_reason),
            model=str(data.get("model") or requested_model),
            provider=self.provider_name,
            family=self.family,
            usage=usage,
            raw=dict(data),
        )

    async def health_check(self) -> bool:
        try:
            api_key = self._resolve_api_key(required=True)
        except LLMError:
            return False
        headers = self._build_headers(api_key, None)
        try:
            status, _, _, _ = await request_json(
                "GET",
                self._endpoint("models"),
                headers=headers,
                timeout_seconds=min(self.config.timeout_seconds, 10.0),
                provider=self.provider_name,
                secrets=(api_key,) if api_key else (),
                raise_for_status=False,
            )
        except LLMError:
            return False
        return status == 200
