"""Direct Google Gemini API provider with tool calling and structured JSON output."""

from __future__ import annotations

import json
from typing import Any, Mapping, Optional, Sequence

from bounty_hunter.llm.providers.base import (
    LLMError,
    LLMProvider,
    PermanentLLMError,
    request_json,
    safe_json_loads,
    validate_http_url,
)
from bounty_hunter.llm.types import ChatMessage, Completion, ProviderConfig, ToolCall, ToolDef, UsageCost


class GeminiProvider(LLMProvider):
    """Direct Google Generative Language API adapter."""

    def __init__(self, config: ProviderConfig) -> None:
        super().__init__(config)
        self.base_url = validate_http_url(config.base_url or "https://generativelanguage.googleapis.com")

    def _endpoint(self, suffix: str) -> str:
        root = self.base_url[:-7] if self.base_url.endswith("/v1beta") else self.base_url
        return f"{root}/v1beta/{suffix.lstrip('/')}"

    def _build_headers(
        self,
        api_key: str,
        extra_headers: Optional[Mapping[str, str]],
    ) -> dict[str, str]:
        headers = dict(self.config.headers)
        if api_key:
            headers["x-goog-api-key"] = api_key
        if extra_headers:
            headers.update(extra_headers)
        return headers

    def _convert_messages(
        self,
        messages: Sequence[ChatMessage],
    ) -> tuple[Optional[dict[str, Any]], list[dict[str, Any]]]:
        system_parts: list[dict[str, str]] = []
        contents: list[dict[str, Any]] = []

        for msg in messages:
            if msg.role == "system":
                if msg.content:
                    system_parts.append({"text": msg.content})
                continue

            if msg.role == "assistant":
                parts: list[dict[str, Any]] = []
                if msg.content:
                    parts.append({"text": msg.content})
                for tc in msg.tool_calls:
                    parts.append({"functionCall": {"name": tc.name, "args": dict(tc.arguments)}})
                contents.append({"role": "model", "parts": parts or [{"text": ""}]})
                continue

            if msg.role == "tool":
                response_obj = safe_json_loads(msg.content) if msg.content.strip().startswith("{") else {"result": msg.content}
                contents.append(
                    {
                        "role": "user",
                        "parts": [
                            {
                                "functionResponse": {
                                    "name": msg.name or msg.tool_call_id or "tool",
                                    "response": response_obj,
                                }
                            }
                        ],
                    }
                )
                continue

            contents.append({"role": "user", "parts": [{"text": msg.content}]})

        system_instruction = {"parts": system_parts} if system_parts else None
        return system_instruction, contents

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
            raise PermanentLLMError("Model name is required for GeminiProvider", provider=self.provider_name)
        if any(ch in model for ch in ("/", "\\", "?", "#", "\r", "\n")) or ".." in model:
            raise PermanentLLMError(
                f"Invalid Gemini model identifier: {model!r}",
                provider=self.provider_name,
                model=model,
            )
        api_key = self._resolve_api_key(required=True)
        headers = self._build_headers(api_key, extra_headers)

        system_instruction, contents = self._convert_messages(messages)
        generation_config: dict[str, Any] = {"temperature": temperature}
        if max_tokens is not None:
            generation_config["maxOutputTokens"] = int(max_tokens)
        if response_format:
            fmt_type = str(response_format.get("type") or "")
            if fmt_type in ("json_object", "json_schema") or "schema" in response_format:
                generation_config["responseMimeType"] = "application/json"
            schema = None
            if isinstance(response_format.get("json_schema"), Mapping):
                schema = response_format["json_schema"].get("schema")
            elif isinstance(response_format.get("schema"), Mapping):
                schema = response_format["schema"]
            if isinstance(schema, Mapping):
                generation_config["responseSchema"] = dict(schema)

        body: dict[str, Any] = {
            "contents": contents,
            "generationConfig": generation_config,
        }
        if system_instruction is not None:
            body["systemInstruction"] = system_instruction
        if tools:
            body["tools"] = [
                {
                    "functionDeclarations": [
                        {
                            "name": t.name,
                            "description": t.description,
                            "parameters": dict(t.parameters) or {"type": "object", "properties": {}},
                        }
                        for t in tools
                    ]
                }
            ]

        _, _, data, latency_ms = await request_json(
            "POST",
            self._endpoint(f"models/{model}:generateContent"),
            headers=headers,
            payload=body,
            timeout_seconds=self.config.timeout_seconds,
            provider=self.provider_name,
            model=model,
            secrets=(api_key,) if api_key else (),
        )
        return self._parse_response(data, model, latency_ms)

    def _parse_response(self, data: Mapping[str, Any], requested_model: str, latency_ms: float) -> Completion:
        candidates = data.get("candidates")
        if not isinstance(candidates, list) or not candidates:
            raise PermanentLLMError(
                f"{self.provider_name} returned no candidates",
                provider=self.provider_name,
                model=requested_model,
            )
        cand = candidates[0] if isinstance(candidates[0], Mapping) else {}
        content_obj = cand.get("content") if isinstance(cand.get("content"), Mapping) else {}
        parts = content_obj.get("parts") if isinstance(content_obj.get("parts"), list) else []

        text_parts: list[str] = []
        tool_calls: list[ToolCall] = []
        for idx, part in enumerate(parts):
            if not isinstance(part, Mapping):
                continue
            if "text" in part and part["text"] is not None:
                text_parts.append(str(part["text"]))
            if isinstance(part.get("functionCall"), Mapping):
                fc = part["functionCall"]
                args = dict(fc.get("args")) if isinstance(fc.get("args"), Mapping) else {}
                tool_calls.append(
                    ToolCall(
                        id=str(fc.get("id") or f"gemini_call_{idx}"),
                        name=str(fc.get("name") or ""),
                        arguments=args,
                        raw_arguments=json.dumps(args),
                    )
                )

        raw_finish = str(cand.get("finishReason") or "STOP").upper()
        if tool_calls:
            finish_reason = "tool_calls"
        elif raw_finish == "MAX_TOKENS":
            finish_reason = "length"
        elif raw_finish == "STOP":
            finish_reason = "stop"
        else:
            finish_reason = raw_finish.lower()

        meta = data.get("usageMetadata") if isinstance(data.get("usageMetadata"), Mapping) else {}
        usage = UsageCost(
            input_tokens=int(meta.get("promptTokenCount") or 0),
            output_tokens=int(meta.get("candidatesTokenCount") or 0),
            cached_tokens=int(meta.get("cachedContentTokenCount") or 0),
            cost_usd=0.0,
            latency_ms=latency_ms,
        )
        return Completion(
            content="".join(text_parts),
            tool_calls=tuple(tool_calls),
            finish_reason=finish_reason,
            model=requested_model,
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
