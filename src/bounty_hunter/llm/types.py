"""Frozen normalized LLM contracts shared across providers, router, and harnesses."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Mapping, Optional


@dataclass(frozen=True)
class ToolDef:
    """Provider-neutral tool schema exposed to an LLM."""

    name: str
    description: str
    parameters: Mapping[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "parameters": dict(self.parameters),
        }


@dataclass(frozen=True)
class ToolCall:
    """Normalized tool invocation emitted by any LLM provider."""

    id: str
    name: str
    arguments: Mapping[str, Any] = field(default_factory=dict)
    raw_arguments: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "arguments": dict(self.arguments),
            "raw_arguments": self.raw_arguments,
        }


@dataclass(frozen=True)
class ChatMessage:
    """Normalized chat message across OpenAI-compat, Anthropic, Gemini, and LiteLLM."""

    role: str
    content: str = ""
    name: Optional[str] = None
    tool_call_id: Optional[str] = None
    tool_calls: tuple[ToolCall, ...] = ()
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"role": self.role, "content": self.content}
        if self.name is not None:
            out["name"] = self.name
        if self.tool_call_id is not None:
            out["tool_call_id"] = self.tool_call_id
        if self.tool_calls:
            out["tool_calls"] = [tc.to_dict() for tc in self.tool_calls]
        if self.metadata:
            out["metadata"] = dict(self.metadata)
        return out


@dataclass(frozen=True)
class UsageCost:
    """Token counts, latency, and USD cost for a single LLM call."""

    input_tokens: int = 0
    output_tokens: int = 0
    cached_tokens: int = 0
    cost_usd: float = 0.0
    latency_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class Completion:
    """Normalized LLM completion response."""

    content: str = ""
    tool_calls: tuple[ToolCall, ...] = ()
    finish_reason: str = "stop"
    model: str = ""
    provider: str = ""
    family: str = ""
    usage: UsageCost = field(default_factory=UsageCost)
    raw: Mapping[str, Any] = field(default_factory=dict)
    reasoning: str = ""

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "content": self.content,
            "tool_calls": [tc.to_dict() for tc in self.tool_calls],
            "finish_reason": self.finish_reason,
            "model": self.model,
            "provider": self.provider,
            "family": self.family,
            "usage": self.usage.to_dict(),
        }
        if self.reasoning:
            out["reasoning"] = self.reasoning
        return out


@dataclass(frozen=True)
class ProviderConfig:
    """Configuration for a local (e.g. llama-server) or cloud LLM provider."""

    name: str
    provider_type: str
    base_url: str
    family: str
    api_key_env: str = ""
    local: bool = False
    health_url: str = ""
    timeout_seconds: float = 120.0
    headers: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class LLMRoute:
    """Role-to-model assignment and escalation/family-exclusion policy."""

    role: str
    provider: str
    model: str
    family: str = ""
    temperature: float = 0.1
    max_tokens: Optional[int] = None
    escalate_to: Optional[str] = None
    exclude_family_of_role: Optional[str] = None
    min_distinct_families: int = 1
