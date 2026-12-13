"""Provider-agnostic LLM routing and normalized message/tool contracts."""

from bounty_hunter.llm.cost_tracker import BudgetCaps, CostTracker
from bounty_hunter.llm.providers import (
    AnthropicProvider,
    AuthLLMError,
    BudgetExceededError,
    GeminiProvider,
    LLMError,
    LLMProvider,
    LiteLLMProvider,
    OpenAICompatProvider,
    PermanentLLMError,
    TransientLLMError,
)
from bounty_hunter.llm.router import (
    CircuitBreaker,
    FamilyExclusionError,
    InsufficientConsensusError,
    LLMRouter,
    RouteCandidate,
    build_provider,
)
from bounty_hunter.llm.types import (
    ChatMessage,
    Completion,
    LLMRoute,
    ProviderConfig,
    ToolCall,
    ToolDef,
    UsageCost,
)

__all__ = [
    "AnthropicProvider",
    "AuthLLMError",
    "BudgetCaps",
    "BudgetExceededError",
    "ChatMessage",
    "CircuitBreaker",
    "Completion",
    "CostTracker",
    "FamilyExclusionError",
    "GeminiProvider",
    "InsufficientConsensusError",
    "LLMError",
    "LLMProvider",
    "LLMRoute",
    "LLMRouter",
    "LiteLLMProvider",
    "OpenAICompatProvider",
    "PermanentLLMError",
    "ProviderConfig",
    "RouteCandidate",
    "ToolCall",
    "ToolDef",
    "TransientLLMError",
    "UsageCost",
    "build_provider",
]
