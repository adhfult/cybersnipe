"""Public compatibility imports. Load adapters only on explicit access."""

from importlib import import_module

_EXPORTS = {
    "AnthropicProvider": "providers",
    "AuthLLMError": "providers",
    "BudgetCaps": "cost_tracker",
    "BudgetExceededError": "providers",
    "ChatMessage": "types",
    "CircuitBreaker": "router",
    "Completion": "types",
    "CostTracker": "cost_tracker",
    "FamilyExclusionError": "router",
    "GeminiProvider": "providers",
    "InsufficientConsensusError": "router",
    "LLMError": "providers",
    "LLMProvider": "providers",
    "LLMRoute": "types",
    "LLMRouter": "router",
    "LiteLLMProvider": "providers",
    "OpenAICompatProvider": "providers",
    "PermanentLLMError": "providers",
    "ProviderConfig": "types",
    "RouteCandidate": "router",
    "ToolCall": "types",
    "ToolDef": "types",
    "TransientLLMError": "providers",
    "UsageCost": "types",
    "build_provider": "router",
}

__all__ = list(_EXPORTS)


def __getattr__(name: str):
    if name not in _EXPORTS:
        raise AttributeError(name)
    value = getattr(import_module("." + _EXPORTS[name], __name__), name)
    globals()[name] = value
    return value


def __dir__():
    return sorted(set(globals()) | set(__all__))
