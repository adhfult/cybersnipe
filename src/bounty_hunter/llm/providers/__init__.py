"""LLM provider adapter registry and exports."""

from bounty_hunter.llm.providers.anthropic import AnthropicProvider
from bounty_hunter.llm.providers.base import (
    AuthLLMError,
    BudgetExceededError,
    LLMError,
    LLMProvider,
    PermanentLLMError,
    TransientLLMError,
)
from bounty_hunter.llm.providers.gemini import GeminiProvider
from bounty_hunter.llm.providers.litellm import LiteLLMProvider
from bounty_hunter.llm.providers.openai_compat import OpenAICompatProvider

__all__ = [
    "AnthropicProvider",
    "AuthLLMError",
    "BudgetExceededError",
    "GeminiProvider",
    "LLMError",
    "LLMProvider",
    "LiteLLMProvider",
    "OpenAICompatProvider",
    "PermanentLLMError",
    "TransientLLMError",
]
