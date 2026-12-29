"""Versioned, offline provider declarations. These claims never grant permissions."""

from dataclasses import dataclass
from typing import Mapping


@dataclass(frozen=True)
class ProviderCapabilities:
    local: bool | None = None
    structured_output: bool | None = None
    streaming: bool | None = None
    cancellation: bool | None = None
    usage_reporting: bool | None = None
    context_limit: int | None = None
    data_residency: str = "unknown"
    authentication: str = "unknown"
    version: int = 1

    @classmethod
    def parse(cls, config: Mapping) -> "ProviderCapabilities":
        if not isinstance(config, Mapping):
            raise ValueError("expected a provider mapping")
        declared = config.get("capabilities", {})
        if not isinstance(declared, Mapping):
            raise ValueError("expected a capability mapping")
        flags = {"structured_output", "streaming", "cancellation", "usage_reporting"}
        if declared.keys() - flags - {"context_limit", "data_residency", "authentication", "version"}:
            raise ValueError("unknown provider capability")
        version = declared.get("version", 1)
        if type(version) is not int or version != 1:
            raise ValueError("unsupported provider capability version")
        if "local" in config and type(config["local"]) is not bool:
            raise ValueError("local must be boolean")
        for flag in flags & declared.keys():
            if type(declared[flag]) is not bool:
                raise ValueError("capability flags must be boolean")
        if "context_limit" in declared:
            limit = declared["context_limit"]
            if type(limit) is not int or limit <= 0:
                raise ValueError("context limit must be a positive integer")
        location = declared.get("data_residency", "unknown")
        if location not in ("local", "remote", "unknown"):
            raise ValueError("invalid data residency")
        if location != "unknown" and "local" in config and config["local"] != (location == "local"):
            raise ValueError("inconsistent location declarations")
        if declared.get("authentication", "unknown") not in ("environment", "none", "managed", "unknown"):
            raise ValueError("invalid authentication method")
        return cls(local=config.get("local"), **declared)


def capability_counts(routing: Mapping) -> dict[str, int]:
    """Return counts only, never endpoints, identities or credentials."""
    providers = routing.get("providers", {})
    if not isinstance(providers, Mapping):
        raise ValueError("expected providers mapping")
    specs = [ProviderCapabilities.parse(p) for p in providers.values()]
    return {
        "declared": len(specs),
        "local": sum(s.local is True for s in specs),
        "remote": sum(s.local is False for s in specs),
        "unspecified": sum(s.local is None for s in specs),
        "usage_reporting": sum(s.usage_reporting is True for s in specs),
    }
