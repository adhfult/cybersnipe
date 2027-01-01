"""Opt-in CLI setup presets for the fail-closed workspace initializer.

Presets only describe provider metadata, environment variable *names*, and the
single provider/family role assignment for a fresh workspace.  Secret values
are never accepted or written here, and model discovery is strictly limited to
explicit loopback requests.
"""

from __future__ import annotations

import copy
import ipaddress
import json
from collections.abc import Mapping
from typing import Any, Callable, Optional
from urllib.parse import urlsplit, urlunsplit

DEFAULT_LOCAL_BASE_URL = "http://127.0.0.1:8080/v1"
MAX_MODEL_LENGTH = 256


class PresetError(ValueError):
    """Expected, user-facing preset validation or discovery failure."""


PRESETS: dict[str, dict[str, Any]] = {
    "local-llama": {
        "id": "local-llama",
        "label": "Local llama.cpp / OpenAI-compatible server",
        "provider_name": "local_llama_server",
        "type": "openai_compat",
        "base_url": DEFAULT_LOCAL_BASE_URL,
        "family": "llama_cpp",
        "api_key_env": "",
        "local": True,
        "timeout_seconds": 120,
    },
    "openai": {
        "id": "openai",
        "label": "OpenAI",
        "provider_name": "openai",
        "type": "openai_compat",
        "base_url": "https://api.openai.com/v1",
        "family": "openai",
        "api_key_env": "OPENAI_API_KEY",
        "local": False,
        "timeout_seconds": 120,
    },
    "opencode": {
        "id": "opencode",
        "label": "OpenCode",
        "provider_name": "opencode",
        "type": "openai_compat",
        "base_url": "https://opencode.ai/zen/v1",
        "family": "opencode",
        "api_key_env": "OPENCODE_API_KEY",
        "local": False,
        "timeout_seconds": 120,
    },
    "opencode-go": {
        "id": "opencode-go",
        "label": "OpenCode Go",
        "provider_name": "opencode_go",
        "type": "openai_compat",
        "base_url": "https://opencode.ai/zen/go/v1",
        "family": "opencode",
        "api_key_env": "OPENCODE_API_KEY",
        "local": False,
        "timeout_seconds": 120,
    },
    "routerplus": {
        "id": "routerplus",
        "label": "RouterPlus",
        "provider_name": "routerplus",
        "type": "openai_compat",
        "base_url": "https://api.routerplus.com/v1",
        "family": "routerplus",
        "api_key_env": "ROUTERPLUS_API_KEY",
        "local": False,
        "timeout_seconds": 120,
    },
    "deepseek": {
        "id": "deepseek",
        "label": "DeepSeek",
        "provider_name": "deepseek",
        "type": "openai_compat",
        "base_url": "https://api.deepseek.com/v1",
        "family": "deepseek",
        "api_key_env": "DEEPSEEK_API_KEY",
        "local": False,
        "timeout_seconds": 120,
    },
    "openrouter": {
        "id": "openrouter",
        "label": "OpenRouter",
        "provider_name": "openrouter",
        "type": "openai_compat",
        "base_url": "https://openrouter.ai/api/v1",
        "family": "openrouter",
        "api_key_env": "OPENROUTER_API_KEY",
        "local": False,
        "timeout_seconds": 120,
    },
    "anthropic": {
        "id": "anthropic",
        "label": "Anthropic",
        "provider_name": "anthropic",
        "type": "anthropic",
        "base_url": "https://api.anthropic.com",
        "family": "anthropic",
        "api_key_env": "ANTHROPIC_API_KEY",
        "local": False,
        "timeout_seconds": 120,
    },
    "gemini": {
        "id": "gemini",
        "label": "Google Gemini",
        "provider_name": "gemini",
        "type": "gemini",
        "base_url": "https://generativelanguage.googleapis.com",
        "family": "gemini",
        "api_key_env": "GEMINI_API_KEY",
        "local": False,
        "timeout_seconds": 120,
    },
    "custom": {
        "id": "custom",
        "label": "Custom OpenAI-compatible endpoint",
        "provider_name": "custom_openai",
        "type": "openai_compat",
        "base_url": "",
        "family": "custom",
        "api_key_env": "OPENAI_COMPAT_API_KEY",
        "local": False,
        "timeout_seconds": 120,
    },
}

# Canonical order is stable for argparse help, docs and deterministic output.
PRESET_IDS: tuple[str, ...] = tuple(PRESETS)
PRESET_ALIASES: dict[str, str] = {
    "local_llama": "local-llama",
    "local-llama-cpp": "local-llama",
    "opencode_go": "opencode-go",
    "openai-compat": "custom",
    "openai_compat": "custom",
    "openai-compatible": "custom",
}


def normalize_preset_id(raw: str) -> str:
    """Return a canonical preset id or raise ``PresetError``."""
    text = str(raw or "").strip()
    if not text:
        raise PresetError("preset must not be empty")
    lowered = text.lower()
    canonical = PRESET_ALIASES.get(lowered, lowered)
    if canonical not in PRESETS:
        choices = ", ".join(PRESET_IDS)
        raise PresetError(f"unknown setup preset {raw!r}; choose one of: {choices}")
    return canonical


def preset_ids() -> tuple[str, ...]:
    return PRESET_IDS


def preset_api_key_env(preset_id: str) -> str:
    """Return the env var name for a preset (empty for keyless local presets)."""
    canonical = normalize_preset_id(preset_id)
    return str(PRESETS[canonical]["api_key_env"])


def _clean_model(raw: Any) -> str:
    text = str(raw or "").strip()
    if not text:
        return ""
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        raise PresetError("model name must be a single printable line")
    if len(text) > MAX_MODEL_LENGTH:
        raise PresetError(f"model name is too long (maximum {MAX_MODEL_LENGTH} characters)")
    return text


def _is_loopback_host(host: str) -> bool:
    cleaned = str(host or "").strip().lower().strip("[]")
    if cleaned in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        return ipaddress.ip_address(cleaned).is_loopback
    except ValueError:
        return False


def _validated_url(raw: str, *, label: str = "base_url") -> tuple[str, Any]:
    text = str(raw or "").strip()
    if not text:
        raise PresetError(f"{label} must not be empty")
    if any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in text):
        raise PresetError(f"{label} must be a single URL without whitespace")
    try:
        parsed = urlsplit(text)
    except ValueError:
        raise PresetError(f"invalid {label}") from None
    if parsed.username or parsed.password:
        raise PresetError(f"{label} must not contain credentials; use an environment variable for keys")
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise PresetError(f"{label} must use http:// or https:// and include a host: {text!r}")
    try:
        parsed.port
    except ValueError:
        raise PresetError(f"{label} has an invalid port: {text!r}") from None
    if parsed.query or parsed.fragment:
        raise PresetError(f"{label} must not include a query string or fragment")
    normalized = text.rstrip("/")
    parsed = urlsplit(normalized)
    return normalized, parsed


def _derive_health_url(base_url: str) -> str:
    parsed = urlsplit(base_url)
    path = parsed.path.rstrip("/")
    if path.endswith("/v1"):
        path = path[:-3]
    root = urlunsplit((parsed.scheme, parsed.netloc, path, "", "")).rstrip("/")
    return f"{root}/health"


def _snippet(value: Any, *, limit: int = 200) -> str:
    text = str(value or "").replace("\r", " ").replace("\n", " ").replace("\x00", " ")
    text = " ".join(text.split())
    if len(text) > limit:
        text = text[: max(0, limit - 3)].rstrip() + "..."
    return text


def discover_local_models(
    base_url: str,
    *,
    api_key: str = "",
    timeout: float = 5.0,
    allow_remote: bool = False,
) -> dict[str, Any]:
    """Lazy wrapper around the local model discovery helper.

    Keeping this as a module-level function makes it easy to patch in tests
    while still avoiding importing the LLM stack for plain ``setup --dry-run``.
    """
    from bounty_hunter.llm.pricing import discover_local_models as _discover

    return _discover(
        base_url,
        api_key=api_key,
        timeout=timeout,
        allow_remote=allow_remote,
    )


def _default_discovery_fn() -> Callable[..., dict[str, Any]]:
    return discover_local_models


def build_preset_plan(
    raw_preset: str,
    *,
    model: Optional[str] = None,
    base_url: Optional[str] = None,
    discover_local: bool = False,
    timeout: float = 5.0,
    discovery_fn: Optional[Callable[..., dict[str, Any]]] = None,
) -> dict[str, Any]:
    """Validate preset arguments and optionally discover a loopback model.

    This function never writes files.  Discovery only happens when
    ``discover_local`` is explicitly true and is refused for non-loopback hosts.
    """
    preset_id = normalize_preset_id(raw_preset)
    spec = copy.deepcopy(PRESETS[preset_id])

    explicit_model = _clean_model(model)
    raw_base = str(base_url or "").strip()

    if preset_id == "custom" and not raw_base:
        raise PresetError(
            "preset 'custom' requires --base-url (for example https://your-endpoint.example.com/v1)"
        )

    if raw_base:
        cleaned_base, parsed = _validated_url(raw_base)
    else:
        cleaned_base, parsed = _validated_url(spec["base_url"])

    is_local_preset = bool(spec["local"])
    if is_local_preset and not _is_loopback_host(parsed.hostname or ""):
        raise PresetError(
            "preset 'local-llama' requires a loopback --base-url "
            "(127.0.0.1, ::1, or localhost); use --preset custom for a remote endpoint"
        )

    if discover_local:
        if not _is_loopback_host(parsed.hostname or ""):
            host = parsed.hostname or cleaned_base
            raise PresetError(
                f"refusing non-loopback model discovery for host {host!r}; "
                "setup only discovers models on 127.0.0.1, ::1, or localhost"
            )

    discovered_models: list[str] = []
    if discover_local:
        if discovery_fn is None:
            discovery_fn = _default_discovery_fn()
        try:
            result = discovery_fn(cleaned_base, allow_remote=False)
        except Exception as exc:  # noqa: BLE001 - never leak a traceback or secrets
            raise PresetError(
                f"local model discovery failed for {cleaned_base} ({type(exc).__name__}); "
                "start a local llama.cpp/OpenAI-compatible server, verify --base-url, "
                "or pass --model explicitly"
            ) from None
        if not isinstance(result, Mapping):
            raise PresetError(
                f"local model discovery failed for {cleaned_base}; pass --model explicitly"
            )
        if not result.get("ok"):
            detail = _snippet(result.get("error") or "request failed")
            raise PresetError(
                f"local model discovery failed for {cleaned_base}: {detail}. "
                "Start a local llama.cpp/OpenAI-compatible server, verify --base-url, "
                "or pass --model explicitly"
            )
        raw_ids = result.get("model_ids")
        if not isinstance(raw_ids, (list, tuple)):
            raw_models = result.get("models")
            if isinstance(raw_models, (list, tuple)):
                raw_ids = [
                    item.get("id") if isinstance(item, Mapping) else item
                    for item in raw_models
                ]
            else:
                raw_ids = []
        valid_ids: list[str] = []
        for raw_id in raw_ids:
            if not isinstance(raw_id, str):
                continue
            candidate = raw_id.strip()
            if not candidate or any(ord(ch) < 32 or ord(ch) == 127 for ch in candidate):
                continue
            if len(candidate) > MAX_MODEL_LENGTH:
                continue
            if candidate not in valid_ids:
                valid_ids.append(candidate)
        discovered_models = sorted(valid_ids)
        if not discovered_models and not explicit_model:
            raise PresetError(
                f"local model discovery found no models at {cleaned_base}; "
                "start/load a model on the local server or pass --model explicitly"
            )

    chosen_model = explicit_model
    if not chosen_model:
        if discover_local and discovered_models:
            chosen_model = discovered_models[0]
        elif preset_id == "local-llama":
            raise PresetError(
                "preset 'local-llama' requires --model or --discover-local "
                "(for example: --discover-local --base-url http://127.0.0.1:8080/v1)"
            )
        else:
            raise PresetError(
                f"preset {preset_id!r} requires --model (for example: --model <model-id>)"
            )

    provider: dict[str, Any] = {
        "type": spec["type"],
        "base_url": cleaned_base,
    }
    health_url = ""
    if is_local_preset:
        health_url = _derive_health_url(cleaned_base)
        provider["health_url"] = health_url
    provider["api_key_env"] = spec["api_key_env"]
    provider["family"] = spec["family"]
    provider["local"] = bool(spec["local"])
    provider["timeout_seconds"] = int(spec["timeout_seconds"])

    family = str(spec["family"])
    warnings = [
        (
            f"single-provider preset {preset_id!r} assigns family {family!r} to both researcher and "
            "reviewer; reviewer.exclude_family_of_role was omitted from config/routing.yaml, but the "
            "reviewer stage enforces independent cross-family review and will fail closed until a "
            "second provider family is assigned to reviewer."
        )
    ]
    next_steps: list[str] = []
    if preset_id == "local-llama":
        next_steps.append(
            f"Start llama.cpp llama-server (or another OpenAI-compatible local server) at {cleaned_base} "
            f"and verify health at {health_url}; no API key is required for local-llama."
        )
    elif spec["api_key_env"]:
        next_steps.append(
            f"Set {spec['api_key_env']} in a private workspace .env file (mode 0600) or export it in "
            "your shell; .env.example lists the variable name only (never commit real values)."
        )
    if discovered_models:
        if len(discovered_models) > 1:
            next_steps.append(
                f"Discovered local models at {cleaned_base}: {', '.join(discovered_models)} "
                f"(reported in sorted order; selected {chosen_model!r}). Edit config/routing.yaml "
                "to choose another model if needed."
            )
        else:
            next_steps.append(
                f"Discovered local model at {cleaned_base}: {discovered_models[0]}."
            )
    next_steps.append(
        "Independent cross-family review needs a second provider: add another provider family and "
        "assign it to reviewer in config/routing.yaml, then optionally restore "
        "reviewer.exclude_family_of_role: researcher."
    )

    return {
        "preset": preset_id,
        "label": spec["label"],
        "provider_name": spec["provider_name"],
        "provider": provider,
        "model": chosen_model,
        "base_url": cleaned_base,
        "health_url": health_url,
        "api_key_env": str(spec["api_key_env"]),
        "local": is_local_preset,
        "discovered_models": discovered_models,
        "warnings": warnings,
        "next_steps": next_steps,
    }


def _load_template(text: str) -> dict[str, Any]:
    try:
        import yaml  # type: ignore[import-untyped]
    except ImportError:
        from .config_io import _stdlib_yaml_load

        data = _stdlib_yaml_load(text)
    else:
        try:
            data = yaml.safe_load(text)
        except Exception:
            raise PresetError("invalid routing example config for preset generation") from None
    if data is None:
        data = {}
    if not isinstance(data, Mapping):
        raise PresetError("routing example config must be a mapping")
    return copy.deepcopy(dict(data))


def _dump_template(config: Mapping[str, Any]) -> str:
    try:
        import yaml  # type: ignore[import-untyped]
    except ImportError:
        # JSON is valid YAML and is understood by config_io's stdlib fallback.
        return json.dumps(config, indent=2, ensure_ascii=False) + "\n"

    class _IndentDumper(yaml.SafeDumper):
        def increase_indent(self, flow: bool = False, indentless: bool = False):  # type: ignore[override]
            return super().increase_indent(flow, False)

    return yaml.dump(
        config,
        Dumper=_IndentDumper,
        sort_keys=False,
        allow_unicode=True,
        default_flow_style=False,
        indent=2,
    )


def build_preset_routing_yaml(template_bytes: bytes, plan: Mapping[str, Any]) -> bytes:
    """Return routing YAML bytes with the preset provider and role assignments.

    ``second_opinion`` is left unassigned.  The single provider is assigned to
    every other defined role; the reviewer's ``exclude_family_of_role``
    constraint is removed because one provider shares one model family with the
    researcher (an explicit warning/next step is emitted by the caller).
    """
    try:
        text = template_bytes.decode("utf-8")
    except (AttributeError, UnicodeDecodeError):
        raise PresetError("routing example config must be UTF-8") from None
    config = _load_template(text)
    provider_name = str(plan.get("provider_name") or "").strip()
    model = str(plan.get("model") or "").strip()
    provider = plan.get("provider")
    if not provider_name or not model or not isinstance(provider, Mapping):
        raise PresetError("preset plan is incomplete")

    config["providers"] = {provider_name: copy.deepcopy(dict(provider))}
    roles = config.get("roles")
    if not isinstance(roles, Mapping) or not roles:
        raise PresetError("routing example config has no roles to assign")

    assigned_roles: dict[str, Any] = {}
    for raw_name, raw_role in roles.items():
        role_name = str(raw_name)
        entry = copy.deepcopy(dict(raw_role)) if isinstance(raw_role, Mapping) else {}
        if role_name == "second_opinion":
            for key in ("provider", "model", "family", "candidates", "fallbacks"):
                entry.pop(key, None)
        else:
            entry["provider"] = provider_name
            entry["model"] = model
            if role_name == "reviewer":
                entry.pop("exclude_family_of_role", None)
        assigned_roles[role_name] = entry
    config["roles"] = assigned_roles

    preset_id = _snippet(plan.get("preset") or "", limit=64)
    body = _dump_template(config)
    if body.startswith("{"):
        # The stdlib YAML fallback detects JSON by its opening brace, so keep
        # JSON output comment-free for compatibility.
        return body.encode("utf-8")
    header = [
        f"# Generated by CyberSnipe setup --preset {preset_id}.",
        "# Single-provider preset: reviewer.exclude_family_of_role was omitted, but independent",
        "# cross-family review still requires a second provider family (reviewer fails closed until",
        "# one is assigned). second_opinion is intentionally unassigned.",
        "# Only environment variable names appear here; never put API keys in YAML.",
        "",
    ]
    return ("\n".join(header) + body).encode("utf-8")
