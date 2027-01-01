"""Shared, offline-safe token pricing and local model discovery helpers.

All rates are per million tokens unless a ``RateCard`` explicitly sets
``per_million=False``.  Invalid pricing fails closed (is ignored or returns
``None``) and nothing here performs network price lookups or guesses prices
from environment variables.
"""

from __future__ import annotations

import json
import math
import os
from collections.abc import Mapping
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
import stat
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Optional

from bounty_hunter import __version__

DEFAULT_USER_AGENT = f"CyberSnipe/{__version__}"
MAX_RATE_CARD_BYTES = 1024 * 1024
MAX_DISCOVERY_BYTES = 2 * 1024 * 1024
_MISSING = object()


@dataclass(frozen=True, eq=False)
class RateCard:
    """Per-million-token prices for a model, with optional cached input rate."""

    input: float
    output: float
    cached_input: Optional[float] = None
    per_million: bool = True

    def __getitem__(self, key: str) -> float:
        if key in ("input", "input_per_million"):
            return self.input
        if key in ("output", "output_per_million"):
            return self.output
        if key in ("cached_input", "cached_input_per_million", "cache_read", "cache_read_per_million"):
            return self.input if self.cached_input is None else self.cached_input
        raise KeyError(key)

    def get(self, key: str, default: Any = None) -> Any:
        try:
            return self[key]
        except KeyError:
            return default

    def __contains__(self, key: object) -> bool:
        return key in {
            "input",
            "input_per_million",
            "output",
            "output_per_million",
            "cached_input",
            "cached_input_per_million",
            "cache_read",
            "cache_read_per_million",
        }

    def __eq__(self, other: object) -> bool:
        if isinstance(other, RateCard):
            return (
                self.input == other.input
                and self.output == other.output
                and self.cached_input == other.cached_input
                and self.per_million == other.per_million
            )
        if isinstance(other, (list, tuple)) and self.cached_input is None and self.per_million and len(other) == 2:
            return (self.input, self.output) == (other[0], other[1])
        if isinstance(other, Mapping):
            parsed = parse_rate_card(other)
            return parsed is not None and self == parsed
        return NotImplemented

    def __hash__(self) -> int:
        return hash((self.input, self.output, self.cached_input, self.per_million))


def _nonnegative_number(raw: Any) -> Optional[float]:
    if isinstance(raw, bool):
        return None
    if isinstance(raw, (int, float, Decimal)):
        try:
            value = float(raw)
        except (TypeError, ValueError, OverflowError):
            return None
    elif isinstance(raw, str):
        text = raw.strip()
        if not text:
            return None
        try:
            value = float(text)
        except ValueError:
            return None
    else:
        return None
    if not math.isfinite(value) or value < 0.0:
        return None
    return value


def _alias_lookup(mapping: Mapping[str, Any], aliases: tuple[str, ...]) -> Any:
    for alias in aliases:
        if alias in mapping:
            return mapping[alias]
    return _MISSING


def parse_rate_card(value: Any) -> Optional[RateCard]:
    """Parse a list/tuple/mapping/RateCard into a validated ``RateCard``.

    Invalid, negative, non-finite, boolean, or incomplete values return ``None``.
    """
    if isinstance(value, RateCard):
        if not isinstance(value.per_million, bool):
            return None
        incoming = _nonnegative_number(value.input)
        outgoing = _nonnegative_number(value.output)
        cached = None if value.cached_input is None else _nonnegative_number(value.cached_input)
        if incoming is None or outgoing is None or (value.cached_input is not None and cached is None):
            return None
        return RateCard(incoming, outgoing, cached, value.per_million)

    if isinstance(value, (list, tuple)):
        if len(value) != 2:
            return None
        incoming = _nonnegative_number(value[0])
        outgoing = _nonnegative_number(value[1])
        if incoming is None or outgoing is None:
            return None
        return RateCard(incoming, outgoing, None, True)

    if isinstance(value, Mapping):
        raw_in = _alias_lookup(value, ("input", "input_per_million"))
        raw_out = _alias_lookup(value, ("output", "output_per_million"))
        if raw_in is _MISSING or raw_out is _MISSING:
            return None
        incoming = _nonnegative_number(raw_in)
        outgoing = _nonnegative_number(raw_out)
        if incoming is None or outgoing is None:
            return None
        per_million = value.get("per_million", True)
        if not isinstance(per_million, bool):
            return None
        raw_cached = _alias_lookup(
            value,
            ("cached_input", "cached_input_per_million", "cache_read", "cache_read_per_million"),
        )
        cached: Optional[float]
        if raw_cached is _MISSING or raw_cached is None:
            cached = None
        else:
            cached = _nonnegative_number(raw_cached)
            if cached is None:
                return None
        return RateCard(incoming, outgoing, cached, per_million)

    return None


parse_pricing_value = parse_rate_card


def normalize_pricing(mapping: Any) -> dict[str, RateCard]:
    """Normalize a pricing mapping, dropping invalid entries (fail closed)."""
    if not isinstance(mapping, Mapping):
        return {}
    normalized: dict[str, RateCard] = {}
    for raw_key, raw_value in mapping.items():
        if not isinstance(raw_key, str):
            key = str(raw_key)
        else:
            key = raw_key
        card = parse_rate_card(raw_value)
        if card is not None:
            normalized[key] = card
    return normalized


def storage_pricing(mapping: Any) -> dict[str, RateCard | tuple[float, float]]:
    """Normalize pricing while retaining legacy ``(input, output)`` tuples when lossless."""
    stored: dict[str, RateCard | tuple[float, float]] = {}
    for key, card in normalize_pricing(mapping).items():
        if card.cached_input is None and card.per_million:
            stored[key] = (card.input, card.output)
        else:
            stored[key] = card
    return stored


def pricing_keys(provider: str, model: str) -> tuple[str, ...]:
    """Return lookup keys in precedence order with provider-qualified keys first."""
    prov = str(provider or "").strip()
    mod = str(model or "").strip()
    bare = mod
    if prov and mod.startswith(prov + "/"):
        bare = mod[len(prov) + 1 :]
    candidates: list[str] = []
    if prov and mod:
        candidates.extend(
            (
                f"{prov}/{mod}",
                f"{prov}:{mod}",
                f"{prov}/{bare}",
                f"{prov}:{bare}",
            )
        )
    if mod:
        candidates.append(mod)
    if bare:
        candidates.append(bare)
    seen: set[str] = set()
    ordered: list[str] = []
    for key in candidates:
        if key and key not in seen:
            seen.add(key)
            ordered.append(key)
    return tuple(ordered)


def lookup_rate(pricing: Any, provider: str, model: str) -> Optional[RateCard]:
    """Find and parse the highest-precedence rate for a provider/model pair."""
    if not isinstance(pricing, Mapping):
        return None
    for key in pricing_keys(provider, model):
        if key in pricing:
            # Fail closed on an explicitly configured but invalid winning key.
            return parse_rate_card(pricing[key])
    return None


def estimate_tokens_cost(
    rate: Any,
    input_tokens: int,
    output_tokens: int,
    cached_tokens: int = 0,
) -> Optional[float]:
    """Estimate USD cost, treating cached input as a subset clamped to input tokens."""
    card = parse_rate_card(rate)
    if card is None:
        return None
    counts: list[float] = []
    for raw in (input_tokens, output_tokens, cached_tokens):
        if isinstance(raw, bool) or not isinstance(raw, (int, float, Decimal)):
            return None
        try:
            value = float(raw)
        except (TypeError, ValueError, OverflowError):
            return None
        if not math.isfinite(value) or value < 0.0:
            return None
        counts.append(value)
    inputs, outputs, cached = counts
    cached = min(cached, inputs)
    cached_rate = card.input if card.cached_input is None else card.cached_input
    total = (inputs - cached) * card.input + cached * cached_rate + outputs * card.output
    divisor = 1_000_000.0 if card.per_million else 1.0
    return total / divisor


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate rate card key")
        result[key] = value
    return result


def _read_rate_card_bytes(path: Path) -> bytes:
    p = Path(path).expanduser()
    try:
        if p.is_symlink():
            raise ValueError(f"refusing symlink rate card file: {p}")
    except OSError:
        raise ValueError("unable to inspect rate card file") from None
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(p, flags)
    except OSError:
        raise ValueError(f"rate card file is missing or unreadable: {p}") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("rate card path must be a regular file")
        if info.st_size > MAX_RATE_CARD_BYTES:
            raise ValueError("rate card file is too large")
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            raw = handle.read(MAX_RATE_CARD_BYTES + 1)
    finally:
        if fd >= 0:
            os.close(fd)
    if len(raw) > MAX_RATE_CARD_BYTES:
        raise ValueError("rate card file is too large")
    return raw


def _decode_rate_card(raw: bytes, suffix: str) -> Mapping[str, Any]:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("rate card file must be UTF-8") from None
    try:
        if suffix.lower() == ".json":
            data = json.loads(text, object_pairs_hook=_unique_pairs)
        else:
            try:
                import yaml  # type: ignore[import-untyped]
            except ImportError:
                from bounty_hunter.core.config_io import _stdlib_yaml_load

                data = _stdlib_yaml_load(text)
            else:
                class StrictLoader(yaml.SafeLoader):
                    def construct_mapping(self, node, deep=False):
                        return _unique_pairs(self.construct_pairs(node, deep=deep))

                data = yaml.load(text, Loader=StrictLoader)
    except ValueError:
        raise
    except Exception:
        raise ValueError("invalid rate card file") from None
    if data is None:
        data = {}
    if not isinstance(data, Mapping):
        raise ValueError("rate card file must contain a mapping")
    return data


class LoadedRateCard(dict):
    """Structured rate-card result with convenient direct model lookups."""

    def __init__(self, pricing: Mapping[str, RateCard], *, as_of: str, source: str) -> None:
        super().__init__(
            pricing_per_million=dict(pricing),
            as_of=as_of,
            source=source,
        )
        self._pricing = self["pricing_per_million"]

    @property
    def pricing_per_million(self) -> dict[str, RateCard]:
        return self._pricing

    @property
    def pricing(self) -> dict[str, RateCard]:
        return self._pricing

    @property
    def as_of(self) -> str:
        return self["as_of"]

    @property
    def source(self) -> str:
        return self["source"]

    @property
    def path(self) -> str:
        return self["source"]

    def __getitem__(self, key: str) -> Any:
        if key == "pricing":
            return self._pricing
        try:
            return super().__getitem__(key)
        except KeyError:
            if key in self._pricing:
                return self._pricing[key]
            raise

    def get(self, key: str, default: Any = None) -> Any:
        try:
            return self[key]
        except KeyError:
            return default

    def __contains__(self, key: object) -> bool:
        return super().__contains__(key) or (isinstance(key, str) and key in self._pricing)


def load_rate_card_file(path: Path | str) -> LoadedRateCard:
    """Load an explicit offline JSON/YAML rate card file safely.

    Supports ``{pricing_per_million: {...}, as_of: ...}`` or a direct pricing
    mapping.  Symlinks, non-regular files, oversized files, and malformed
    documents are rejected.  No network requests are made.
    """
    p = Path(path).expanduser()
    raw = _read_rate_card_bytes(p)
    data = _decode_rate_card(raw, p.suffix)
    if "pricing_per_million" in data:
        raw_pricing = data["pricing_per_million"]
        if not isinstance(raw_pricing, Mapping):
            raise ValueError("pricing_per_million must be a mapping")
    else:
        raw_pricing = {
            key: value
            for key, value in data.items()
            if key not in ("as_of", "source", "version", "updated_at")
        }
    as_of_raw = data.get("as_of", "")
    as_of = "" if as_of_raw is None else str(as_of_raw).strip()
    if len(as_of) > 128:
        as_of = as_of[:128]
    return LoadedRateCard(normalize_pricing(raw_pricing), as_of=as_of, source=str(p))


def _extract_rate_card_pricing(value: Any) -> Any:
    if (
        isinstance(value, Mapping)
        and "pricing_per_million" in value
        and isinstance(value["pricing_per_million"], Mapping)
    ):
        return value["pricing_per_million"]
    return value


def merge_pricing(config_pricing: Any, rate_card_pricing: Any) -> dict[str, RateCard]:
    """Merge offline rate card prices with explicit config prices winning."""
    merged: dict[str, RateCard] = {}
    card_source = _extract_rate_card_pricing(rate_card_pricing)
    if isinstance(card_source, Mapping):
        merged.update(normalize_pricing(card_source))
    config_source = _extract_rate_card_pricing(config_pricing)
    if isinstance(config_source, Mapping):
        for raw_key, raw_value in config_source.items():
            key = raw_key if isinstance(raw_key, str) else str(raw_key)
            card = parse_rate_card(raw_value)
            if card is None:
                # An explicit invalid override must not silently inherit a rate card price.
                merged.pop(key, None)
            else:
                merged[key] = card
    return merged


def pricing_source_info(
    pricing: Any = None,
    *,
    source: Optional[str] = None,
    as_of: Any = None,
    rate_card_path: Optional[Path | str] = None,
) -> dict[str, Any]:
    """Return a small, non-sensitive description of configured pricing sources."""
    info_source = str(source or "")
    info_as_of = as_of
    raw_pricing: Any = pricing if pricing is not None else {}
    if (
        isinstance(raw_pricing, Mapping)
        and "pricing_per_million" in raw_pricing
        and isinstance(raw_pricing["pricing_per_million"], Mapping)
    ):
        container = raw_pricing
        raw_pricing = container["pricing_per_million"]
        if not info_source:
            info_source = str(container.get("source") or container.get("path") or "")
        if info_as_of is None:
            info_as_of = container.get("as_of")
    if rate_card_path is not None and not info_source:
        info_source = str(rate_card_path)
    normalized = normalize_pricing(raw_pricing if isinstance(raw_pricing, Mapping) else {})
    return {
        "configured": bool(normalized),
        "model_count": len(normalized),
        "source": info_source,
        "as_of": "" if info_as_of in (None, "") else str(info_as_of),
    }


def _is_loopback_host(host: str) -> bool:
    cleaned = str(host or "").strip().lower().strip("[]")
    if cleaned in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        import ipaddress

        return ipaddress.ip_address(cleaned).is_loopback
    except ValueError:
        return False


def _display_base_url(parsed: urllib.parse.ParseResult) -> str:
    host = parsed.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    try:
        port = parsed.port
    except ValueError:
        port = None
    netloc = host + (f":{port}" if port else "")
    return urllib.parse.urlunparse((parsed.scheme, netloc, parsed.path, "", "", ""))


def _discovery_result(
    base_url: str,
    *,
    ok: bool,
    error: str = "",
    models_url: str = "",
    models: Optional[list[dict[str, Any]]] = None,
    context_length: Optional[int] = None,
    source: str = "",
) -> dict[str, Any]:
    items = models or []
    return {
        "ok": ok,
        "base_url": base_url,
        "models_url": models_url,
        "models": items,
        "model_ids": [item["id"] for item in items],
        "context_length": context_length,
        "source": source,
        "error": error,
    }


def _positive_int(raw: Any) -> Optional[int]:
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        return None
    try:
        value = int(raw)
    except (TypeError, ValueError, OverflowError):
        return None
    if value <= 0 or float(raw) != value:
        return None
    return value


def _http_get_json(
    url: str,
    *,
    headers: Mapping[str, str],
    timeout: float,
    max_bytes: int = MAX_DISCOVERY_BYTES,
) -> Any:
    req = urllib.request.Request(url, headers=dict(headers), method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as response:
            status_attr = getattr(response, "status", None)
            status = int(response.getcode() if status_attr is None else status_attr)
            raw = response.read(max_bytes + 1)
    except urllib.error.HTTPError as exc:
        raise ValueError(f"HTTP {int(exc.code)}") from None
    except (urllib.error.URLError, TimeoutError, OSError):
        raise ValueError("request failed") from None
    if status >= 400:
        raise ValueError(f"HTTP {status}")
    if len(raw) > max_bytes:
        raise ValueError("response too large")
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ValueError("invalid JSON response") from None


def _parse_model_list(data: Any) -> Optional[list[dict[str, Any]]]:
    if isinstance(data, Mapping):
        raw_items = data.get("data")
        if not isinstance(raw_items, list):
            raw_items = data.get("models")
        if not isinstance(raw_items, list):
            return None
    elif isinstance(data, list):
        raw_items = data
    else:
        return None
    models: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in raw_items:
        if isinstance(item, str):
            model_id = item.strip()
            raw = {}
        elif isinstance(item, Mapping):
            raw = item
            raw_id = raw.get("id", raw.get("model", raw.get("name", "")))
            model_id = str(raw_id).strip() if isinstance(raw_id, str) else ""
        else:
            continue
        if not model_id or len(model_id) > 256 or model_id in seen:
            continue
        seen.add(model_id)
        context = _positive_int(raw.get("context_length"))
        max_len = _positive_int(raw.get("max_model_len"))
        if context is None:
            context = _positive_int(raw.get("context_window"))
        models.append(
            {
                "id": model_id,
                "context_length": context,
                "max_model_len": max_len,
            }
        )
    return models


def _props_context(data: Any) -> Optional[int]:
    if not isinstance(data, Mapping):
        return None
    settings = data.get("default_generation_settings")
    if isinstance(settings, Mapping):
        for key in ("n_ctx", "context_length"):
            value = _positive_int(settings.get(key))
            if value is not None:
                return value
    for key in ("n_ctx", "context_length"):
        value = _positive_int(data.get(key))
        if value is not None:
            return value
    return None


def discover_local_models(
    base_url: str,
    *,
    api_key: str = "",
    timeout: float = 5.0,
    allow_remote: bool = False,
) -> dict[str, Any]:
    """Discover model IDs from a local OpenAI-compatible server without pricing calls.

    Remote hosts are refused unless ``allow_remote=True`` is explicitly passed.
    Only ``GET`` requests to the model listing endpoint and optional llama.cpp
    ``/props`` are performed.  API keys are sent only as a header and never
    returned or logged.
    """
    cleaned = str(base_url or "").strip()
    parsed = urllib.parse.urlparse(cleaned)
    display_url = _display_base_url(parsed) if parsed.scheme else ""
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return _discovery_result(display_url or cleaned, ok=False, error="invalid base_url")
    if parsed.username or parsed.password:
        return _discovery_result(display_url, ok=False, error="credentials in base_url are not allowed")
    if allow_remote is not True and not _is_loopback_host(parsed.hostname):
        return _discovery_result(
            display_url,
            ok=False,
            error="refusing non-loopback model discovery without allow_remote=True",
        )
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
        return _discovery_result(display_url, ok=False, error="invalid timeout")
    if api_key and ("\r" in api_key or "\n" in api_key):
        return _discovery_result(display_url, ok=False, error="invalid api_key")

    headers = {"Accept": "application/json", "User-Agent": DEFAULT_USER_AGENT}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    base_path = parsed.path.rstrip("/")
    if not base_path:
        models_path = "/v1/models"
    elif base_path.endswith("/v1"):
        models_path = base_path + "/models"
    else:
        models_path = base_path + "/models"
    host = parsed.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = host + (f":{parsed.port}" if parsed.port else "")
    models_url = urllib.parse.urlunparse((parsed.scheme, netloc, models_path, "", "", ""))

    try:
        data = _http_get_json(models_url, headers=headers, timeout=float(timeout))
    except ValueError as exc:
        return _discovery_result(display_url, ok=False, models_url=models_url, error=str(exc))
    models = _parse_model_list(data)
    if models is None:
        return _discovery_result(
            display_url,
            ok=False,
            models_url=models_url,
            error="unexpected models response",
        )

    context: Optional[int] = None
    source = "models"
    needs_context = any(
        item["context_length"] is None and item["max_model_len"] is None for item in models
    )
    if needs_context:
        props_url = urllib.parse.urlunparse((parsed.scheme, netloc, "/props", "", "", ""))
        try:
            props = _http_get_json(props_url, headers=headers, timeout=float(timeout))
        except ValueError:
            props = None
        context = _props_context(props)
        if context is not None:
            source = "props"
            for item in models:
                if item["context_length"] is None and item["max_model_len"] is None:
                    item["context_length"] = context
    if context is None:
        context = next(
            (
                item["context_length"]
                for item in models
                if item["context_length"] is not None
            ),
            None,
        )
    return _discovery_result(
        display_url,
        ok=True,
        models_url=models_url,
        models=models,
        context_length=context,
        source=source,
    )
