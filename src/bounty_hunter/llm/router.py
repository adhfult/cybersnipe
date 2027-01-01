"""Role-based LLM router with circuit breakers, failover, family exclusion, and 2-family consensus."""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Awaitable, Callable, Iterable, Mapping, Optional, Sequence

from bounty_hunter.core.store import Store
from bounty_hunter.llm.cost_tracker import BudgetCaps, CostTracker
from bounty_hunter.llm.pricing import load_rate_card_file, merge_pricing
from bounty_hunter.llm.providers.anthropic import AnthropicProvider
from bounty_hunter.llm.providers.base import (
    AuthLLMError,
    LLMError,
    LLMProvider,
    PermanentLLMError,
    TransientLLMError,
)
from bounty_hunter.llm.providers.gemini import GeminiProvider
from bounty_hunter.llm.providers.litellm import LiteLLMProvider
from bounty_hunter.llm.providers.openai_compat import OpenAICompatProvider
from bounty_hunter.llm.types import ChatMessage, Completion, LLMRoute, ProviderConfig, ToolDef


class FamilyExclusionError(PermanentLLMError):
    """Raised when exclude_families eliminates every eligible model candidate."""


class InsufficientConsensusError(PermanentLLMError):
    """Raised when parallel_second_opinion receives fewer than min_families distinct families."""


@dataclass(frozen=True)
class RouteCandidate:
    """Single (provider, model) candidate inside a role's routing chain."""

    provider: str
    model: str
    family: str = ""


@dataclass
class _BreakerSlot:
    state: str = "CLOSED"
    consecutive_failures: int = 0
    open_count: int = 0
    opened_at: float = 0.0
    cooldown_seconds: float = 0.0
    probe_in_flight: bool = False


class CircuitBreaker:
    """Per-(provider, model) circuit breaker with exponential cooldown."""

    def __init__(
        self,
        *,
        failure_threshold: int = 3,
        cooldown_seconds: float = 60.0,
        max_cooldown_seconds: float = 600.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.failure_threshold = max(1, int(failure_threshold))
        self.cooldown_seconds = max(0.0, float(cooldown_seconds))
        self.max_cooldown_seconds = max(self.cooldown_seconds, float(max_cooldown_seconds))
        self._clock = clock
        self._slots: dict[tuple[str, str], _BreakerSlot] = {}

    def _slot(self, provider: str, model: str) -> _BreakerSlot:
        key = (provider, model)
        slot = self._slots.get(key)
        if slot is None:
            slot = _BreakerSlot()
            self._slots[key] = slot
        return slot

    def state(self, provider: str, model: str) -> str:
        slot = self._slot(provider, model)
        if slot.state == "OPEN" and (self._clock() - slot.opened_at) >= slot.cooldown_seconds:
            return "HALF_OPEN"
        return slot.state

    def can_attempt(self, provider: str, model: str) -> bool:
        """Read-only check whether a candidate can currently accept a request."""
        slot = self._slot(provider, model)
        st = self.state(provider, model)
        if st == "OPEN":
            return False
        if st == "HALF_OPEN" and slot.probe_in_flight:
            return False
        return True

    def allow_request(self, provider: str, model: str) -> bool:
        slot = self._slot(provider, model)
        if slot.state == "CLOSED":
            return True
        if slot.state == "OPEN":
            if (self._clock() - slot.opened_at) >= slot.cooldown_seconds:
                slot.state = "HALF_OPEN"
                slot.probe_in_flight = True
                return True
            return False
        if slot.state == "HALF_OPEN":
            if slot.probe_in_flight:
                return False
            slot.probe_in_flight = True
            return True
        return True

    def record_success(self, provider: str, model: str) -> None:
        slot = self._slot(provider, model)
        slot.state = "CLOSED"
        slot.consecutive_failures = 0
        slot.open_count = 0
        slot.opened_at = 0.0
        slot.cooldown_seconds = 0.0
        slot.probe_in_flight = False

    def release_probe(self, provider: str, model: str) -> None:
        """Release an in-flight HALF_OPEN probe if it aborted without recording outcome."""
        slot = self._slot(provider, model)
        if slot.state == "HALF_OPEN":
            slot.probe_in_flight = False

    def record_failure(self, provider: str, model: str) -> None:
        slot = self._slot(provider, model)
        if slot.state != "HALF_OPEN":
            slot.consecutive_failures += 1
            if slot.consecutive_failures < self.failure_threshold:
                return

        slot.open_count += 1
        slot.state = "OPEN"
        slot.opened_at = self._clock()
        # Double the last bounded cooldown instead of computing an unbounded power.
        cooldown = self.cooldown_seconds if slot.open_count == 1 else slot.cooldown_seconds * 2
        slot.cooldown_seconds = min(self.max_cooldown_seconds, cooldown)
        slot.probe_in_flight = False


def _parse_candidates(entries: Iterable[Any]) -> list[RouteCandidate]:
    return [
        RouteCandidate(
            provider=str(entry["provider"]),
            model=str(entry.get("model") or ""),
            family=str(entry.get("family") or ""),
        )
        for entry in entries
        if isinstance(entry, Mapping)
    ]


def build_provider(config: ProviderConfig) -> LLMProvider:
    """Instantiate a provider adapter from a ``ProviderConfig``."""
    ptype = config.provider_type.strip().lower()
    if ptype == "openai_compat":
        return OpenAICompatProvider(config)
    if ptype == "anthropic":
        return AnthropicProvider(config)
    if ptype == "gemini":
        return GeminiProvider(config)
    if ptype == "litellm":
        return LiteLLMProvider(config)
    raise PermanentLLMError(f"Unsupported provider type: {config.provider_type!r}", provider=config.name)


class LLMRouter:
    """Role-aware LLM router with failover, circuit breaking, family exclusion, and consensus."""

    def __init__(
        self,
        providers: Mapping[str, LLMProvider],
        roles: Mapping[str, LLMRoute],
        *,
        role_candidates: Optional[Mapping[str, Sequence[RouteCandidate]]] = None,
        role_fallbacks: Optional[Mapping[str, Sequence[RouteCandidate]]] = None,
        circuit_breaker: Optional[CircuitBreaker] = None,
        cost_tracker: Optional[CostTracker] = None,
        sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
        max_retries: int = 2,
        backoff_base_seconds: float = 0.5,
    ) -> None:
        self.providers: dict[str, LLMProvider] = dict(providers)
        self.roles: dict[str, LLMRoute] = dict(roles)
        self._role_candidates: dict[str, tuple[RouteCandidate, ...]] = {
            k: tuple(v) for k, v in (role_candidates or {}).items()
        }
        self._role_fallbacks: dict[str, tuple[RouteCandidate, ...]] = {
            k: tuple(v) for k, v in (role_fallbacks or {}).items()
        }
        self.circuit_breaker = circuit_breaker or CircuitBreaker()
        self.cost_tracker = cost_tracker or CostTracker()
        self._sleep_fn = sleep_fn
        self.max_retries = max(0, int(max_retries))
        self.backoff_base_seconds = max(0.0, float(backoff_base_seconds))

    @classmethod
    def from_yaml(
        cls,
        path: Path | str,
        *,
        store: Optional[Store] = None,
        clock: Callable[[], float] = time.monotonic,
        sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
        max_retries: int = 2,
        backoff_base_seconds: float = 0.5,
    ) -> LLMRouter:
        try:
            import yaml
        except ImportError as exc:
            raise PermanentLLMError("PyYAML is required to load routing YAML files") from exc
        raw_text = Path(path).read_text(encoding="utf-8")
        data = yaml.safe_load(raw_text) or {}
        if not isinstance(data, Mapping):
            raise PermanentLLMError(f"Routing config at {path} must be a mapping")
        return cls.from_dict(
            data,
            store=store,
            clock=clock,
            sleep_fn=sleep_fn,
            max_retries=max_retries,
            backoff_base_seconds=backoff_base_seconds,
            base_dir=Path(path).resolve().parent,
        )

    @classmethod
    def from_dict(
        cls,
        data: Mapping[str, Any],
        *,
        store: Optional[Store] = None,
        clock: Callable[[], float] = time.monotonic,
        sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
        max_retries: int = 2,
        backoff_base_seconds: float = 0.5,
        base_dir: Optional[Path | str] = None,
    ) -> LLMRouter:
        providers_raw = data.get("providers") or {}
        providers: dict[str, LLMProvider] = {}
        for name, pcfg in providers_raw.items():
            if not isinstance(pcfg, Mapping):
                raise PermanentLLMError(f"Provider {name!r} config must be a mapping")
            cfg = ProviderConfig(
                name=str(name),
                provider_type=str(pcfg.get("type") or pcfg.get("provider_type") or "openai_compat"),
                base_url=str(pcfg.get("base_url") or ""),
                family=str(pcfg.get("family") or name),
                api_key_env=str(pcfg.get("api_key_env") or ""),
                local=bool(pcfg.get("local", False)),
                health_url=str(pcfg.get("health_url") or ""),
                timeout_seconds=float(pcfg.get("timeout_seconds", 120.0)),
                headers={str(k): str(v) for k, v in (pcfg.get("headers") or {}).items()},
            )
            providers[str(name)] = build_provider(cfg)

        roles_raw = data.get("roles") or {}
        roles: dict[str, LLMRoute] = {}
        role_candidates: dict[str, list[RouteCandidate]] = {}
        role_fallbacks: dict[str, list[RouteCandidate]] = {}

        for role_name, rcfg in roles_raw.items():
            if not isinstance(rcfg, Mapping):
                raise PermanentLLMError(f"Role {role_name!r} config must be a mapping")
            cands = _parse_candidates(rcfg.get("candidates") or [])
            fbs = _parse_candidates(rcfg.get("fallbacks") or [])
            primary_provider = str(rcfg.get("provider") or (cands[0].provider if cands else ""))
            primary_model = str(rcfg.get("model") or (cands[0].model if cands else ""))
            inferred_family = str(
                rcfg.get("family")
                or (providers[primary_provider].family if primary_provider in providers else "")
            )
            roles[str(role_name)] = LLMRoute(
                role=str(role_name),
                provider=primary_provider,
                model=primary_model,
                family=inferred_family,
                temperature=float(rcfg.get("temperature", 0.1)),
                max_tokens=int(rcfg["max_tokens"]) if rcfg.get("max_tokens") is not None else None,
                escalate_to=str(rcfg["escalate_to"]) if rcfg.get("escalate_to") else None,
                exclude_family_of_role=(
                    str(rcfg["exclude_family_of_role"]) if rcfg.get("exclude_family_of_role") else None
                ),
                min_distinct_families=int(rcfg.get("min_distinct_families", 1)),
            )
            if cands:
                role_candidates[str(role_name)] = cands
            if fbs:
                role_fallbacks[str(role_name)] = fbs

        cb_raw = data.get("circuit_breaker") or {}
        breaker = CircuitBreaker(
            failure_threshold=int(cb_raw.get("failure_threshold", 3)),
            cooldown_seconds=float(cb_raw.get("cooldown_seconds", 60.0)),
            max_cooldown_seconds=float(cb_raw.get("max_cooldown_seconds", 600.0)),
            clock=clock,
        )

        caps_raw = data.get("cost_caps") or {}
        caps = BudgetCaps(
            per_stage_usd=float(caps_raw["per_stage_usd"]) if caps_raw.get("per_stage_usd") is not None else None,
            per_case_usd=float(caps_raw["per_case_usd"]) if caps_raw.get("per_case_usd") is not None else None,
            daily_usd=float(caps_raw["daily_usd"]) if caps_raw.get("daily_usd") is not None else None,
            per_stage_tokens=(
                int(caps_raw["per_stage_tokens"]) if caps_raw.get("per_stage_tokens") is not None else None
            ),
            per_case_tokens=int(caps_raw["per_case_tokens"]) if caps_raw.get("per_case_tokens") is not None else None,
            daily_tokens=int(caps_raw["daily_tokens"]) if caps_raw.get("daily_tokens") is not None else None,
            stage_caps_usd={str(k): float(v) for k, v in (caps_raw.get("stage_caps_usd") or {}).items()},
            stage_caps_tokens={str(k): int(v) for k, v in (caps_raw.get("stage_caps_tokens") or {}).items()},
        )
        raw_pricing = data.get("pricing_per_million") or {}
        if not isinstance(raw_pricing, Mapping):
            raw_pricing = {}
        rate_card_pricing: Any = None
        rate_card_file = data.get("rate_card_file")
        if rate_card_file:
            card_path = Path(str(rate_card_file)).expanduser()
            if not card_path.is_absolute() and base_dir is not None:
                card_path = Path(base_dir) / card_path
            try:
                rate_card_pricing = load_rate_card_file(card_path)
            except (OSError, ValueError) as exc:
                raise PermanentLLMError(f"Failed to load rate_card_file: {exc}") from exc
        inline_rate_card = data.get("rate_card")
        if inline_rate_card is not None:
            if not isinstance(inline_rate_card, Mapping):
                raise PermanentLLMError("rate_card must be a mapping")
            rate_card_pricing = merge_pricing(inline_rate_card, rate_card_pricing)
        pricing = merge_pricing(raw_pricing, rate_card_pricing)
        tracker = CostTracker(
            store=store,
            caps=caps,
            pricing_per_million=pricing,
        )
        return cls(
            providers,
            roles,
            role_candidates=role_candidates,
            role_fallbacks=role_fallbacks,
            circuit_breaker=breaker,
            cost_tracker=tracker,
            sleep_fn=sleep_fn,
            max_retries=max_retries,
            backoff_base_seconds=backoff_base_seconds,
        )

    def register_provider(self, provider: LLMProvider) -> None:
        self.providers[provider.provider_name] = provider

    def circuit_state(self, provider: str, model: str) -> str:
        return self.circuit_breaker.state(provider, model)

    async def health_check(self, provider_name: Optional[str] = None) -> dict[str, bool]:
        if provider_name is not None:
            prov = self.providers.get(provider_name)
            if prov is None:
                raise PermanentLLMError(f"Unknown provider: {provider_name!r}")
            return {provider_name: await prov.health_check()}
        names = list(self.providers.keys())
        results = await asyncio.gather(*(self.providers[n].health_check() for n in names))
        return dict(zip(names, results))

    def _candidate_family(self, candidate: RouteCandidate) -> str:
        if candidate.family:
            return candidate.family.strip().lower()
        prov = self.providers.get(candidate.provider)
        if prov is not None and prov.family:
            return prov.family.strip().lower()
        return ""

    def _role_family(self, role_name: str) -> str:
        route = self.roles.get(role_name)
        if route is None:
            return ""
        if route.family:
            return route.family.strip().lower()
        prov = self.providers.get(route.provider)
        return prov.family.strip().lower() if prov is not None else ""

    def resolve_excluded_families(
        self,
        role: str,
        extra_exclude_families: Iterable[str] = (),
    ) -> set[str]:
        excluded = {str(f).strip().lower() for f in extra_exclude_families if str(f).strip()}
        route = self.roles.get(role)
        if route and route.exclude_family_of_role:
            ref_family = self._role_family(route.exclude_family_of_role)
            if not ref_family:
                raise FamilyExclusionError(
                    f"Cannot resolve family for exclude_family_of_role={route.exclude_family_of_role!r} on role={role!r}"
                )
            excluded.add(ref_family)
        return excluded

    def _candidates_for_role(self, role: str, *, escalate: bool = False) -> list[RouteCandidate]:
        route = self.roles.get(role)
        if route is None:
            raise PermanentLLMError(f"Unknown LLM role: {role!r}")

        if escalate and route.escalate_to and route.escalate_to in self.roles:
            return self._candidates_for_role(route.escalate_to, escalate=False)

        cands: list[RouteCandidate] = []
        if role in self._role_candidates:
            cands.extend(self._role_candidates[role])
        elif route.provider:
            cands.append(RouteCandidate(provider=route.provider, model=route.model, family=route.family))
        cands.extend(self._role_fallbacks.get(role, ()))
        return cands

    async def complete(
        self,
        role: str,
        messages: Sequence[ChatMessage],
        tools: Sequence[ToolDef] = (),
        *,
        case_id: str = "",
        task_id: str = "",
        stage: Optional[str] = None,
        escalate: bool = False,
        exclude_families: Iterable[str] = (),
        temperature: Optional[float] = None,
        max_tokens: Optional[int] = None,
        response_format: Optional[Mapping[str, Any]] = None,
        extra_headers: Optional[Mapping[str, str]] = None,
        metadata: Optional[Mapping[str, Any]] = None,
    ) -> Completion:
        """Route a completion request for *role* with circuit breaking, failover, and budget checks."""
        effective_stage = stage or role
        self.cost_tracker.check_budget(case_id=case_id, stage=effective_stage)

        route = self.roles.get(role)
        if route is None:
            raise PermanentLLMError(f"Unknown LLM role: {role!r}")

        excluded = self.resolve_excluded_families(role, exclude_families)
        candidates = self._candidates_for_role(role, escalate=escalate)
        eligible = [c for c in candidates if self._candidate_family(c) not in excluded]
        if not eligible:
            raise FamilyExclusionError(
                f"All candidates for role={role!r} excluded by family filter {sorted(excluded)}"
            )

        temp = route.temperature if temperature is None else float(temperature)
        mtok = route.max_tokens if max_tokens is None else int(max_tokens)

        last_err: Optional[Exception] = None
        for cand in eligible:
            if not self.circuit_breaker.allow_request(cand.provider, cand.model):
                last_err = TransientLLMError(
                    f"Circuit breaker OPEN for ({cand.provider}, {cand.model})",
                    provider=cand.provider,
                    model=cand.model,
                )
                continue
            try:
                provider = self.providers.get(cand.provider)
                if provider is None:
                    raise PermanentLLMError(f"Provider {cand.provider!r} is not registered")
                completion = await self._run_with_retries(
                    provider,
                    cand,
                    messages,
                    tools,
                    temperature=temp,
                    max_tokens=mtok,
                    response_format=response_format,
                    extra_headers=extra_headers,
                    metadata=metadata,
                )
                self.cost_tracker.record(
                    case_id=case_id,
                    task_id=task_id,
                    role=role,
                    completion=completion,
                    stage=effective_stage,
                    local=provider.is_local,
                )
                return completion
            except LLMError as exc:
                last_err = exc
            finally:
                self.circuit_breaker.release_probe(cand.provider, cand.model)

        if last_err is not None:
            raise last_err
        raise TransientLLMError(f"No available candidates for role={role!r}")

    async def _run_with_retries(
        self,
        provider: LLMProvider,
        candidate: RouteCandidate,
        messages: Sequence[ChatMessage],
        tools: Sequence[ToolDef],
        *,
        temperature: float,
        max_tokens: Optional[int],
        response_format: Optional[Mapping[str, Any]],
        extra_headers: Optional[Mapping[str, str]],
        metadata: Optional[Mapping[str, Any]],
    ) -> Completion:
        last_exc: Optional[Exception] = None
        for attempt in range(self.max_retries + 1):
            try:
                completion = await provider.complete(
                    messages,
                    tools,
                    model=candidate.model,
                    temperature=temperature,
                    max_tokens=max_tokens,
                    response_format=response_format,
                    extra_headers=extra_headers,
                    metadata=metadata,
                )
                self.circuit_breaker.record_success(candidate.provider, candidate.model)
                return completion
            except TransientLLMError as exc:
                last_exc = exc
                self.circuit_breaker.record_failure(candidate.provider, candidate.model)
                if self.circuit_breaker.state(candidate.provider, candidate.model) == "OPEN":
                    break
                if attempt < self.max_retries:
                    delay = (
                        exc.retry_after
                        if exc.retry_after is not None
                        else self.backoff_base_seconds * (2**attempt)
                    )
                    if delay > 0:
                        await self._sleep_fn(delay)
            except AuthLLMError as exc:
                self.circuit_breaker.record_failure(candidate.provider, candidate.model)
                raise exc

        assert last_exc is not None
        raise last_exc

    async def parallel_second_opinion(
        self,
        messages: Sequence[ChatMessage],
        tools: Sequence[ToolDef] = (),
        *,
        role: str = "second_opinion",
        exclude_families: Iterable[str] = (),
        min_families: Optional[int] = None,
        case_id: str = "",
        task_id: str = "",
        stage: Optional[str] = None,
        temperature: Optional[float] = None,
        max_tokens: Optional[int] = None,
        response_format: Optional[Mapping[str, Any]] = None,
        extra_headers: Optional[Mapping[str, str]] = None,
        metadata: Optional[Mapping[str, Any]] = None,
    ) -> list[Completion]:
        """Run parallel second opinions across distinct model families and fail closed if < min_families answer."""
        effective_stage = stage or role
        self.cost_tracker.check_budget(case_id=case_id, stage=effective_stage)

        route = self.roles.get(role)
        if route is None:
            raise PermanentLLMError(f"Unknown LLM role: {role!r}")

        required_families = (
            int(min_families)
            if min_families is not None
            else max(2, int(route.min_distinct_families))
        )
        excluded = self.resolve_excluded_families(role, exclude_families)

        candidates = self._candidates_for_role(role, escalate=False)
        selected_by_family: dict[str, RouteCandidate] = {}
        for cand in candidates:
            fam = self._candidate_family(cand)
            if not fam or fam in excluded:
                continue
            if fam in selected_by_family:
                continue
            if self.circuit_breaker.can_attempt(cand.provider, cand.model):
                selected_by_family[fam] = cand

        if len(selected_by_family) < required_families:
            raise InsufficientConsensusError(
                f"Second opinion requires >= {required_families} distinct eligible families; "
                f"found {len(selected_by_family)} ({sorted(selected_by_family.keys())}) "
                f"after excluding {sorted(excluded)}"
            )

        temp = route.temperature if temperature is None else float(temperature)
        mtok = route.max_tokens if max_tokens is None else int(max_tokens)

        async def _call(cand: RouteCandidate) -> Completion:
            if not self.circuit_breaker.allow_request(cand.provider, cand.model):
                raise TransientLLMError(
                    f"Circuit breaker OPEN for ({cand.provider}, {cand.model})",
                    provider=cand.provider,
                    model=cand.model,
                )
            try:
                provider = self.providers.get(cand.provider)
                if provider is None:
                    raise PermanentLLMError(f"Provider {cand.provider!r} is not registered")
                return await self._run_with_retries(
                    provider,
                    cand,
                    messages,
                    tools,
                    temperature=temp,
                    max_tokens=mtok,
                    response_format=response_format,
                    extra_headers=extra_headers,
                    metadata=metadata,
                )
            finally:
                self.circuit_breaker.release_probe(cand.provider, cand.model)

        selected = list(selected_by_family.values())
        outcomes = await asyncio.gather(*(_call(c) for c in selected), return_exceptions=True)

        successes: list[Completion] = []
        errors: list[str] = []
        for cand, outcome in zip(selected, outcomes):
            if isinstance(outcome, BaseException):
                errors.append(f"{cand.provider}/{cand.model}: {outcome}")
                continue
            provider = self.providers[cand.provider]
            self.cost_tracker.record(
                case_id=case_id,
                task_id=task_id,
                role=role,
                completion=outcome,
                stage=effective_stage,
                local=provider.is_local,
            )
            outcome_family = outcome.family.strip().lower()
            if outcome_family in excluded:
                errors.append(
                    f"{cand.provider}/{cand.model}: returned excluded family {outcome.family!r}"
                )
                continue
            successes.append(outcome)

        distinct_answered = {
            c.family.strip().lower()
            for c in successes
            if c.family.strip() and c.family.strip().lower() not in excluded
        }
        if len(distinct_answered) < required_families:
            raise InsufficientConsensusError(
                f"Second opinion failed closed: {len(distinct_answered)}/{required_families} "
                f"distinct families answered ({sorted(distinct_answered)}); errors={errors}"
            )
        return successes
