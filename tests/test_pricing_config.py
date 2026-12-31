"""Offline tests for USD pricing configuration, cost accounting, and routing integration."""

from __future__ import annotations

import asyncio
import tempfile
import unittest
from pathlib import Path
from typing import Any, Optional, Sequence

from bounty_hunter.core.models import CaseRecord, ProgramDetail, ProgramSummary
from bounty_hunter.core.store import Store
from bounty_hunter.llm.cost_tracker import CostTracker
from bounty_hunter.llm.router import LLMRouter
from bounty_hunter.llm.types import (
    ChatMessage,
    Completion,
    ToolDef,
    UsageCost,
)


class _PricingTestBase(unittest.TestCase):
    def make_store(self) -> Store:
        tmp = tempfile.TemporaryDirectory(prefix="bh-pricing-")
        self.addCleanup(tmp.cleanup)
        store = Store(Path(tmp.name) / "pipeline.db")
        self.addCleanup(store.close)
        store.upsert_program(
            ProgramDetail(
                summary=ProgramSummary(
                    platform="hackerone",
                    handle="acme",
                    name="Acme",
                    program_url="https://hackerone.com/acme",
                    policy_url="https://hackerone.com/acme",
                    offers_bounties=True,
                ),
                policy_text="We pay USD",
                policy_evidence="We pay USD",
                cash_paying=True,
                cash_bounty_verified=True,
                scope_hash="sh-pricing",
            )
        )
        store.upsert_case(
            CaseRecord(
                case_id="case-pricing",
                program_key="hackerone:acme",
                workspace_path=tmp.name,
                scope_hash="sh-pricing",
            )
        )
        return store


class CostEstimateTests(_PricingTestBase):
    def test_estimate_cost_usd_pricing_keys_and_overrides(self) -> None:
        tracker = CostTracker(
            pricing_per_million={
                "shared-model": (2.0, 4.0),
                "prov-a/shared-model": (0.5, 1.5),
                "col:colon-model": (2.0, 4.0),
            }
        )

        # Model-only key.
        self.assertAlmostEqual(
            tracker.estimate_cost_usd(
                model="shared-model",
                input_tokens=1_000_000,
                output_tokens=500_000,
            ),
            4.0,
        )

        # Provider/model qualified key wins over the model-only key.
        self.assertAlmostEqual(
            tracker.estimate_cost_usd(
                model="shared-model",
                provider="prov-a",
                input_tokens=1_000_000,
                output_tokens=500_000,
            ),
            1.25,
        )

        # Unqualified provider falls back to the model-only key.
        self.assertAlmostEqual(
            tracker.estimate_cost_usd(
                model="shared-model",
                provider="other",
                input_tokens=1_000_000,
                output_tokens=500_000,
            ),
            4.0,
        )

        # provider:model qualified key.
        self.assertAlmostEqual(
            tracker.estimate_cost_usd(
                model="colon-model",
                provider="col",
                input_tokens=500_000,
                output_tokens=250_000,
            ),
            2.0,
        )

        # Provider-reported cost wins over configured pricing.
        self.assertAlmostEqual(
            tracker.estimate_cost_usd(
                model="shared-model",
                provider="prov-a",
                input_tokens=1_000_000,
                output_tokens=500_000,
                reported_cost_usd=0.25,
            ),
            0.25,
        )

        # Local calls are always free, even with pricing and reported cost.
        self.assertEqual(
            tracker.estimate_cost_usd(
                model="shared-model",
                provider="prov-a",
                input_tokens=1_000_000,
                output_tokens=500_000,
                reported_cost_usd=0.25,
                local=True,
            ),
            0.0,
        )

        # Unknown model has no configured pricing.
        self.assertEqual(
            tracker.estimate_cost_usd(
                model="unknown-model",
                provider="prov-a",
                input_tokens=1_000_000,
                output_tokens=500_000,
            ),
            0.0,
        )

    def test_record_applies_pricing_overrides_and_local_zero(self) -> None:
        tracker = CostTracker(
            pricing_per_million={
                "shared-model": (1.0, 2.0),
                "prov-a/shared-model": (0.5, 1.5),
                "col:colon-model": (2.0, 4.0),
            }
        )

        qualified = tracker.record(
            case_id="c1",
            task_id="t1",
            role="researcher",
            completion=Completion(
                content="ok",
                model="shared-model",
                provider="prov-a",
                family="fam",
                usage=UsageCost(input_tokens=1_000_000, output_tokens=500_000),
            ),
        )
        self.assertAlmostEqual(qualified.cost_usd, 1.25)

        fallback = tracker.record(
            case_id="c1",
            task_id="t2",
            role="researcher",
            completion=Completion(
                content="ok",
                model="shared-model",
                provider="other",
                family="fam",
                usage=UsageCost(input_tokens=1_000_000, output_tokens=500_000),
            ),
        )
        self.assertAlmostEqual(fallback.cost_usd, 2.0)

        colon = tracker.record(
            case_id="c1",
            task_id="t3",
            role="researcher",
            completion=Completion(
                content="ok",
                model="colon-model",
                provider="col",
                family="fam",
                usage=UsageCost(input_tokens=500_000, output_tokens=250_000),
            ),
        )
        self.assertAlmostEqual(colon.cost_usd, 2.0)

        reported = tracker.record(
            case_id="c1",
            task_id="t4",
            role="researcher",
            completion=Completion(
                content="ok",
                model="shared-model",
                provider="prov-a",
                family="fam",
                usage=UsageCost(
                    input_tokens=1_000_000,
                    output_tokens=500_000,
                    cost_usd=0.25,
                ),
            ),
        )
        self.assertAlmostEqual(reported.cost_usd, 0.25)

        local = tracker.record(
            case_id="c1",
            task_id="t5",
            role="researcher",
            completion=Completion(
                content="ok",
                model="shared-model",
                provider="prov-a",
                family="fam",
                usage=UsageCost(input_tokens=1_000_000, output_tokens=500_000),
            ),
            local=True,
        )
        self.assertEqual(local.cost_usd, 0.0)

        unknown = tracker.record(
            case_id="c1",
            task_id="t6",
            role="researcher",
            completion=Completion(
                content="ok",
                model="unknown-model",
                provider="prov-a",
                family="fam",
                usage=UsageCost(input_tokens=1_000_000, output_tokens=500_000),
            ),
        )
        self.assertEqual(unknown.cost_usd, 0.0)


class LedgerPersistenceTests(_PricingTestBase):
    def test_record_persists_nonzero_cost_to_temp_store(self) -> None:
        store = self.make_store()
        tracker = CostTracker(
            store=store,
            pricing_per_million={"deepseek-v4.1-flash": (0.30, 1.20)},
        )
        entry = tracker.record(
            case_id="case-pricing",
            task_id="task-1",
            role="researcher",
            completion=Completion(
                content="ok",
                model="deepseek-v4.1-flash",
                provider="opencode_go",
                family="deepseek",
                usage=UsageCost(input_tokens=1_000_000, output_tokens=500_000, cost_usd=0.0),
            ),
        )
        self.assertAlmostEqual(entry.cost_usd, 0.9)
        self.assertAlmostEqual(store.get_case_spend("case-pricing"), 0.9)
        self.assertAlmostEqual(store.get_daily_spend(), 0.9)
        self.assertAlmostEqual(tracker.get_case_spend("case-pricing"), 0.9)
        self.assertAlmostEqual(tracker.get_daily_spend(), 0.9)

        row = store.conn.execute(
            "SELECT cost_usd FROM cost_ledger WHERE entry_id = ?",
            (entry.entry_id,),
        ).fetchone()
        self.assertIsNotNone(row)
        self.assertAlmostEqual(float(row[0]), 0.9)


class PricingConfigParsingTests(unittest.TestCase):
    def test_from_dict_parses_list_tuple_and_mapping_rates_ignoring_malformed(self) -> None:
        router = LLMRouter.from_dict(
            {
                "providers": {},
                "roles": {},
                "pricing_per_million": {
                    "list-model": [0.25, 0.75],
                    "tuple-model": (0.30, 1.20),
                    "mapped-model": {"input": 1.5, "output": 3.0},
                    "mapped-per-million-model": {
                        "input_per_million": 0.435,
                        "output_per_million": 0.87,
                    },
                    "string-malformed": "not-a-rate",
                    "short-list": [1.0],
                    "nonnumeric-list": ["x", 2.0],
                    "missing-output": {"input": 1.0},
                    "nonnumeric-mapping": {"input": "x", "output": 2.0},
                },
            }
        )
        pricing = router.cost_tracker.pricing_per_million
        self.assertEqual(pricing["list-model"], (0.25, 0.75))
        self.assertEqual(pricing["tuple-model"], (0.30, 1.20))
        self.assertEqual(pricing["mapped-model"], (1.5, 3.0))
        self.assertEqual(pricing["mapped-per-million-model"], (0.435, 0.87))
        for key in (
            "string-malformed",
            "short-list",
            "nonnumeric-list",
            "missing-output",
            "nonnumeric-mapping",
        ):
            self.assertNotIn(key, pricing)

    def test_from_yaml_loads_example_pricing(self) -> None:
        example = Path(__file__).resolve().parent.parent / "config" / "routing.example.yaml"
        router = LLMRouter.from_yaml(example)
        pricing = router.cost_tracker.pricing_per_million
        self.assertEqual(pricing["deepseek-v4.1-flash"], (0.30, 1.20))
        self.assertEqual(pricing["glm-5.3"], (1.40, 4.40))
        self.assertEqual(pricing["mimo-v2.6-pro"], (0.435, 0.87))


class _ScriptedProvider:
    """In-process provider that reports zero cost and makes no network calls."""

    family = "deepseek"
    is_local = False

    def __init__(self, name: str, model: str) -> None:
        self._name = name
        self._model = model
        self.calls: list[dict[str, Any]] = []

    @property
    def provider_name(self) -> str:
        return self._name

    async def complete(
        self,
        messages: Sequence[ChatMessage],
        tools: Sequence[ToolDef] = (),
        *,
        model: str = "",
        temperature: float = 0.1,
        max_tokens: Optional[int] = None,
        response_format: Optional[Any] = None,
        extra_headers: Optional[Any] = None,
        metadata: Optional[Any] = None,
    ) -> Completion:
        self.calls.append({"model": model, "temperature": temperature})
        return Completion(
            content="scripted",
            model=self._model,
            provider=self._name,
            family=self.family,
            usage=UsageCost(
                input_tokens=1_000_000,
                output_tokens=500_000,
                cached_tokens=0,
                cost_usd=0.0,
                latency_ms=12.5,
            ),
        )

    async def health_check(self) -> bool:
        return True


class RouterCompletePricingIntegrationTests(_PricingTestBase):
    def test_complete_records_configured_cost_when_provider_reports_zero(self) -> None:
        store = self.make_store()
        router = LLMRouter.from_dict(
            {
                "providers": {},
                "roles": {
                    "researcher": {
                        "provider": "scripted",
                        "model": "deepseek-v4.1-flash",
                        "temperature": 0.1,
                    }
                },
                "pricing_per_million": {
                    "scripted/deepseek-v4.1-flash": [0.30, 1.20],
                },
            },
            store=store,
        )
        provider = _ScriptedProvider("scripted", "deepseek-v4.1-flash")
        router.register_provider(provider)

        completion = asyncio.run(
            router.complete(
                "researcher",
                [ChatMessage(role="user", content="hello")],
                case_id="case-pricing",
                task_id="task-e2e",
            )
        )

        self.assertEqual(completion.usage.cost_usd, 0.0)
        self.assertEqual(len(provider.calls), 1)
        self.assertEqual(provider.calls[0]["model"], "deepseek-v4.1-flash")
        self.assertAlmostEqual(router.cost_tracker.get_case_spend("case-pricing"), 0.9)
        self.assertAlmostEqual(router.cost_tracker.get_daily_spend(), 0.9)
        self.assertAlmostEqual(store.get_case_spend("case-pricing"), 0.9)
        self.assertAlmostEqual(store.get_daily_spend(), 0.9)
        row = store.conn.execute(
            "SELECT model, provider, cost_usd FROM cost_ledger WHERE case_id = ?",
            ("case-pricing",),
        ).fetchone()
        self.assertIsNotNone(row)
        self.assertEqual(row["model"], "deepseek-v4.1-flash")
        self.assertEqual(row["provider"], "scripted")
        self.assertAlmostEqual(float(row["cost_usd"]), 0.9)


if __name__ == "__main__":
    unittest.main()
