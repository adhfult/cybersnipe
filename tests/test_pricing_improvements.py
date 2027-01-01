"""Offline tests for accurate, cached-aware pricing and safe local discovery."""

from __future__ import annotations

from datetime import datetime, timezone
from decimal import Decimal
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest
from unittest import mock

from bounty_hunter import __version__
from bounty_hunter.core import spend
from bounty_hunter.core.spend import daily_report
from bounty_hunter.llm.cost_tracker import CostTracker
from bounty_hunter.llm.pricing import (
    MAX_RATE_CARD_BYTES,
    RateCard,
    discover_local_models,
    estimate_tokens_cost,
    load_rate_card_file,
    lookup_rate,
    merge_pricing,
    normalize_pricing,
    parse_rate_card,
    pricing_keys,
    pricing_source_info,
)
from bounty_hunter.llm.router import LLMRouter
from bounty_hunter.llm.types import Completion, UsageCost
from bounty_hunter.llm.providers.base import PermanentLLMError


class PricingCoreTests(unittest.TestCase):
    def test_cached_token_cost_mapping_aliases_and_tuple_fallback(self) -> None:
        card = parse_rate_card({"input": 2, "cached_input": 0.2, "output_per_million": 5})
        self.assertIsInstance(card, RateCard)
        self.assertEqual(card.cached_input, 0.2)
        self.assertAlmostEqual(estimate_tokens_cost(card, 1000, 200, 500), 0.0021)
        self.assertAlmostEqual(card["cached_input"], 0.2)
        self.assertAlmostEqual(card["output"], 5.0)

        # Cached tokens are clamped to input tokens.
        self.assertAlmostEqual(estimate_tokens_cost(card, 1000, 0, 5000), 0.0002)

        # A tuple falls back to the standard input rate for cached tokens.
        self.assertAlmostEqual(estimate_tokens_cost((2, 5), 1000, 200, 500), 0.003)

        # Alternative cached_rate aliases are accepted.
        alias_card = parse_rate_card(
            {"input_per_million": 1, "output_per_million": 2, "cache_read": 0.25}
        )
        self.assertIsNotNone(alias_card)
        self.assertEqual(alias_card.cached_input, 0.25)
        alias_card2 = parse_rate_card(
            {"input": 1, "output": 2, "cached_input_per_million": 0.5}
        )
        self.assertEqual(alias_card2.cached_input, 0.5)

    def test_invalid_pricing_values_fail_closed(self) -> None:
        invalid_values = [
            "not-a-rate",
            [1.0],
            [1.0, 2.0, 3.0],
            ["x", 2.0],
            {"input": 1.0},
            {"input": True, "output": 2.0},
            {"input": 1.0, "output": False},
            {"input": float("nan"), "output": 1.0},
            {"input": 1.0, "output": float("inf")},
            {"input": -1.0, "output": 2.0},
            {"input": 1.0, "output": 2.0, "cached_input": -0.1},
            {"input": 1.0, "output": 2.0, "cached_input": float("nan")},
            {"input": "x", "output": 2.0},
            {"input": 1.0, "output": 2.0, "per_million": "yes"},
        ]
        for value in invalid_values:
            with self.subTest(value=value):
                self.assertIsNone(parse_rate_card(value))
        normalized = normalize_pricing(
            {
                "good": [1.0, 2.0],
                "bad": [-1.0, 2.0],
                "bool": [True, 2.0],
            }
        )
        self.assertEqual(set(normalized), {"good"})
        # RateCard equality intentionally preserves legacy tuple comparisons.
        self.assertEqual(normalized["good"], (1.0, 2.0))
        self.assertEqual(estimate_tokens_cost({"input": True, "output": 1}, 10, 10), None)

    def test_provider_qualified_key_precedence_including_bare_suffix(self) -> None:
        pricing = {
            "m": (9.0, 9.0),
            "prov/m": (1.0, 2.0),
            "prov:m": (3.0, 4.0),
            "prov/other": (5.0, 6.0),
        }
        self.assertEqual(
            pricing_keys("prov", "m"),
            ("prov/m", "prov:m", "m"),
        )
        self.assertEqual(lookup_rate(pricing, "prov", "m").input, 1.0)
        # model already carrying the provider prefix resolves via provider/bare.
        self.assertEqual(
            pricing_keys("prov", "prov/m"),
            ("prov/prov/m", "prov:prov/m", "prov/m", "prov:m", "m"),
        )
        self.assertEqual(lookup_rate(pricing, "prov", "prov/m").input, 1.0)
        # Unqualified lookup still works for another provider.
        self.assertEqual(lookup_rate(pricing, "other", "m").input, 9.0)


class CostTrackerPricingTests(unittest.TestCase):
    def test_estimate_cost_cached_provider_precedence_reported_and_local(self) -> None:
        tracker = CostTracker(
            pricing_per_million={
                "m": [10.0, 10.0],
                "prov/m": {"input": 2, "cached_input": 0.2, "output": 5},
                "flat": (2.0, 5.0),
            }
        )
        self.assertAlmostEqual(
            tracker.estimate_cost_usd(
                model="m",
                provider="prov",
                input_tokens=1000,
                output_tokens=200,
                cached_tokens=500,
            ),
            0.0021,
        )
        # Provider-specific rate must not leak to another provider.
        self.assertAlmostEqual(
            tracker.estimate_cost_usd(
                model="m",
                provider="other",
                input_tokens=1000,
                output_tokens=200,
                cached_tokens=500,
            ),
            0.012,
        )
        # Backward-compatible tuple rate ignores a separate cached rate.
        self.assertAlmostEqual(
            tracker.estimate_cost_usd(
                model="flat",
                input_tokens=1000,
                output_tokens=200,
                cached_tokens=500,
            ),
            0.003,
        )
        # Provider-reported positive cost still wins over configured rates.
        self.assertAlmostEqual(
            tracker.estimate_cost_usd(
                model="m",
                provider="prov",
                input_tokens=1000,
                output_tokens=200,
                cached_tokens=500,
                reported_cost_usd=0.25,
            ),
            0.25,
        )
        # Local models are always free.
        self.assertEqual(
            tracker.estimate_cost_usd(
                model="m",
                provider="prov",
                input_tokens=1000,
                output_tokens=200,
                cached_tokens=500,
                reported_cost_usd=0.25,
                local=True,
            ),
            0.0,
        )
        self.assertEqual(
            tracker.estimate_cost_usd(model="unknown", input_tokens=1000, output_tokens=200),
            0.0,
        )
        # Storage keeps tuples for plain rates and a RateCard when cached pricing exists.
        self.assertEqual(tracker.pricing_per_million["flat"], (2.0, 5.0))
        self.assertIsInstance(tracker.pricing_per_million["prov/m"], RateCard)
        self.assertEqual(tracker.pricing_per_million["prov/m"].cached_input, 0.2)

    def test_record_uses_cached_tokens_and_ignores_negative_pricing(self) -> None:
        tracker = CostTracker(
            pricing_per_million={
                "m": {"input": 2, "cached_input": 0.2, "output": 5},
                "bad": [-1, 2],
            }
        )
        entry = tracker.record(
            case_id="c1",
            task_id="t1",
            role="researcher",
            completion=Completion(
                content="ok",
                model="m",
                provider="prov",
                family="fam",
                usage=UsageCost(input_tokens=1000, output_tokens=200, cached_tokens=500),
            ),
        )
        self.assertAlmostEqual(entry.cost_usd, 0.0021)
        self.assertEqual(entry.cached_tokens, 500)

        bad = tracker.record(
            case_id="c1",
            task_id="t2",
            role="researcher",
            completion=Completion(
                content="ok",
                model="bad",
                provider="prov",
                family="fam",
                usage=UsageCost(input_tokens=1000, output_tokens=200, cached_tokens=500),
            ),
        )
        self.assertEqual(bad.cost_usd, 0.0)


class RouterPricingTests(unittest.TestCase):
    def test_from_dict_preserves_cached_input_and_provider_precedence(self) -> None:
        router = LLMRouter.from_dict(
            {
                "providers": {},
                "roles": {},
                "pricing_per_million": {
                    "m": [10.0, 10.0],
                    "prov/m": {"input": 2, "cached_input": 0.2, "output_per_million": 5},
                },
            }
        )
        pricing = router.cost_tracker.pricing_per_million
        self.assertEqual(pricing["m"], (10.0, 10.0))
        self.assertEqual(pricing["prov/m"]["cached_input"], 0.2)
        self.assertEqual(pricing["prov/m"].cached_input, 0.2)
        self.assertAlmostEqual(
            router.cost_tracker.estimate_cost_usd(
                model="m",
                provider="prov",
                input_tokens=1000,
                output_tokens=200,
                cached_tokens=500,
            ),
            0.0021,
        )
        self.assertAlmostEqual(
            router.cost_tracker.estimate_cost_usd(
                model="m",
                provider="other",
                input_tokens=1000,
                output_tokens=200,
                cached_tokens=500,
            ),
            0.012,
        )

    def test_from_dict_and_yaml_load_offline_rate_card_with_config_override(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bh-card-") as tmp_name:
            tmp = Path(tmp_name)
            card_path = tmp / "rates.json"
            card_path.write_text(
                json.dumps(
                    {
                        "pricing_per_million": {
                            "m": {"input": 1, "output": 2, "cached_input": 0.1},
                            "card-only": [3, 4],
                        },
                        "as_of": "2026-01-01",
                    }
                ),
                encoding="utf-8",
            )
            router = LLMRouter.from_dict(
                {
                    "providers": {},
                    "roles": {},
                    "pricing_per_million": {"m": [9.0, 9.0]},
                    "rate_card_file": "rates.json",
                },
                base_dir=tmp,
            )
            pricing = router.cost_tracker.pricing_per_million
            # Explicit config rates win over the rate card.
            self.assertEqual(pricing["m"], (9.0, 9.0))
            self.assertEqual(pricing["card-only"], (3.0, 4.0))
            self.assertAlmostEqual(
                router.cost_tracker.estimate_cost_usd(
                    model="m",
                    provider="prov",
                    input_tokens=1000,
                    output_tokens=200,
                    cached_tokens=500,
                ),
                0.0108,
            )

            yaml_path = tmp / "routing.yaml"
            yaml_path.write_text(
                "providers: {}\nroles: {}\nrate_card_file: rates.json\n",
                encoding="utf-8",
            )
            yaml_router = LLMRouter.from_yaml(yaml_path)
            self.assertAlmostEqual(
                yaml_router.cost_tracker.estimate_cost_usd(
                    model="m",
                    provider="prov",
                    input_tokens=1000,
                    output_tokens=0,
                    cached_tokens=500,
                ),
                0.00055,
            )

            inline_router = LLMRouter.from_dict(
                {
                    "providers": {},
                    "roles": {},
                    "rate_card": {"m": {"input": 1, "output": 2, "cached_input": 0.1}},
                    "pricing_per_million": {"m": [7, 8]},
                }
            )
            self.assertEqual(inline_router.cost_tracker.pricing_per_million["m"], (7.0, 8.0))


class RateCardFileTests(unittest.TestCase):
    def test_load_json_wrapped_and_yaml_direct(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bh-card-") as tmp_name:
            tmp = Path(tmp_name)
            wrapped = tmp / "wrapped.json"
            wrapped.write_text(
                json.dumps(
                    {
                        "pricing_per_million": {
                            "m": {"input": 1, "cached_input": 0.1, "output": 2}
                        },
                        "as_of": "2026-02-03",
                    }
                ),
                encoding="utf-8",
            )
            loaded = load_rate_card_file(wrapped)
            self.assertIsInstance(loaded, dict)
            self.assertEqual(loaded["as_of"], "2026-02-03")
            self.assertEqual(loaded.source, str(wrapped))
            self.assertEqual(loaded["m"].input, 1.0)
            self.assertEqual(loaded["m"].output, 2.0)
            self.assertEqual(loaded["pricing_per_million"]["m"].cached_input, 0.1)
            self.assertEqual(loaded.pricing_per_million["m"].cached_input, 0.1)

            direct = tmp / "direct.yaml"
            direct.write_text("m: [3, 4]\nother:\n  input_per_million: 5\n  output: 6\n", encoding="utf-8")
            loaded_direct = load_rate_card_file(direct)
            self.assertEqual(loaded_direct["m"], (3.0, 4.0))
            self.assertEqual(loaded_direct["other"], (5.0, 6.0))

            info = pricing_source_info(loaded)
            self.assertTrue(info["configured"])
            self.assertEqual(info["model_count"], 1)
            self.assertEqual(info["as_of"], "2026-02-03")

    def test_merge_pricing_explicit_config_wins_and_invalid_blocks_fallback(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bh-card-") as tmp_name:
            path = Path(tmp_name) / "card.json"
            path.write_text(
                json.dumps(
                    {
                        "m": [1, 2],
                        "other": [3, 4],
                        "bad": [5, 6],
                    }
                ),
                encoding="utf-8",
            )
            loaded = load_rate_card_file(path)
            merged = merge_pricing(
                {"m": [9, 9], "bad": [-1, 2]},
                loaded,
            )
            self.assertEqual(merged["m"], (9, 9))
            self.assertEqual(merged["other"], (3, 4))
            self.assertNotIn("bad", merged)

    def test_symlink_oversize_and_missing_rate_card_rejected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bh-card-") as tmp_name:
            tmp = Path(tmp_name)
            target = tmp / "card.json"
            target.write_text('{"m": [1, 2]}', encoding="utf-8")
            if os.name == "posix":
                link = tmp / "link.json"
                os.symlink(target, link)
                with self.assertRaises(ValueError):
                    load_rate_card_file(link)
            oversized = tmp / "big.json"
            oversized.write_bytes(b"x" * (MAX_RATE_CARD_BYTES + 1))
            with self.assertRaises(ValueError):
                load_rate_card_file(oversized)
            with self.assertRaises(ValueError):
                load_rate_card_file(tmp / "missing.json")
            with self.assertRaises(PermanentLLMError):
                LLMRouter.from_dict(
                    {
                        "providers": {},
                        "roles": {},
                        "rate_card_file": str(oversized),
                    }
                )


class SpendConsistencyTests(unittest.TestCase):
    TODAY = datetime(2026, 1, 1, 12, tzinfo=timezone.utc)

    def _make_ledger(self, tmp: Path):
        path = tmp / "state" / "pipeline.db"
        path.parent.mkdir()
        db = sqlite3.connect(path)
        db.execute(
            """CREATE TABLE cost_ledger (
                provider TEXT, model TEXT, cost_usd REAL, input_tokens INTEGER,
                output_tokens INTEGER, cached_tokens INTEGER, created_at TEXT)"""
        )
        self.addCleanup(db.close)
        return db

    def _configure(self, root: Path, settings: dict) -> None:
        folder = root / "config"
        folder.mkdir(exist_ok=True)
        (folder / "routing.json").write_text(json.dumps(settings), encoding="utf-8")

    def test_spend_display_matches_cost_tracker_for_zero_cost_cached_rows(self) -> None:
        pricing = {
            "prov/m": {"input": 2, "cached_input": 0.2, "output_per_million": 5},
            "flat": [4, 10],
        }
        with tempfile.TemporaryDirectory(prefix="bh-spend-") as tmp_name:
            root = Path(tmp_name)
            db = self._make_ledger(root)
            with db:
                db.execute(
                    "INSERT INTO cost_ledger VALUES (?, ?, ?, ?, ?, ?, ?)",
                    ("prov", "m", 0, 1000, 200, 500, self.TODAY.isoformat()),
                )
                db.execute(
                    "INSERT INTO cost_ledger VALUES (?, ?, ?, ?, ?, ?, ?)",
                    ("other", "flat", 0, 1000, 200, 500, self.TODAY.isoformat()),
                )
            self._configure(root, {"pricing_per_million": pricing})
            tracker = CostTracker(pricing_per_million=pricing)
            expected_cached = tracker.estimate_cost_usd(
                model="m",
                provider="prov",
                input_tokens=1000,
                output_tokens=200,
                cached_tokens=500,
            )
            expected_flat = tracker.estimate_cost_usd(
                model="flat",
                provider="other",
                input_tokens=1000,
                output_tokens=200,
                cached_tokens=500,
            )
            self.assertAlmostEqual(expected_cached, 0.0021)
            self.assertAlmostEqual(expected_flat, 0.006)
            self.assertEqual(
                spend._estimate(
                    normalize_pricing(pricing), "prov", "m", 1000, 200, 500
                ),
                Decimal(str(expected_cached)),
            )
            report = daily_report(root, now=self.TODAY)
            self.assertEqual(report["label"], "~<$0.01")
            self.assertIn("Total    $0.0081 USD", report["text"])
            self.assertIn("$0.0021", report["text"])
            self.assertIn("$0.006", report["text"])

    def test_rate_card_file_is_used_for_spend_and_shown_only_when_configured(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bh-spend-card-") as tmp_name:
            root = Path(tmp_name)
            db = self._make_ledger(root)
            with db:
                db.execute(
                    "INSERT INTO cost_ledger VALUES (?, ?, ?, ?, ?, ?, ?)",
                    ("prov", "m", 0, 1000, 0, 500, self.TODAY.isoformat()),
                )
            cards = root / "cards"
            cards.mkdir()
            card = cards / "rates.json"
            card.write_text(
                json.dumps(
                    {
                        "pricing_per_million": {
                            "prov/m": {"input": 2, "cached_input": 0.2, "output": 5}
                        },
                        "as_of": "2026-01-01",
                    }
                ),
                encoding="utf-8",
            )
            self._configure(root, {"rate_card_file": "cards/rates.json"})
            first = daily_report(root, now=self.TODAY)
            self.assertIn("Rate card    offline · rates.json · as of 2026-01-01", first["text"])
            self.assertIn("$0.0011", first["text"])

            # Editing the offline rate card invalidates the cached daily snapshot.
            card.write_text(
                json.dumps(
                    {
                        "pricing_per_million": {
                            "prov/m": {"input": 6, "cached_input": 0.2, "output": 5}
                        },
                        "as_of": "2026-01-02",
                    }
                ),
                encoding="utf-8",
            )
            second = daily_report(root, now=self.TODAY)
            self.assertIn("as of 2026-01-02", second["text"])
            self.assertIn("$0.0031", second["text"])

    def test_malformed_rate_card_does_not_hide_recorded_charges(self) -> None:
        with tempfile.TemporaryDirectory(prefix="bh-spend-card-") as tmp_name:
            root = Path(tmp_name)
            db = self._make_ledger(root)
            with db:
                db.execute(
                    "INSERT INTO cost_ledger VALUES (?, ?, ?, ?, ?, ?, ?)",
                    ("prov", "m", 0.51, 1000, 0, 0, self.TODAY.isoformat()),
                )
                db.execute(
                    "INSERT INTO cost_ledger VALUES (?, ?, ?, ?, ?, ?, ?)",
                    ("prov", "m", 0, 1000, 0, 0, self.TODAY.isoformat()),
                )
            card = root / "bad.json"
            card.write_text('{"m": [-5, 2]}', encoding="utf-8")
            self._configure(root, {"rate_card_file": "bad.json"})
            report = daily_report(root, now=self.TODAY)
            self.assertEqual(report["label"], "$0.51+")
            self.assertIn("Unpriced calls excluded    1", report["text"])


class _DiscoveryServer:
    def __init__(self, handler_fn):
        self.requests = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.0"

            def log_message(self, format, *args):
                return

            def do_GET(self):
                headers = {k.lower(): v for k, v in self.headers.items()}
                outer.requests.append((self.path, headers))
                status, payload = handler_fn(self.path, headers)
                body = json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base_url = f"http://127.0.0.1:{self._server.server_port}"
        self._thread = threading.Thread(
            target=lambda: self._server.serve_forever(poll_interval=0.05),
            daemon=True,
        )
        self._thread.start()

    def close(self):
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2.0)


class LocalDiscoveryTests(unittest.TestCase):
    def test_loopback_discovery_uses_user_agent_and_parses_context(self) -> None:
        def handler(path, headers):
            if path == "/v1/models":
                return 200, {
                    "data": [
                        {"id": "local-a", "context_length": 8192},
                        {"id": "local-b", "max_model_len": 4096},
                    ]
                }
            return 404, {"error": "not found"}

        server = _DiscoveryServer(handler)
        self.addCleanup(server.close)
        secret = "secret-" + "local-key-123"
        result = discover_local_models(
            f"{server.base_url}/v1",
            api_key=secret,
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["model_ids"], ["local-a", "local-b"])
        self.assertEqual(result["models"][0]["context_length"], 8192)
        self.assertEqual(result["models"][1]["max_model_len"], 4096)
        self.assertEqual(result["context_length"], 8192)
        self.assertEqual([path for path, _ in server.requests], ["/v1/models"])
        headers = server.requests[0][1]
        self.assertEqual(headers.get("user-agent"), f"CyberSnipe/{__version__}")
        self.assertEqual(headers.get("authorization"), f"Bearer {secret}")
        self.assertNotIn(secret, str(result))

    def test_models_endpoint_is_appended_to_bare_base_and_props_supplies_context(self) -> None:
        def handler(path, headers):
            if path == "/v1/models":
                return 200, {"data": [{"id": "llama-model"}]}
            if path == "/props":
                return 200, {"default_generation_settings": {"n_ctx": 2048}}
            return 404, {"error": "not found"}

        server = _DiscoveryServer(handler)
        self.addCleanup(server.close)
        result = discover_local_models(server.base_url)
        self.assertTrue(result["ok"])
        self.assertEqual(result["models"][0]["context_length"], 2048)
        self.assertEqual(result["context_length"], 2048)
        self.assertEqual(result["source"], "props")
        self.assertEqual([path for path, _ in server.requests], ["/v1/models", "/props"])
        for _, headers in server.requests:
            self.assertEqual(headers.get("user-agent"), f"CyberSnipe/{__version__}")

    def test_refuses_remote_by_default_without_network_and_requires_explicit_allow(self) -> None:
        secret = "sk-" + "should-never-log"
        with mock.patch("urllib.request.urlopen", side_effect=AssertionError("network call")) as mocked:
            result = discover_local_models(
                "https://api.example.com/v1",
                api_key=secret,
            )
            mocked.assert_not_called()
        self.assertFalse(result["ok"])
        self.assertEqual(result["models"], [])
        self.assertIn("loopback", result["error"])
        self.assertNotIn(secret, str(result))

        # A truthy non-bool value is not an explicit opt-in.
        with mock.patch("urllib.request.urlopen", side_effect=AssertionError("network call")) as mocked:
            refused = discover_local_models("https://api.example.com/v1", allow_remote="yes")
            mocked.assert_not_called()
        self.assertFalse(refused["ok"])

        class FakeResponse:
            status = 200

            def read(self, limit):
                return b'{"data": [{"id": "remote-model", "context_length": 1024}]}'

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return False

        with mock.patch("urllib.request.urlopen", return_value=FakeResponse()) as mocked:
            allowed = discover_local_models("https://api.example.com/v1", allow_remote=True)
            self.assertTrue(mocked.called)
        self.assertTrue(allowed["ok"])
        self.assertEqual(allowed["model_ids"], ["remote-model"])

        invalid = discover_local_models("file:///etc/passwd")
        self.assertFalse(invalid["ok"])
        self.assertEqual(invalid["models"], [])


if __name__ == "__main__":
    unittest.main()
