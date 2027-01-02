"""Offline tests for deterministic response signals and playbook cues."""

from __future__ import annotations

import asyncio
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from bounty_hunter.discovery import response_signals  # noqa: E402
from bounty_hunter.tools.safe_agent import SafeTypedTools  # noqa: E402


class ResponseSignalTests(unittest.TestCase):
    def test_signal_detection_redacts_evidence_and_never_returns_raw_body(self) -> None:
        secret = "super" + "secretvalue123"
        text = (
            "HTTP/1.1 500\nSet-Cookie: session=" + secret + "\n"
            "java.lang.IllegalArgumentException: boom\n"
            "You have an error in your SQL syntax\n"
            "swagger-ui /v3/api-docs"
        )
        result = response_signals.evaluate_signals(text)
        names = {entry["name"] for entry in result["signals"]}
        self.assertIn("java-error", names)
        self.assertIn("sql-error", names)
        self.assertIn("openapi-docs", names)
        encoded = json.dumps(result)
        self.assertNotIn(secret, encoded)
        self.assertTrue(result["untrusted_input"])
        self.assertEqual(result["signal_count"], len(result["signals"]))

    def test_playbook_cues_trigger_on_signal_combinations(self) -> None:
        result_text = (
            "JSESSIONID=abc; X-Powered-By: Servlet\n"
            "log4j-core-2.14.1.jar\n"
            "{\n  \"payload\": \"com.alibaba.fastjson.JSONException\"\n}"
        )
        result = response_signals.evaluate_signals(result_text=result_text)
        cue_ids = {cue["playbook_id"] for cue in result["cues"]}
        self.assertIn("fastjson-deserialization", cue_ids)
        self.assertIn("log4j2-jndi", cue_ids)
        cue = next(c for c in result["cues"] if c["playbook_id"] == "fastjson-deserialization")
        self.assertTrue(cue["untrusted"])
        self.assertTrue(cue["evidence"])
        self.assertIn("exploit-lab", cue["related_skills"])

    def test_request_only_signals_do_not_match_agent_arguments_except_keywords(self) -> None:
        # json signal is response-only for @json, but fastjson keyword is allowed on args.
        fake = response_signals.match_playbook_cues(
            args_text='echo "fastjson-test"',
            result_text="JSESSIONID=abc",
        )
        ids = {cue.playbook_id for cue in fake}
        self.assertNotIn("fastjson-deserialization", ids)

        matched = response_signals.match_playbook_cues(
            args_text='curl -H "Content-Type: application/json" -d \'{"a":1}\'',
            result_text="JSESSIONID=abc",
        )
        self.assertIn("fastjson-deserialization", {cue.playbook_id for cue in matched})

    def test_custom_playbooks_are_validated_fail_closed(self) -> None:
        cards = response_signals.validate_playbooks(
            [
                {
                    "id": "custom-card",
                    "name": "Custom",
                    "summary": "Summary",
                    "match": {"all": ["@php"], "any": []},
                }
            ]
        )
        self.assertEqual(len(cards), 1)
        with self.assertRaises(ValueError):
            response_signals.validate_playbooks(
                [{"id": "bad", "summary": "x", "match": {"all": ["@missing"], "any": []}}]
            )
        with self.assertRaises(ValueError):
            response_signals.validate_playbooks(
                [{"id": "bad", "summary": "x", "match": {"all": ["re:("], "any": []}}]
            )
        with self.assertRaises(ValueError):
            response_signals.validate_playbooks(
                [{"id": "bad", "summary": "x", "match": {"all": [], "any": []}}]
            )
        with self.assertRaises(ValueError):
            response_signals.validate_playbooks(
                [
                    {"id": "dup", "summary": "x", "match": {"all": ["@php"], "any": []}},
                    {"id": "dup", "summary": "y", "match": {"all": ["@php"], "any": []}},
                ]
            )

    def test_large_input_is_truncated_and_non_string_rejected(self) -> None:
        big = "A" * (response_signals.MAX_INPUT_BYTES + 10)
        result = response_signals.evaluate_signals(big)
        self.assertTrue(result["truncated"])
        with self.assertRaises(ValueError):
            response_signals.scan_response_signals(b"bytes")  # type: ignore[arg-type]

    def test_safe_tool_wrappers_work_locally(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tools = SafeTypedTools(case_dir=tmp)
            output, _progress, err = asyncio.run(
                tools.execute(
                    "response_signals",
                    {"text": "phpinfo() X-Powered-By: PHP JWT eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig"},
                )
            )
            payload = json.loads(output)
            self.assertIsNone(err)
            self.assertTrue(payload["ok"])
            names = {entry["name"] for entry in payload["signals"]}
            self.assertIn("php", names)
            self.assertIn("jwt", names)
            self.assertNotIn("eyJhbGciOiJIUzI1NiJ9", output)

            output, _progress, err = asyncio.run(
                tools.execute(
                    "response_signals", {"text": 5}
                )
            )
            payload = json.loads(output)
            self.assertFalse(payload["ok"])
            self.assertEqual(err, 400)


if __name__ == "__main__":
    unittest.main()
