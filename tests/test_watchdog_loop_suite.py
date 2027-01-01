"""Deterministic tests for the expanded mechanical loop-detection watchdog suite."""

from __future__ import annotations

import unittest

from bounty_hunter.core.models import ErrorKind, WatchdogAction
from bounty_hunter.core.watchdog import (
    Watchdog,
    action_fingerprint,
    near_action_fingerprint,
    normalize_action_args,
)


class WatchdogLoopSuiteTests(unittest.TestCase):
    def _assert_event_sane(self, ev, *, task_id: str, branch_id: str) -> None:
        self.assertEqual(ev.task_id, task_id)
        self.assertEqual(ev.branch_id, branch_id)
        self.assertIn(ev.layer, (1, 2, 3))
        self.assertTrue(ev.reason)
        self.assertIsInstance(ev.fingerprint, str)
        self.assertIsInstance(ev.repeat_count, int)
        self.assertIsInstance(ev.idle_turns, int)

    # P1 -----------------------------------------------------------------
    def test_p1_exact_repeat_warns_at_2_kills_at_3(self):
        wd = Watchdog(warn_repeats=2, kill_repeats=3, max_idle_turns=100)
        args = {"command": "curl TOPSECRET"}
        out = "SECRETOUT same output"
        ev1 = wd.record_action("t1", "b1", "sandbox_exec", args, out, advance_idle=False)
        ev2 = wd.record_action("t1", "b1", "sandbox_exec", args, out, advance_idle=False)
        ev3 = wd.record_action("t1", "b1", "sandbox_exec", args, out, advance_idle=False)
        self.assertEqual(ev1.action, WatchdogAction.ALLOW)
        self.assertEqual(ev2.action, WatchdogAction.WARN)
        self.assertEqual(ev3.action, WatchdogAction.KILL_BRANCH)
        self.assertEqual(ev3.layer, 1)
        self.assertIn("action loop", ev3.reason.lower())
        self.assertEqual(ev3.repeat_count, 3)
        self.assertTrue(ev3.fingerprint)
        for ev in (ev1, ev2, ev3):
            self._assert_event_sane(ev, task_id="t1", branch_id="b1")
            self.assertNotIn("TOPSECRET", ev.reason)
            self.assertNotIn("SECRETOUT", ev.reason)

    def test_p1_changed_output_allows_polling(self):
        wd = Watchdog(warn_repeats=2, kill_repeats=3, max_idle_turns=100)
        args = {"url": "https://example.com/status"}
        for idx in range(6):
            ev = wd.record_action(
                "t1", "b-poll", "http_get", args, f"status=queued-{idx}",
                has_progress=True, advance_idle=False,
            )
            self.assertEqual(ev.action, WatchdogAction.ALLOW, ev.reason)
        self.assertEqual(wd.branch_call_count("b-poll"), 6)

    def test_p1_different_call_resets_consecutive_streak(self):
        wd = Watchdog(warn_repeats=2, kill_repeats=3, max_idle_turns=100)
        ev1 = wd.record_action("t1", "b-reset", "rg", {"p": "a"}, "out", advance_idle=False)
        ev2 = wd.record_action("t1", "b-reset", "rg", {"p": "a"}, "out", advance_idle=False)
        ev_b = wd.record_action("t1", "b-reset", "rg", {"p": "b"}, "other", advance_idle=False)
        ev3 = wd.record_action("t1", "b-reset", "rg", {"p": "a"}, "out", advance_idle=False)
        ev4 = wd.record_action("t1", "b-reset", "rg", {"p": "a"}, "out", advance_idle=False)
        self.assertEqual(ev1.action, WatchdogAction.ALLOW)
        self.assertEqual(ev2.action, WatchdogAction.WARN)
        self.assertEqual(ev_b.action, WatchdogAction.ALLOW)
        self.assertEqual(ev3.action, WatchdogAction.ALLOW)
        self.assertEqual(ev4.action, WatchdogAction.WARN)
        self.assertEqual(ev4.repeat_count, 2)

    # P2 -----------------------------------------------------------------
    def test_p2_oscillation_ababab_unchanged_kills_at_3_cycles(self):
        wd = Watchdog(max_idle_turns=100)
        a = {"url": "https://example.com/a"}
        b = {"url": "https://example.com/b"}
        actions = []
        for idx in range(5):
            tool, args, out = (("http_get", a, "sameA") if idx % 2 == 0 else ("http_get", b, "sameB"))
            ev = wd.record_action("t1", "b-osc", tool, args, out, advance_idle=False)
            actions.append(ev.action)
        self.assertTrue(all(action == WatchdogAction.ALLOW for action in actions))
        ev6 = wd.record_action("t1", "b-osc", "http_get", b, "sameB", advance_idle=False)
        self.assertEqual(ev6.action, WatchdogAction.KILL_BRANCH)
        self.assertEqual(ev6.layer, 1)
        self.assertIn("oscillation loop", ev6.reason.lower())
        self.assertIn("A-B-A-B-A-B", ev6.reason)
        self.assertIn("unchanged output", ev6.reason.lower())
        self.assertIn("http_get", ev6.reason)
        self.assertEqual(ev6.repeat_count, 3)
        self.assertTrue(ev6.fingerprint)
        self._assert_event_sane(ev6, task_id="t1", branch_id="b-osc")

    def test_p2_oscillation_allows_changed_outputs(self):
        wd = Watchdog(max_idle_turns=100, oscillation_cycles=3)
        for idx in range(8):
            is_a = idx % 2 == 0
            args = {"url": "https://example.com/a" if is_a else "https://example.com/b"}
            out = f"out-{idx}"
            ev = wd.record_action(
                "t1", "b-osc-change", "http_get", args, out,
                has_progress=True, advance_idle=False,
            )
            self.assertEqual(ev.action, WatchdogAction.ALLOW, ev.reason)

    def test_p2_oscillation_resets_when_third_call_interrupts(self):
        wd = Watchdog(max_idle_turns=100, oscillation_cycles=3)
        a = {"url": "https://example.com/a"}
        b = {"url": "https://example.com/b"}
        c = {"url": "https://example.com/c"}
        sequence = [a, b, a, b, c, a, b, a, b]
        for args in sequence:
            out = "C-out" if args is c else ("A-out" if args is a else "B-out")
            ev = wd.record_action("t1", "b-osc-reset", "http_get", args, out, advance_idle=False)
            self.assertEqual(ev.action, WatchdogAction.ALLOW, ev.reason)

    def test_p2_configurable_cycles_and_optional_warning_threshold(self):
        wd = Watchdog(oscillation_cycles=2, max_idle_turns=100)
        a = {"url": "https://example.com/a"}
        b = {"url": "https://example.com/b"}
        for idx in range(3):
            args = a if idx % 2 == 0 else b
            out = "A" if args is a else "B"
            ev = wd.record_action("t1", "b-osc2", "fetch", args, out, advance_idle=False)
            self.assertEqual(ev.action, WatchdogAction.ALLOW)
        ev4 = wd.record_action("t1", "b-osc2", "fetch", b, "B", advance_idle=False)
        self.assertEqual(ev4.action, WatchdogAction.KILL_BRANCH)
        self.assertIn("oscillation loop", ev4.reason.lower())

        wd_warn = Watchdog(
            oscillation_cycles=3, oscillation_warn_cycles=2, max_idle_turns=100,
        )
        ev4w = None
        for idx in range(4):
            args = a if idx % 2 == 0 else b
            out = "A" if args is a else "B"
            ev4w = wd_warn.record_action("t1", "b-osc-warn", "fetch", args, out, advance_idle=False)
            if idx < 3:
                self.assertEqual(ev4w.action, WatchdogAction.ALLOW)
        assert ev4w is not None
        self.assertEqual(ev4w.action, WatchdogAction.WARN)
        self.assertIn("oscillation", ev4w.reason.lower())

    # P3 -----------------------------------------------------------------
    def test_p3_normalize_action_args_whitespace_url_paths_query_order(self):
        raw = {
            "url": "https://example.com//api//v1/?b=2&a=1&b=0",
            "note": "  hello   world\n",
            "nested": [{"path": "/x//y/?z=1&a=2", "value": 7}],
            "method": "POST",
        }
        normalized = normalize_action_args(raw)
        self.assertEqual(
            normalized["url"],
            "https://example.com/api/v1?a=1&b=0&b=2",
        )
        self.assertEqual(normalized["note"], "hello world")
        self.assertEqual(normalized["nested"][0]["path"], "/x/y?a=2&z=1")
        self.assertEqual(normalized["nested"][0]["value"], 7)
        self.assertEqual(normalized["method"], "POST")
        # Pure helper: input is not mutated.
        self.assertIn("  hello   world", raw["note"])
        # Conservative: different paths / methods are not merged.
        self.assertNotEqual(
            normalize_action_args({"url": "https://example.com/api/v1", "method": "GET"}),
            normalize_action_args({"url": "https://example.com/api/v2", "method": "GET"}),
        )
        self.assertNotEqual(
            normalize_action_args({"url": "https://example.com/api/v1", "method": "GET"}),
            normalize_action_args({"url": "https://example.com/api/v1", "method": "POST"}),
        )
        self.assertNotEqual(
            action_fingerprint("http_get", {"url": "https://e.com/a"}),
            action_fingerprint("http_get", {"url": "https://e.com/b"}),
        )
        self.assertEqual(
            near_action_fingerprint(
                "http_get", {"url": "https://e.com//a/?b=2&a=1"}, "same",
            ),
            near_action_fingerprint(
                "http_get", {"url": "https://e.com/a?a=1&b=2"}, "same",
            ),
        )
        self.assertNotEqual(
            near_action_fingerprint("http_get", {"url": "https://e.com/a", "method": "GET"}, "same"),
            near_action_fingerprint("http_get", {"url": "https://e.com/a", "method": "POST"}, "same"),
        )

    def test_p3_near_duplicate_warns_at_3_kills_at_4(self):
        wd = Watchdog(
            near_duplicate_warn_repeats=3,
            near_duplicate_kill_repeats=4,
            max_idle_turns=100,
        )
        variants = [
            {"url": "https://example.com//api/v1/?b=2&a=1", "note": "hello   world"},
            {"url": "https://example.com/api/v1?a=1&b=2", "note": " hello world "},
            {"url": "https://example.com/api/v1/?b=2&a=1", "note": "hello world"},
            {"url": "https://example.com//api//v1?a=1&b=2", "note": "hello  world"},
        ]
        events = [
            wd.record_action("t1", "b-near", "http_get", args, "same output", advance_idle=False)
            for args in variants
        ]
        self.assertEqual(events[0].action, WatchdogAction.ALLOW)
        self.assertEqual(events[1].action, WatchdogAction.ALLOW)
        self.assertEqual(events[2].action, WatchdogAction.WARN)
        self.assertIn("near-duplicate", events[2].reason.lower())
        self.assertEqual(events[2].layer, 1)
        self.assertTrue(events[2].fingerprint)
        self.assertEqual(events[3].action, WatchdogAction.KILL_BRANCH)
        self.assertEqual(events[3].layer, 1)
        self.assertIn("near-duplicate", events[3].reason.lower())
        self.assertEqual(events[3].fingerprint, events[2].fingerprint)
        self.assertEqual(events[3].repeat_count, 4)
        for ev in events:
            self._assert_event_sane(ev, task_id="t1", branch_id="b-near")
            self.assertNotIn("example.com", ev.reason)
            self.assertNotIn("hello", ev.reason)

    def test_p3_different_paths_or_methods_do_not_merge_near_duplicates(self):
        wd = Watchdog(
            near_duplicate_warn_repeats=3,
            near_duplicate_kill_repeats=4,
            max_idle_turns=100,
        )
        calls = [
            ("https://example.com//a/?b=2&a=1", "GET"),
            ("https://example.com/a?a=1&b=2", "GET"),
            ("https://example.com//b/?b=2&a=1", "GET"),
            ("https://example.com/b?a=1&b=2", "GET"),
            ("https://example.com//a/?b=2&a=1", "POST"),
            ("https://example.com/a?a=1&b=2", "POST"),
        ]
        for idx, (url, method) in enumerate(calls):
            ev = wd.record_action(
                "t1", "b-near-diff", "http_get",
                {"url": url, "method": method}, f"resp-{idx}",
                has_progress=True, advance_idle=False,
            )
            self.assertEqual(ev.action, WatchdogAction.ALLOW, ev.reason)

    # P4 -----------------------------------------------------------------
    def test_p4_reasoning_copy_loop_warns_at_2_kills_at_3(self):
        wd = Watchdog(reasoning_min_chars=40, reasoning_repeat_kill=3, max_idle_turns=100)
        reasoning = (
            "I will inspect the authentication flow carefully to identify any IDOR issue "
            "in the order endpoint REASONINGSECRET."
        )
        ev1 = wd.record_reasoning("t1", "b-reason", reasoning)
        ev2 = wd.record_reasoning("t1", "b-reason", "  ".join(reasoning.split()))
        ev3 = wd.record_reasoning("t1", "b-reason", reason := reasoning.replace(" ", "\n"))
        self.assertGreater(len(reason), 40)
        self.assertEqual(ev1.action, WatchdogAction.ALLOW)
        self.assertEqual(ev2.action, WatchdogAction.WARN)
        self.assertIn("reasoning copy-loop", ev2.reason.lower())
        self.assertIn("reset_reasoning", ev2.reason)
        self.assertEqual(ev3.action, WatchdogAction.KILL_BRANCH)
        self.assertEqual(ev3.layer, 1)
        self.assertEqual(ev3.repeat_count, 3)
        self.assertEqual(ev2.fingerprint, ev3.fingerprint)
        for ev in (ev1, ev2, ev3):
            self._assert_event_sane(ev, task_id="t1", branch_id="b-reason")
            self.assertNotIn("REASONINGSECRET", ev.reason)
            self.assertNotIn("authentication", ev.reason)

    def test_p4_short_filler_ignored_and_resets_reasoning_streak(self):
        wd = Watchdog(reasoning_min_chars=40, reasoning_repeat_kill=3, max_idle_turns=100)
        long_reasoning = (
            "I will inspect the authentication flow carefully to identify any IDOR issue "
            "in the order endpoint."
        )
        self.assertEqual(wd.record_reasoning("t1", "b-short", long_reasoning).action, WatchdogAction.ALLOW)
        ev_short = wd.record_reasoning("t1", "b-short", "short filler")
        self.assertEqual(ev_short.action, WatchdogAction.ALLOW)
        self.assertEqual(wd.reasoning_streak("b-short"), 0)
        ev_after = wd.record_reasoning("t1", "b-short", long_reasoning)
        self.assertEqual(ev_after.action, WatchdogAction.ALLOW)
        self.assertEqual(wd.reasoning_streak("b-short"), 1)

    def test_p4_reset_reasoning_and_reset_branch_clear_state(self):
        wd = Watchdog(reasoning_min_chars=40, reasoning_repeat_kill=3, max_idle_turns=100)
        reasoning = (
            "I will inspect the authentication flow carefully to identify any IDOR issue "
            "in the order endpoint."
        )
        wd.record_reasoning("t1", "b-r1", reasoning)
        self.assertEqual(wd.record_reasoning("t1", "b-r1", reasoning).action, WatchdogAction.WARN)
        wd.reset_reasoning("b-r1")
        self.assertEqual(wd.reasoning_streak("b-r1"), 0)
        self.assertEqual(wd.record_reasoning("t1", "b-r1", reasoning).action, WatchdogAction.ALLOW)
        self.assertEqual(wd.record_reasoning("t1", "b-r1", reasoning).action, WatchdogAction.WARN)
        wd.reset_branch("b-r1")
        self.assertEqual(wd.record_reasoning("t1", "b-r1", reasoning).action, WatchdogAction.ALLOW)

    def test_p4_identical_reasoning_detected_across_varying_tool_args(self):
        wd = Watchdog(reasoning_min_chars=40, reasoning_repeat_kill=3, max_idle_turns=100)
        reasoning = (
            "I will inspect the authentication flow carefully to identify any IDOR issue "
            "in the order endpoint."
        )
        ev1 = wd.record_turn("t1", "b-var", has_progress=True, reasoning=reasoning)
        self.assertEqual(ev1.action, WatchdogAction.ALLOW)
        ev_action1 = wd.record_action(
            "t1", "b-var", "read_file", {"path": "/a"}, "a", has_progress=True, advance_idle=False,
        )
        self.assertEqual(ev_action1.action, WatchdogAction.ALLOW)
        ev2 = wd.record_turn("t1", "b-var", has_progress=True, reasoning=reasoning)
        self.assertEqual(ev2.action, WatchdogAction.WARN)
        ev_action2 = wd.record_action(
            "t1", "b-var", "read_file", {"path": "/b"}, "b", has_progress=True, advance_idle=False,
        )
        self.assertEqual(ev_action2.action, WatchdogAction.ALLOW)
        ev3 = wd.record_turn("t1", "b-var", has_progress=True, reasoning=reasoning)
        self.assertEqual(ev3.action, WatchdogAction.KILL_BRANCH)
        self.assertIn("reasoning copy-loop", ev3.reason.lower())

    # P5 -----------------------------------------------------------------
    def test_p5_repeated_identical_error_kills_at_threshold(self):
        wd = Watchdog(
            error_loop_kill_repeats=3,
            transient_max_retries=3,
            max_idle_turns=100,
        )
        ev1 = wd.record_error("t1", "b-err", status_code=404, message="Not  Found SECRETMSG")
        ev2 = wd.record_error("t1", "b-err", status_code=404, message="not found SECRETMSG")
        ev3 = wd.record_error("t1", "b-err", status_code=404, message="Not Found SECRETMSG")
        self.assertEqual(ev1.action, WatchdogAction.WARN)
        self.assertEqual(ev2.action, WatchdogAction.WARN)
        self.assertEqual(ev3.action, WatchdogAction.KILL_BRANCH)
        self.assertEqual(ev3.layer, 3)
        self.assertEqual(ev3.error_kind, ErrorKind.FATAL)
        self.assertIn("error loop", ev3.reason.lower())
        self.assertIn("status=404", ev3.reason)
        self.assertTrue(ev3.fingerprint)
        for ev in (ev1, ev2, ev3):
            self._assert_event_sane(ev, task_id="t1", branch_id="b-err")
            self.assertNotIn("SECRETMSG", ev.reason)
            self.assertNotIn("found", ev.reason.lower())

    def test_p5_different_errors_do_not_trigger_premature_kill(self):
        wd = Watchdog(error_loop_kill_repeats=3, max_idle_turns=100)
        calls = [
            (404, "not found /a"),
            (400, "bad request /a"),
            (404, "not found /b"),
            (422, "unprocessable entity"),
            (404, "not found /a"),
        ]
        for status, message in calls:
            ev = wd.record_error("t1", "b-err-diff", status_code=status, message=message)
            self.assertNotEqual(ev.action, WatchdogAction.KILL_BRANCH, ev.reason)

    def test_p5_permanent_error_still_kills_first_time(self):
        wd = Watchdog(max_idle_turns=100)
        ev_policy = wd.record_error("t1", "b-perm", status_code=403, message="scope refusal SECRETMSG")
        self.assertEqual(ev_policy.action, WatchdogAction.KILL_BRANCH)
        self.assertEqual(ev_policy.layer, 3)
        self.assertEqual(ev_policy.error_kind, ErrorKind.PERMANENT_POLICY)
        self.assertIn("permanent error", ev_policy.reason.lower())
        self.assertNotIn("SECRETMSG", ev_policy.reason)
        ev_env = wd.record_error("t1", "b-perm-env", message="missing build toolchain")
        self.assertEqual(ev_env.action, WatchdogAction.KILL_BRANCH)
        self.assertEqual(ev_env.error_kind, ErrorKind.PERMANENT_ENV)

    def test_p5_transient_backoff_budget_still_works(self):
        wd = Watchdog(
            transient_max_retries=3,
            backoff_base_seconds=2.0,
            error_loop_kill_repeats=3,
            max_idle_turns=100,
        )
        expected_delays = ["2.0", "4.0", "8.0"]
        for idx, delay in enumerate(expected_delays, start=1):
            ev = wd.record_error("t1", "b-trans", status_code=429, message="rate limited")
            self.assertEqual(ev.action, WatchdogAction.BACKOFF)
            self.assertEqual(ev.layer, 3)
            self.assertEqual(ev.error_kind, ErrorKind.TRANSIENT)
            self.assertIn(f"retry {idx}/3", ev.reason)
            self.assertIn(f"backoff {delay}s", ev.reason)
        ev4 = wd.record_error("t1", "b-trans", status_code=429, message="rate limited")
        self.assertEqual(ev4.action, WatchdogAction.KILL_BRANCH)
        self.assertIn("transient retry budget exhausted", ev4.reason.lower())

    # P6 -----------------------------------------------------------------
    def test_p6_per_turn_and_per_branch_tool_call_caps(self):
        wd = Watchdog(
            max_tool_calls_per_turn=3,
            max_tool_calls_per_branch=10,
            max_idle_turns=100,
        )
        for idx in range(3):
            ev = wd.record_tool_call("t1", "b-flood-turn", turn=1)
            self.assertEqual(ev.action, WatchdogAction.ALLOW, f"call {idx}")
        ev4 = wd.record_tool_call("t1", "b-flood-turn", turn=1)
        self.assertEqual(ev4.action, WatchdogAction.KILL_BRANCH)
        self.assertEqual(ev4.layer, 2)
        self.assertIn("tool call flood", ev4.reason.lower())
        self.assertIn("per-turn cap 3", ev4.reason)
        self.assertEqual(wd.turn_call_count("b-flood-turn", 1), 4)

        wd2 = Watchdog(
            max_tool_calls_per_turn=100,
            max_tool_calls_per_branch=3,
            max_idle_turns=100,
        )
        for idx in range(3):
            ev = wd2.record_action(
                "t1", "b-flood-branch", "read_file", {"path": f"/f{idx}"}, f"out-{idx}",
                has_progress=True, advance_idle=False, turn=2,
            )
            self.assertEqual(ev.action, WatchdogAction.ALLOW, ev.reason)
        ev_branch = wd2.record_action(
            "t1", "b-flood-branch", "read_file", {"path": "/f3"}, "out-3",
            has_progress=True, advance_idle=False, turn=2,
        )
        self.assertEqual(ev_branch.action, WatchdogAction.KILL_BRANCH)
        self.assertEqual(ev_branch.layer, 2)
        self.assertIn("tool call flood", ev_branch.reason.lower())
        self.assertIn("per-branch cap 3", ev_branch.reason)

    def test_p6_record_action_per_turn_cap(self):
        wd = Watchdog(
            max_tool_calls_per_turn=2,
            max_tool_calls_per_branch=100,
            max_idle_turns=100,
        )
        for idx in range(2):
            ev = wd.record_action(
                "t1", "b-action-flood", "search_files", {"pattern": f"p{idx}"}, f"o{idx}",
                has_progress=True, advance_idle=False, turn=5,
            )
            self.assertEqual(ev.action, WatchdogAction.ALLOW)
        ev3 = wd.record_action(
            "t1", "b-action-flood", "search_files", {"pattern": "p2"}, "o2",
            has_progress=True, advance_idle=False, turn=5,
        )
        self.assertEqual(ev3.action, WatchdogAction.KILL_BRANCH)
        self.assertIn("per-turn cap 2", ev3.reason)
        self.assertEqual(wd.branch_call_count("b-action-flood"), 3)

    # P7 / reset / config / compatibility --------------------------------
    def test_reset_branch_isolates_other_branch_state(self):
        wd = Watchdog(reasoning_min_chars=40, error_loop_kill_repeats=5, max_idle_turns=100)
        reasoning = (
            "I will inspect the authentication flow carefully to identify any IDOR issue "
            "in the order endpoint."
        )
        wd.record_turn("t1", "b1", has_progress=False)
        wd.record_turn("t1", "b1", has_progress=False)
        wd.record_reasoning("t1", "b1", reasoning)
        wd.record_reasoning("t1", "b1", reasoning)
        wd.record_error("t1", "b1", status_code=404, message="not found")
        wd.record_tool_call("t1", "b1", turn=1, count=2)

        wd.record_turn("t1", "b2", has_progress=False)
        wd.record_tool_call("t1", "b2", turn=1, count=1)

        self.assertEqual(wd.idle_turns("b1"), 2)
        self.assertEqual(wd.reasoning_streak("b1"), 2)
        self.assertEqual(wd.error_streak("b1"), 1)
        self.assertEqual(wd.branch_call_count("b1"), 2)

        wd.reset_branch("b1")
        self.assertEqual(wd.idle_turns("b1"), 0)
        self.assertEqual(wd.reasoning_streak("b1"), 0)
        self.assertEqual(wd.error_streak("b1"), 0)
        self.assertEqual(wd.branch_call_count("b1"), 0)
        self.assertEqual(wd.turn_call_count("b1", 1), 0)
        # Other branch untouched.
        self.assertEqual(wd.idle_turns("b2"), 1)
        self.assertEqual(wd.branch_call_count("b2"), 1)
        self.assertEqual(wd.turn_call_count("b2", 1), 1)
        snap = wd.snapshot()
        self.assertNotIn("b1", snap["branches"])
        self.assertIn("b2", snap["branches"])
        self.assertEqual(snap["branches"]["b2"]["tool_calls"], 1)
        # Fresh b1 state starts loop counters over.
        ev1 = wd.record_action("t1", "b1", "rg", {"p": "x"}, "out", advance_idle=False)
        ev2 = wd.record_action("t1", "b1", "rg", {"p": "x"}, "out", advance_idle=False)
        self.assertEqual(ev1.action, WatchdogAction.ALLOW)
        self.assertEqual(ev2.action, WatchdogAction.WARN)

    def test_from_mapping_parses_config_and_ignores_unknown_or_invalid(self):
        wd = Watchdog.from_mapping(
            {
                "action_loop_warn_repeats": 4,
                "action_loop_kill_repeats": 6,
                "max_idle_turns": "20",
                "transient_max_retries": 5,
                "transient_backoff_base_seconds": "1.5",
                "permanent_max_retries": 2,
                "oscillation_cycles": 4,
                "oscillation_warn_cycles": 2,
                "near_duplicate_warn_repeats": 5,
                "near_duplicate_kill_repeats": 7,
                "reasoning_min_chars": 60,
                "reasoning_repeat_kill": 4,
                "error_loop_kill_repeats": 5,
                "max_tool_calls_per_turn": 30,
                "max_tool_calls_per_branch": 300,
                "unknown_future_key": {"nested": True},
            }
        )
        self.assertEqual(wd.warn_repeats, 4)
        self.assertEqual(wd.kill_repeats, 6)
        self.assertEqual(wd.max_idle_turns, 20)
        self.assertEqual(wd.transient_max_retries, 5)
        self.assertEqual(wd.backoff_base_seconds, 1.5)
        self.assertEqual(wd.permanent_max_retries, 2)
        self.assertEqual(wd.oscillation_cycles, 4)
        self.assertEqual(wd.oscillation_warn_cycles, 2)
        self.assertEqual(wd.near_duplicate_warn_repeats, 5)
        self.assertEqual(wd.near_duplicate_kill_repeats, 7)
        self.assertEqual(wd.reasoning_min_chars, 60)
        self.assertEqual(wd.reasoning_repeat_kill, 4)
        self.assertEqual(wd.error_loop_kill_repeats, 5)
        self.assertEqual(wd.max_tool_calls_per_turn, 30)
        self.assertEqual(wd.max_tool_calls_per_branch, 300)
        self.assertEqual(wd.thresholds["oscillation_cycles"], 4)
        self.assertEqual(wd.thresholds["max_tool_calls_per_branch"], 300)

        invalid = Watchdog.from_mapping(
            {
                "action_loop_warn_repeats": "bad",
                "action_loop_kill_repeats": -3,
                "max_idle_turns": 0,
                "transient_max_retries": 999999,
                "transient_backoff_base_seconds": "nan",
                "oscillation_cycles": 0,
                "oscillation_warn_cycles": 99,
                "reasoning_min_chars": -10,
                "reasoning_repeat_kill": 1,
                "max_tool_calls_per_turn": "many",
                "still_unknown": 123,
            }
        )
        defaults = Watchdog()
        for attr in (
            "warn_repeats",
            "kill_repeats",
            "max_idle_turns",
            "transient_max_retries",
            "backoff_base_seconds",
            "permanent_max_retries",
            "oscillation_cycles",
            "oscillation_warn_cycles",
            "near_duplicate_warn_repeats",
            "near_duplicate_kill_repeats",
            "reasoning_min_chars",
            "reasoning_repeat_kill",
            "error_loop_kill_repeats",
            "max_tool_calls_per_turn",
            "max_tool_calls_per_branch",
        ):
            self.assertEqual(getattr(invalid, attr), getattr(defaults, attr), attr)

        # Invalid ordering is repaired to a safe kill > warn boundary.
        repaired = Watchdog.from_mapping(
            {"action_loop_warn_repeats": 5, "action_loop_kill_repeats": 3,
             "near_duplicate_warn_repeats": 6, "near_duplicate_kill_repeats": 4},
        )
        self.assertEqual(repaired.warn_repeats, 5)
        self.assertEqual(repaired.kill_repeats, 6)
        self.assertEqual(repaired.near_duplicate_warn_repeats, 6)
        self.assertEqual(repaired.near_duplicate_kill_repeats, 7)

        # Non-mapping and None fall back to defaults.
        self.assertEqual(Watchdog.from_mapping(None).thresholds, defaults.thresholds)
        self.assertEqual(Watchdog.from_mapping("invalid").thresholds, defaults.thresholds)  # type: ignore[arg-type]

    def test_backward_compatible_constructor_and_calls(self):
        wd = Watchdog(
            warn_repeats=2,
            kill_repeats=3,
            max_idle_turns=6,
            transient_max_retries=3,
            permanent_max_retries=0,
            backoff_base_seconds=2.0,
        )
        ev1 = wd.record_action("t1", "b1", "rg", {"pattern": "foo"}, "no matches", has_progress=True)
        ev2 = wd.record_action("t1", "b1", "rg", {"pattern": "foo"}, "no matches", has_progress=True)
        ev3 = wd.record_action("t1", "b1", "rg", {"pattern": "foo"}, "no matches", has_progress=True)
        self.assertEqual([ev1.action, ev2.action, ev3.action], [
            WatchdogAction.ALLOW, WatchdogAction.WARN, WatchdogAction.KILL_BRANCH,
        ])
        turn = wd.record_turn("t1", "b2", has_progress=False)
        self.assertEqual(turn.action, WatchdogAction.ALLOW)
        self.assertEqual(turn.layer, 2)
        self.assertEqual(turn.idle_turns, 1)
        err = wd.record_error("t1", "b3", status_code=429, message="rate limited")
        self.assertEqual(err.action, WatchdogAction.BACKOFF)
        self.assertEqual(err.layer, 3)


if __name__ == "__main__":
    unittest.main()
