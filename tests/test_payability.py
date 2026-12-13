"""Tests for Wave 1A platform-neutral payability, currency, SLSA, and policy quote checks."""

from __future__ import annotations

import unittest

from bounty_hunter.core.payability import (
    DEFAULT_ACCEPTED_CURRENCIES,
    auditable_repos,
    max_payout,
    payout_confidence,
    payout_rank,
    screen_payability,
    verify_policy_quote,
)


class PayabilityTests(unittest.TestCase):
    def _record(self, **overrides):
        base = {
            "platform": "hackerone",
            "handle": "acme",
            "submission_state": "open",
            "offers_bounties": True,
            "rejecting_submissions": False,
            "resolved_report_count": 50,
            "payout_currency": "USD",
            "policy": "We pay bounties from USD $500 to $10,000 for valid vulnerabilities.",
            "assets": [
                {"asset_type": "SOURCE_CODE", "asset_identifier": "acme/api", "eligible_for_bounty": True},
            ],
        }
        base.update(overrides)
        return base

    def test_open_cash_paying_program_passes(self):
        v = screen_payability(self._record())
        self.assertTrue(v.eligible, v.reason)
        self.assertEqual(v.accepted_currency, "USD")
        self.assertEqual(v.max_payout, 10000)

    def test_nextcloud_disclaimer_and_kudos_rejected(self):
        for policy in (
            "We have temporarily suspended our paid bounty program and no financial rewards will be awarded.",
            "Recognition-only program.",
            "Points-only rewards, no payout.",
            "Swag-only VDP.",
        ):
            v = screen_payability(self._record(policy=policy))
            self.assertFalse(v.eligible, policy)

    def test_scoped_asset_exclusion_preserves_elastic_paying_program(self):
        policy = (
            "Note: Fizzy is not eligible for a bounty as it is free.\n"
            "Bounty amounts range from $100 to $10,000 and are paid at triage."
        )
        v = screen_payability(self._record(handle="elastic", policy=policy))
        self.assertTrue(v.eligible, v.reason)

    def test_payout_currency_screening(self):
        self.assertEqual(DEFAULT_ACCEPTED_CURRENCIES, ("USD", "EUR", "GBP", "USDC", "USDT"))
        for cur in ("USD", "EUR", "GBP", "USDC", "USDT"):
            v = screen_payability(self._record(payout_currency=cur))
            self.assertTrue(v.eligible, cur)
        for bad in ("POINTS", "SWAG", "KUDOS", "XYZCOIN"):
            v = screen_payability(self._record(payout_currency=bad))
            self.assertFalse(v.eligible, bad)
            self.assertIn("currency", v.reason.lower())

    def test_slsa_supply_chain_only_rejects_app_logic(self):
        slsa_assets = [
            {"asset_type": "WILDCARD", "asset_identifier": "*.acme.test", "eligible_for_bounty": True},
            {
                "asset_type": "OTHER",
                "asset_identifier": "Software Supply Chain",
                "eligible_for_bounty": True,
                "instruction": "SLSA: build workflows, dependency confusion",
            },
        ]
        v = screen_payability(self._record(assets=slsa_assets), hint="connectors", app_logic=True)
        self.assertFalse(v.eligible)
        self.assertIn("SLSA", v.reason)

    def test_layer3_policy_quote_verification_blocks_hallucination(self):
        raw = "Security Bounty Program: Rewards range from $250 to $5,000 USD for verified reports."
        self.assertTrue(verify_policy_quote(raw, "Rewards range from $250 to $5,000 USD"))
        self.assertFalse(verify_policy_quote(raw, "We pay $50,000 for any bug"))
        self.assertFalse(verify_policy_quote("No monetary bounties offered.", "No monetary bounties offered."))
        # Program-wide disclaimer must NOT be bypassed by a positive payout phrase elsewhere in text
        suspended = (
            "We have temporarily suspended our paid bounty program. "
            "Previously our bounty amounts were $100-$5000."
        )
        self.assertFalse(verify_policy_quote(suspended, "bounty amounts were $100-$5000"))
        # Narrow scoped asset exclusion WITH positive payout still passes
        scoped = (
            "Note: Fizzy is not eligible for a bounty. "
            "Bounty amounts range from $100 to $10,000."
        )
        self.assertTrue(verify_policy_quote(scoped, "Bounty amounts range from $100 to $10,000."))

    def test_wildcard_only_or_unmatched_hint_fails_closed(self):
        wildcard_only = [
            {"asset_type": "WILDCARD", "asset_identifier": "*.acme.test", "eligible_for_bounty": True},
        ]
        v = screen_payability(self._record(assets=wildcard_only), hint="connectors", app_logic=True)
        self.assertFalse(v.eligible)
        v2 = screen_payability(self._record(assets=wildcard_only))
        self.assertFalse(v2.eligible)

    def test_auditable_repos_and_ranking_helpers(self):
        repos = auditable_repos(["acme/bug-bounty-profiles", "acme/core-api", "acme/core-docs"])
        self.assertEqual(repos, ["acme/core-api"])
        self.assertEqual(payout_confidence({"policy": "Up to $5,000"}), "stated")
        self.assertEqual(max_payout({"policy": "$500 to $5,000"}), 5000)
        high = {"resolved_report_count": 120, "has_live_surface": True, "max_payout": 5000}
        low = {"resolved_report_count": 5, "has_live_surface": False, "max_payout": 500}
        self.assertGreater(payout_rank(high), payout_rank(low))


if __name__ == "__main__":
    unittest.main()
