"""Shared Platform Contract Test Suite for Wave 2B multi-platform adapters."""

from __future__ import annotations

import asyncio
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from bounty_hunter.core.models import FindingRecord, ProgramDetail, ProgramSummary, ScopeAsset

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "platforms"


def _load_json(name: str):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


class _StubObserver:
    """Deterministic Layer-3 page observer stub."""

    def __init__(self, pages: dict[str, dict]):
        self.pages = pages
        self.calls: list[str] = []

    def observe(self, url: str, *, platform_id: str = "", handle: str = ""):
        from bounty_hunter.platforms.base import ObservedPage

        self.calls.append(url)
        data = self.pages.get(url) or self.pages.get(handle) or {}
        return ObservedPage(
            url=url,
            raw_text=data.get("raw_text", ""),
            extracted_json=data.get("extracted_json", {}),
            policy_evidence=data.get("policy_evidence", ""),
            captcha_or_wall=bool(data.get("captcha_or_wall", False)),
            error=data.get("error", ""),
        )


class PlatformContractTests(unittest.TestCase):
    """Contracts verified identically across all 8 platform adapters."""

    def _build_adapters(self):
        from bounty_hunter.platforms import (
            BugcrowdAdapter,
            DirectVendorAdapter,
            HackenProofAdapter,
            HackerOneAdapter,
            HuntrAdapter,
            ImmunefiAdapter,
            IntigritiAdapter,
            PlatformIdentity,
            YesWeHackAdapter,
        )

        h1_cat = _load_json("hackerone_catalog.json")
        h1_det = _load_json("hackerone_detail.json")
        bc_eng = _load_json("bugcrowd_engagements.json")
        ig_progs = _load_json("intigriti_programs.json")
        ywh_progs = _load_json("yeswehack_programs.json")
        huntr_cat = _load_json("huntr_catalog.json")
        imm_projs = _load_json("immunefi_projects.json")
        hp_mirror = _load_json("hackenproof_mirror.json")

        def h1_fetch(url: str, *, method: str = "GET", headers=None, json_body=None, timeout: float = 20.0):
            if "graphql" in url:
                q = (json_body or {}).get("query", "")
                if "CompleteHacktivityReportIndex" in q:
                    return 200, json.dumps(h1_det["hacktivity"])
                if "team(handle:" in q:
                    if "slsa-corp" in q:
                        return 200, json.dumps({"data": {"team": h1_det["slsa_only"]}})
                    if "nextcloud-like" in q:
                        return 200, json.dumps({"data": {"team": h1_det["nextcloud_disclaimer"]}})
                    return 200, json.dumps(h1_det["graphql_team"])
                return 200, json.dumps(h1_cat)
            if "format=json" in url:
                return 200, json.dumps(h1_det["format_json"])
            return 404, "{}"

        def bc_fetch(url: str, *, method: str = "GET", headers=None, json_body=None, timeout: float = 20.0):
            if "engagements.json" in url:
                return 200, json.dumps(bc_eng)
            if "engagements/fintech-pay.json" in url:
                return 200, json.dumps(bc_eng["engagements"][0])
            if "engagements/kudos-only-vdp.json" in url:
                return 200, json.dumps(bc_eng["engagements"][1])
            return 404, "{}"

        def ig_fetch(url: str, *, method: str = "GET", headers=None, json_body=None, timeout: float = 20.0):
            if "api.intigriti.com" in url:
                return 200, json.dumps(ig_progs)
            return 404, "{}"

        def ywh_fetch(url: str, *, method: str = "GET", headers=None, json_body=None, timeout: float = 20.0):
            if url.endswith("/programs"):
                return 200, json.dumps(ywh_progs)
            if "/programs/euro-saas" in url:
                return 200, json.dumps(ywh_progs["items"][0])
            if "/programs/disabled-prog" in url:
                return 200, json.dumps(ywh_progs["items"][1])
            return 404, "{}"

        def huntr_fetch(url: str, *, method: str = "GET", headers=None, json_body=None, timeout: float = 20.0):
            if "huntr.com" in url:
                return 200, json.dumps(huntr_cat)
            return 404, "{}"

        def imm_fetch(url: str, *, method: str = "GET", headers=None, json_body=None, timeout: float = 20.0):
            if "immunefi" in url or "projects.json" in url:
                return 200, json.dumps(imm_projs)
            return 404, "{}"

        def hp_fetch(url: str, *, method: str = "GET", headers=None, json_body=None, timeout: float = 20.0):
            if "hackenproof_data.json" in url:
                return 200, json.dumps(hp_mirror)
            return 404, "{}"

        hp_observer = _StubObserver(
            {
                "dex-bridge": {
                    "raw_text": "DEX Bridge Security Bounty: Bounty payouts range from $500 to $25,000 USDC. Triaged by HackenProof.",
                    "policy_evidence": "Bounty payouts range from $500 to $25,000 USDC.",
                    "extracted_json": {
                        "handle": "dex-bridge",
                        "name": "DEX Bridge",
                        "submission_state": "open",
                        "offers_bounties": True,
                        "payout_currency": "USDC",
                        "max_payout": 25000,
                        "resolved_report_count": 19,
                        "triaged_by_hackenproof": True,
                        "assets": [
                            {
                                "asset_type": "source",
                                "identifier": "https://github.com/dex-bridge/bridge-contracts",
                                "bounty_eligible": True,
                            }
                        ],
                    },
                }
            }
        )

        return {
            "hackerone": (
                HackerOneAdapter(identity=PlatformIdentity(platform_id="hackerone", username="alice"), fetcher=h1_fetch),
                "acme-cloud",
                "https://hackerone.com/reports/0012345",
                "https://hackerone.com/reports/12345",
                ("http://hackerone.com/reports/12345", "https://hackerone.com.evil.com/reports/12345", "https://hackerone.com/reports/0", "https://hackerone.com/reports/12345/extra"),
                "high",
            ),
            "bugcrowd": (
                BugcrowdAdapter(identity=PlatformIdentity(platform_id="bugcrowd", username="alice"), fetcher=bc_fetch),
                "fintech-pay",
                "https://tracker.bugcrowd.com/submissions/bc-99a1",
                "https://tracker.bugcrowd.com/submissions/bc-99a1",
                ("http://bugcrowd.com/submissions/bc-99a1", "https://bugcrowd.com.evil.com/submissions/bc-99a1", "https://bugcrowd.com/submissions/bc-99a1/notes"),
                "P2",
            ),
            "intigriti": (
                IntigritiAdapter(identity=PlatformIdentity(platform_id="intigriti", username="alice"), fetcher=ig_fetch),
                "eu-bank",
                "https://app.intigriti.com/researcher/submissions/eu-bank/eu-bank/INT-42",
                "https://app.intigriti.com/researcher/submissions/eu-bank/eu-bank/INT-42",
                ("http://app.intigriti.com/submissions/INT-42", "https://app.intigriti.com/submissions/INT-42?x=1", "https://intigriti.evil.com/submissions/INT-42"),
                "high",
            ),
            "yeswehack": (
                YesWeHackAdapter(identity=PlatformIdentity(platform_id="yeswehack", username="alice"), fetcher=ywh_fetch),
                "euro-saas",
                "https://app.yeswehack.com/bugs/YWH-108",
                "https://app.yeswehack.com/bugs/YWH-108",
                ("http://app.yeswehack.com/bugs/YWH-108", "https://app.yeswehack.com/bugs/YWH-108/edit", "https://yeswehack.com/bugs/YWH-108"),
                "high",
            ),
            "huntr": (
                HuntrAdapter(fetcher=huntr_fetch),
                "ml-inference",
                "https://huntr.com/bounties/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                "https://huntr.com/bounties/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                ("http://huntr.com/bounties/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "https://huntr.com/bounties/not-a-uuid", "https://huntr.com/bounties/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/extra"),
                "high",
            ),
            "immunefi": (
                ImmunefiAdapter(fetcher=imm_fetch),
                "defi-vault",
                "https://bugs.immunefi.com/dashboard/submission/IMM-7788",
                "https://bugs.immunefi.com/dashboard/submission/IMM-7788",
                ("http://bugs.immunefi.com/dashboard/submission/IMM-7788", "https://immunefi.com/dashboard/submission/IMM-7788", "https://bugs.immunefi.com/dashboard/submission/IMM-7788/edit"),
                "critical",
            ),
            "hackenproof": (
                HackenProofAdapter(fetcher=hp_fetch, page_observer=hp_observer),
                "dex-bridge",
                "https://hackenproof.com/reports/HP-501",
                "https://hackenproof.com/reports/HP-501",
                ("http://hackenproof.com/reports/HP-501", "https://hackenproof.com/reports/HP-501/details", "https://hackenproof.com.evil.com/reports/HP-501"),
                "high",
            ),
            "direct_vendor": (
                DirectVendorAdapter(programs_dir=FIXTURES / "direct_programs"),
                "vendor-vrp",
                "https://vrp.vendor.test/reports/9001",
                "https://vrp.vendor.test/reports/9001",
                ("http://vrp.vendor.test/reports/9001", "https://vrp.vendor.test/reports/abc", "https://vrp.vendor.test/reports/9001/extra"),
                "high",
            ),
        }

    def test_shared_contract_across_all_8_adapters(self):
        from bounty_hunter.platforms.base import PlatformAdapter

        adapters = self._build_adapters()
        self.assertEqual(len(adapters), 8)
        for pid, (adapter, handle, valid_url, expected_canon, bad_urls, sev) in adapters.items():
            with self.subTest(platform=pid):
                self.assertIsInstance(adapter, PlatformAdapter)
                self.assertEqual(adapter.platform_id, pid)
                self.assertTrue(adapter.display_name)
                self.assertTrue(adapter.directory_hosts())

                catalog = adapter.sync_catalog()
                self.assertTrue(catalog, f"{pid} catalog should be non-empty")
                self.assertTrue(all(isinstance(item, ProgramSummary) for item in catalog))
                self.assertTrue(any(item.program_key == f"{pid}:{handle}" for item in catalog))

                detail = adapter.fetch_program_detail(handle)
                self.assertIsInstance(detail, ProgramDetail)
                self.assertEqual(detail.program_key, f"{pid}:{handle}")
                self.assertTrue(detail.cash_paying)
                self.assertTrue(detail.cash_bounty_verified)
                self.assertTrue(detail.scope_hash)
                self.assertTrue(detail.assets)

                verdict = adapter.screen_cash_payability(detail)
                self.assertTrue(verdict.eligible, f"{pid} verdict failed: {verdict.reason}")

                schema = adapter.submission_schema()
                self.assertEqual(schema.platform_id, pid)
                self.assertIn(sev, schema.severity_levels)

                finding = FindingRecord(
                    finding_id="f-1",
                    case_id="case-1",
                    title="AuthZ fail-open in handler",
                    asset=detail.assets[0].identifier,
                    scope_entry=detail.assets[0].identifier,
                    severity=sev,
                    summary="Missing tenant check allows cross-tenant read.",
                    confirmed_impact="Unauthorized read of another tenant resource.",
                    reproduction_steps=["1. Send GET without header", "2. Observe 200 OK"],
                    evidence=["evidence/repro.txt"],
                    duplicate_check={"status": "completed", "queries": ["authz"], "sources": "osv,ghsa", "results": "0"},
                    bounty_eligible=True,
                )
                draft = adapter.build_submission_draft(detail, finding, severity=sev)
                self.assertEqual(draft["status"], "draft")
                self.assertEqual(draft["program_key"], f"{pid}:{handle}")
                self.assertEqual(draft["scope_hash"], detail.scope_hash)
                self.assertEqual(draft["severity"], sev)

                self.assertEqual(adapter.canonical_report_url(valid_url), expected_canon)
                for bad in bad_urls:
                    self.assertIsNone(adapter.canonical_report_url(bad), f"{pid} accepted invalid URL {bad!r}")
                    self.assertIsNone(adapter.canonical_report_url(valid_url + "\n"), f"{pid} accepted trailing newline")

    def test_mirror_parsers_and_day0_scope_diffing(self):
        from bounty_hunter.platforms.mirrors import (
            compute_scope_diffs,
            parse_bounty_targets_mirror,
            parse_immunefi_feed,
        )

        mirror_data = _load_json("bounty_targets_data_sample.json")
        h1_mirror = parse_bounty_targets_mirror("hackerone", mirror_data["hackerone"])
        bc_mirror = parse_bounty_targets_mirror("bugcrowd", mirror_data["bugcrowd"])
        ig_mirror = parse_bounty_targets_mirror("intigriti", mirror_data["intigriti"])
        ywh_mirror = parse_bounty_targets_mirror("yeswehack", mirror_data["yeswehack"])
        hp_mirror = parse_bounty_targets_mirror("hackenproof", _load_json("hackenproof_mirror.json"))
        imm_feed = parse_immunefi_feed(_load_json("immunefi_projects.json"))

        self.assertEqual(h1_mirror[0].summary.program_key, "hackerone:mirror-corp")
        self.assertEqual(bc_mirror[0].summary.program_key, "bugcrowd:fintech-pay")
        self.assertEqual(ig_mirror[0].summary.program_key, "intigriti:eu-bank")
        self.assertEqual(ywh_mirror[0].summary.program_key, "yeswehack:euro-saas")
        self.assertEqual(hp_mirror[0].summary.program_key, "hackenproof:dex-bridge")
        self.assertEqual(imm_feed[0].summary.program_key, "immunefi:defi-vault")

        prev = [
            ScopeAsset(
                platform="hackerone",
                program_handle="mirror-corp",
                asset_type="http",
                identifier="https://app.mirror-corp.test",
                origin="https://app.mirror-corp.test",
                paths=("/",),
                bounty_eligible=True,
                max_severity="medium",
            ),
            ScopeAsset(
                platform="hackerone",
                program_handle="mirror-corp",
                asset_type="http",
                identifier="https://old.mirror-corp.test",
                origin="https://old.mirror-corp.test",
                paths=("/",),
                bounty_eligible=True,
            ),
        ]
        curr = [
            ScopeAsset(
                platform="hackerone",
                program_handle="mirror-corp",
                asset_type="http",
                identifier="https://app.mirror-corp.test",
                origin="https://app.mirror-corp.test",
                paths=("/",),
                bounty_eligible=True,
                max_severity="high",
            ),
            ScopeAsset(
                platform="hackerone",
                program_handle="mirror-corp",
                asset_type="source",
                identifier="https://github.com/mirror-corp/backend",
                bounty_eligible=True,
            ),
        ]
        diffs = compute_scope_diffs(prev, curr)
        self.assertEqual(len(diffs), 1)
        self.assertEqual(diffs[0].program_key, "hackerone:mirror-corp")
        self.assertEqual([a.identifier for a in diffs[0].added], ["https://github.com/mirror-corp/backend"])
        self.assertEqual([a.identifier for a in diffs[0].removed], ["https://old.mirror-corp.test"])
        self.assertEqual([a.identifier for a in diffs[0].changed], ["https://app.mirror-corp.test"])

    def test_mirror_alone_never_authorizes_cash_bounty(self):
        from bounty_hunter.platforms import HackenProofAdapter

        hp_mirror = _load_json("hackenproof_mirror.json")
        adapter = HackenProofAdapter(
            fetcher=lambda url, **kw: (200, json.dumps(hp_mirror)) if "hackenproof_data" in url else (404, "{}"),
            page_observer=None,
        )
        # Catalog sync succeeds from Layer 2 mirror
        catalog = adapter.sync_catalog()
        self.assertTrue(any(p.handle == "dex-bridge" for p in catalog))

        # Live verification without Layer 1 or Layer 3 observer MUST fail closed!
        detail = adapter.fetch_program_detail("dex-bridge", allow_mirror_fallback=True)
        self.assertFalse(detail.cash_bounty_verified)
        self.assertFalse(detail.cash_paying)
        verdict = adapter.screen_cash_payability(detail)
        self.assertFalse(verdict.eligible)

    def test_layer3_observer_anti_hallucination_and_captcha_fail_closed(self):
        from bounty_hunter.platforms import HackenProofAdapter

        hp_mirror = _load_json("hackenproof_mirror.json")
        base_fetch = lambda url, **kw: (200, json.dumps(hp_mirror)) if "hackenproof_data" in url else (404, "{}")

        # 1. Hallucinated quote (quote not in raw page text)
        hallucinated = _StubObserver(
            {
                "dex-bridge": {
                    "raw_text": "Security vulnerability disclosure program.",
                    "policy_evidence": "We pay $50,000 USD for critical bugs.",
                    "extracted_json": {"offers_bounties": True, "max_payout": 50000, "resolved_report_count": 10},
                }
            }
        )
        detail_hallucinated = HackenProofAdapter(fetcher=base_fetch, page_observer=hallucinated).fetch_program_detail("dex-bridge")
        self.assertFalse(detail_hallucinated.cash_bounty_verified)
        self.assertFalse(detail_hallucinated.cash_paying)

        # 2. Raw page disclaims cash even though LLM extracted offers_bounties=True
        disclaimed = _StubObserver(
            {
                "dex-bridge": {
                    "raw_text": "No monetary bounties are offered; previously awards were $500.",
                    "policy_evidence": "awards were $500",
                    "extracted_json": {"offers_bounties": True, "max_payout": 500, "resolved_report_count": 10},
                }
            }
        )
        detail_disclaimed = HackenProofAdapter(fetcher=base_fetch, page_observer=disclaimed).fetch_program_detail("dex-bridge")
        self.assertFalse(detail_disclaimed.cash_bounty_verified)
        self.assertFalse(detail_disclaimed.cash_paying)

        # 3. CAPTCHA / Cloudflare Turnstile / login wall -> fail closed as unverified, NEVER bypass
        captcha = _StubObserver(
            {
                "dex-bridge": {
                    "raw_text": "Attention Required! Please verify you are human (Cloudflare Turnstile).",
                    "policy_evidence": "",
                    "captcha_or_wall": True,
                    "extracted_json": {"offers_bounties": True, "max_payout": 25000},
                }
            }
        )
        detail_captcha = HackenProofAdapter(fetcher=base_fetch, page_observer=captcha).fetch_program_detail("dex-bridge")
        self.assertFalse(detail_captcha.cash_bounty_verified)
        self.assertFalse(detail_captcha.cash_paying)
        self.assertIsNone(detail_captcha.verified_at)

    def test_platform_specific_rules_h1_bc_ig_ywh_huntr_imm_hp_direct(self):
        from bounty_hunter.platforms import (
            BugcrowdAdapter,
            DirectVendorAdapter,
            HackenProofAdapter,
            HackerOneAdapter,
            ImmunefiAdapter,
            IntigritiAdapter,
            PlatformIdentity,
            YesWeHackAdapter,
        )

        # HackerOne: archived_at filtered, SLSA rejected, Nextcloud rejected, headers & hacktivity AND
        adapters = self._build_adapters()
        h1: HackerOneAdapter = adapters["hackerone"][0]
        detail = h1.fetch_program_detail("acme-cloud")
        asset_ids = [a.identifier for a in detail.assets]
        self.assertIn("https://github.com/acme/cloud-api", asset_ids)
        self.assertNotIn("https://github.com/acme/legacy-archived", asset_ids)
        self.assertEqual(h1.required_headers(detail)["X-Bug-Bounty"], "HackerOne-alice")

        slsa = h1.fetch_program_detail("slsa-corp")
        slsa_verdict = h1.screen_cash_payability(slsa, hint="connectors", app_logic=True)
        self.assertFalse(slsa_verdict.eligible)
        self.assertIn("SLSA", slsa_verdict.reason)

        nc = h1.fetch_program_detail("nextcloud-like")
        self.assertFalse(h1.screen_cash_payability(nc).eligible)

        hits = h1.search_duplicates("acme-cloud", "auth bypass")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].source, "hackerone")

        # Bugcrowd: Kudos VDP rejected, out-of-scope target group excluded
        bc: BugcrowdAdapter = adapters["bugcrowd"][0]
        bc_paid = bc.fetch_program_detail("fintech-pay")
        self.assertNotIn("https://blog.fintech.test", [a.identifier for a in bc_paid.assets])
        self.assertEqual(bc.required_headers(bc_paid)["X-Bug-Bounty"], "Bugcrowd-alice")
        bc_vdp = bc.fetch_program_detail("kudos-only-vdp")
        self.assertFalse(bc.screen_cash_payability(bc_vdp).eligible)

        # Intigriti: testingRequirements -> required_headers + RPS, EUR accepted
        ig: IntigritiAdapter = adapters["intigriti"][0]
        ig_det = ig.fetch_program_detail("eu-bank")
        self.assertEqual(ig_det.summary.payout_currency, "EUR")
        self.assertEqual(ig.required_headers(ig_det)["X-Intigriti-Username"], "alice")
        self.assertEqual(ig_det.rate_limits.get("requests_per_second"), 5)

        # YesWeHack: disabled=True rejected, X-YesWeHack header, CVSS+CWE schema
        ywh: YesWeHackAdapter = adapters["yeswehack"][0]
        ywh_dis = ywh.fetch_program_detail("disabled-prog")
        self.assertFalse(ywh.screen_cash_payability(ywh_dis).eligible)
        ywh_ok = ywh.fetch_program_detail("euro-saas")
        self.assertIn("X-YesWeHack", ywh.required_headers(ywh_ok))
        self.assertTrue(ywh.submission_schema().supports_cwe)

        # Immunefi: illiquid GOVTOKEN rejected, local_fork_only enforced
        imm: ImmunefiAdapter = adapters["immunefi"][0]
        imm_ok = imm.fetch_program_detail("defi-vault")
        self.assertFalse(imm_ok.allow_active_testing)
        self.assertTrue(imm_ok.rate_limits.get("local_fork_only"))
        self.assertFalse(imm_ok.rate_limits.get("allow_live_chain_tx"))
        imm_gov = imm.fetch_program_detail("illiquid-dao")
        self.assertFalse(imm.screen_cash_payability(imm_gov).eligible)

        # HackenProof: archived rejected
        hp: HackenProofAdapter = adapters["hackenproof"][0]
        hp_arch = hp.fetch_program_detail("archived-exchange")
        self.assertFalse(hp.screen_cash_payability(hp_arch).eligible)

        # DirectVendor: JSON + YAML loaded, unverified_vrp fails closed
        dv: DirectVendorAdapter = adapters["direct_vendor"][0]
        dv_json = dv.fetch_program_detail("json-vrp")
        self.assertTrue(dv.screen_cash_payability(dv_json).eligible)
        self.assertEqual(dv.canonical_report_url("https://jsonvrp.test/cases/BUG-42", handle="json-vrp"), "https://jsonvrp.test/cases/BUG-42")
        dv_unv = dv.fetch_program_detail("unverified-vrp")
        self.assertFalse(dv.screen_cash_payability(dv_unv).eligible)

    def test_direct_vendor_stdlib_yaml_parser_fallback(self):
        from bounty_hunter.platforms.direct_vendor import parse_spec_text

        yaml_text = (FIXTURES / "direct_programs" / "vendor_vrp.yaml").read_text(encoding="utf-8")
        parsed = parse_spec_text(yaml_text, filename="vendor_vrp.yaml", force_stdlib=True)
        self.assertEqual(parsed["handle"], "vendor-vrp")
        self.assertIs(parsed["cash_paying"], True)
        self.assertEqual(parsed["max_payout"], 31337)
        self.assertEqual(parsed["accepted_payout_currencies"], ["USD", "EUR"])
        self.assertEqual(parsed["rate_limits"]["requests_per_second"], 2)
        self.assertEqual(parsed["required_headers"]["X-Vendor-VRP"], "researcher")
        self.assertEqual(parsed["eligible_http_assets"][0]["origin"], "https://api.vendor.test")
        self.assertEqual(parsed["eligible_http_assets"][0]["paths"], ["/v1/"])

    def test_registry_enabled_hosts_dedup_routing_and_unified_ranker(self):
        from bounty_hunter.platforms.registry import ProgramRegistry

        adapters = self._build_adapters()
        reg = ProgramRegistry()
        for pid, (adapter, *_rest) in adapters.items():
            reg.register(adapter, enabled=(pid != "hackerone"))

        hosts = reg.enabled_directory_hosts()
        self.assertNotIn("hackerone.com", hosts)
        self.assertIn("bugcrowd.com", hosts)
        self.assertIn("api.intigriti.com", hosts)
        self.assertIn("vrp.vendor.test", hosts)

        # Re-enable hackerone and test cross-platform dedup routing:
        # shared-org/shared-lib exists on unpaid hackerone:acme-vdp AND paid bugcrowd:fintech-pay
        reg.register(adapters["hackerone"][0], enabled=True)
        h1_vdp = adapters["hackerone"][0].fetch_program_detail("acme-cloud")
        # Build explicit unpaid VDP sharing github.com/shared-org/shared-lib
        vdp_detail = ProgramDetail(
            summary=ProgramSummary(
                platform="hackerone",
                handle="acme-vdp",
                name="Acme VDP",
                program_url="https://hackerone.com/acme-vdp",
                policy_url="https://hackerone.com/acme-vdp",
                submission_state="open",
                offers_bounties=False,
                resolved_report_count=20,
                max_payout=0,
            ),
            policy_text="Thanks only. No monetary bounties.",
            policy_evidence="",
            cash_paying=False,
            cash_bounty_verified=False,
            assets=(
                ScopeAsset(
                    platform="hackerone",
                    program_handle="acme-vdp",
                    asset_type="source",
                    identifier="https://github.com/shared-org/shared-lib",
                    bounty_eligible=False,
                ),
            ),
            scope_hash="vdp-hash",
        )
        bc_paid = adapters["bugcrowd"][0].fetch_program_detail("fintech-pay")
        ig_paid = adapters["intigriti"][0].fetch_program_detail("eu-bank")
        ywh_paid = adapters["yeswehack"][0].fetch_program_detail("euro-saas")

        reg.index_program(vdp_detail)
        reg.index_program(bc_paid)
        reg.index_program(ig_paid)
        reg.index_program(ywh_paid)

        best_repo = reg.resolve_best_program_for_repo("https://github.com/shared-org/shared-lib")
        self.assertIsNotNone(best_repo)
        self.assertEqual(best_repo.program_key, "bugcrowd:fintech-pay")

        best_origin = reg.resolve_best_program_for_origin("https://pay.fintech.test")
        self.assertIsNotNone(best_origin)
        self.assertEqual(best_origin.program_key, "bugcrowd:fintech-pay")

        # Day-0 freshness boosts a fresh program ahead of a stale higher-payout one,
        # and platform fairness demotes over-worked platforms
        ranked = reg.rank_programs(
            [bc_paid, ig_paid, ywh_paid],
            day0_fresh_keys={"yeswehack:euro-saas"},
            recent_platform_counts={"intigriti": 5, "bugcrowd": 3},
        )
        self.assertEqual(ranked[0].detail.program_key, "yeswehack:euro-saas")

        # Delegated canonical report URL validation
        self.assertEqual(
            reg.canonical_report_url("hackerone", "https://hackerone.com/reports/007"),
            "https://hackerone.com/reports/7",
        )
        self.assertIsNone(reg.canonical_report_url("unknown_plat", "https://example.com/1"))
        self.assertIsNotNone(h1_vdp)

    def test_async_duplicate_search_service_fanout_and_dedup(self):
        from bounty_hunter.platforms.duplicates import DuplicateSearchService

        adapters = self._build_adapters()
        h1 = adapters["hackerone"][0]
        osv_payload = _load_json("osv_response.json")
        ghsa_payload = _load_json("ghsa_response.json")
        issues_payload = _load_json("github_issues_response.json")

        def mock_fetch(url: str, *, method: str = "GET", headers=None, json_body=None, timeout: float = 15.0):
            if "api.osv.dev" in url:
                return 200, json.dumps(osv_payload)
            if "api.github.com/advisories" in url or "/security-advisories" in url:
                return 200, json.dumps(ghsa_payload)
            if "api.github.com/search/issues" in url:
                return 200, json.dumps(issues_payload)
            return 404, "{}"

        service = DuplicateSearchService(fetcher=mock_fetch)
        report = asyncio.run(
            service.search(
                adapter=h1,
                handle="acme-cloud",
                terms="auth bypass connector",
                repo="acme/cloud-api",
                package_name="cloud-api",
                ecosystem="PyPI",
            )
        )
        # GHSA-xxxx-yyyy-zzzz appears in BOTH OSV and GHSA -> deduplicated to 1 hit!
        urls = [hit.url for hit in report.hits]
        self.assertEqual(urls.count("https://github.com/advisories/GHSA-xxxx-yyyy-zzzz"), 1)
        self.assertIn("https://hackerone.com/reports/2024001", urls)
        self.assertIn("https://github.com/acme/cloud-api/issues/412", urls)
        self.assertIn("https://osv.dev/vulnerability/OSV-2026-0042", urls)
        self.assertEqual(len(report.errors), 0)

        # Partial source failure degrades gracefully without discarding other sources
        def flaky_fetch(url: str, *, method: str = "GET", headers=None, json_body=None, timeout: float = 15.0):
            if "search/issues" in url:
                return 503, "service unavailable"
            return mock_fetch(url, method=method, headers=headers, json_body=json_body, timeout=timeout)

        flaky_report = asyncio.run(
            DuplicateSearchService(fetcher=flaky_fetch).search(
                adapter=h1,
                handle="acme-cloud",
                terms="auth bypass connector",
                repo="acme/cloud-api",
                package_name="cloud-api",
                ecosystem="PyPI",
            )
        )
        self.assertIn("github_issues", flaky_report.errors)
        self.assertTrue(flaky_report.has_potential_duplicates)

    def test_identity_pat_env_never_leaks_and_example_configs_fail_closed(self):
        import os
        from unittest.mock import patch
        from bounty_hunter.platforms import DirectVendorAdapter, IntigritiAdapter, PlatformIdentity, ProgramRegistry
        from bounty_hunter.platforms.direct_vendor import parse_spec_text

        ident = PlatformIdentity(platform_id="intigriti", username="alice", pat_env="INTIGRITI_PAT_TEST")
        seen_headers = {}

        def ig_fetch(url: str, *, method: str = "GET", headers=None, json_body=None, timeout: float = 20.0):
            seen_headers.update(headers or {})
            return 200, json.dumps(_load_json("intigriti_programs.json"))

        with patch.dict(os.environ, {"INTIGRITI_PAT_TEST": "secret-pat-value-123"}):
            self.assertNotIn("secret-pat-value-123", repr(ident))
            adp = IntigritiAdapter(identity=ident, fetcher=ig_fetch)
            adp.sync_catalog()
            self.assertEqual(seen_headers.get("Authorization"), "Bearer secret-pat-value-123")

        repo_root = Path(__file__).resolve().parents[1]
        dv_example = DirectVendorAdapter(programs_dir=repo_root / "config" / "direct_programs")
        self.assertEqual(dv_example.directory_hosts(), ())
        ex_det = dv_example.fetch_program_detail("example-vendor")
        self.assertFalse(ex_det.cash_paying)
        self.assertFalse(ex_det.cash_bounty_verified)

        cfg = parse_spec_text((repo_root / "config" / "platforms.example.yaml").read_text(encoding="utf-8"), filename="platforms.example.yaml", force_stdlib=True)
        reg = ProgramRegistry.from_config(cfg, [dv_example])
        self.assertIn("direct_vendor", reg.enabled_adapters())

    def test_verifier_regressions_zero_resolved_empty_policy_ineligible_index_handle_elastic_crlf(self):
        from bounty_hunter.platforms import (
            BugcrowdAdapter,
            HackerOneAdapter,
            IntigritiAdapter,
            ProgramRegistry,
        )
        from bounty_hunter.platforms.base import default_http_fetch

        # 1. Explicit 0 resolvedCount must NOT be coerced to 1
        zero_bc = {
            "code": "zero-resolved",
            "name": "Zero Resolved",
            "status": "open",
            "bountyModel": "monetary",
            "maxPayout": 5000,
            "currency": "USD",
            "resolvedCount": 0,
            "policy": "Bounty amounts range from $500 to $5,000 USD.",
            "target_groups": [
                {"name": "Web", "in_scope": True, "targets": [{"name": "https://zero.test", "category": "api"}]}
            ],
        }
        bc_adp = BugcrowdAdapter(fetcher=lambda u, **kw: (200, json.dumps(zero_bc)))
        zero_det = bc_adp.fetch_program_detail("zero-resolved")
        self.assertEqual(zero_det.summary.resolved_report_count, 0)
        self.assertFalse(zero_det.cash_paying)
        self.assertFalse(bc_adp.screen_cash_payability(zero_det).eligible)

        # 2. Empty policy_text / policy_evidence must fail closed
        empty_pol_ig = {
            "records": [
                {
                    "handle": "blank-policy",
                    "name": "Blank Policy",
                    "status": "OPEN",
                    "minBounty": {"value": 100, "currency": "EUR"},
                    "maxBounty": {"value": 5000, "currency": "EUR"},
                    "submissionCount": 10,
                    "rulesOfEngagement": {"description": "   "},
                    "domains": [{"type": "url", "endpoint": "https://blank.test", "bounty": True}],
                }
            ]
        }
        ig_adp = IntigritiAdapter(fetcher=lambda u, **kw: (200, json.dumps(empty_pol_ig)))
        blank_det = ig_adp.fetch_program_detail("blank-policy")
        self.assertFalse(blank_det.cash_bounty_verified)
        self.assertFalse(ig_adp.screen_cash_payability(blank_det).eligible)

        # Also manually constructed ProgramDetail with blank policy_evidence fails screen_cash_payability
        tampered = ProgramDetail(
            summary=ProgramSummary(
                platform="hackerone",
                handle="no-ev",
                name="No Ev",
                program_url="https://hackerone.com/no-ev",
                policy_url="https://hackerone.com/no-ev",
                submission_state="open",
                offers_bounties=True,
                resolved_report_count=20,
                max_payout=5000,
            ),
            policy_text="We pay $5000",
            policy_evidence="   ",
            cash_paying=True,
            cash_bounty_verified=True,
            assets=(ScopeAsset(platform="hackerone", program_handle="no-ev", asset_type="http", identifier="https://noev.test", origin="https://noev.test", paths=("/",), bounty_eligible=True),),
        )
        self.assertFalse(HackerOneAdapter().screen_cash_payability(tampered).eligible)

        # 3. registry.index_program must NOT index bounty_eligible=False assets
        reg = ProgramRegistry()
        reg.register(bc_adp, enabled=True)
        mixed_prog = ProgramDetail(
            summary=ProgramSummary(
                platform="bugcrowd",
                handle="mixed-scope",
                name="Mixed Scope",
                program_url="https://bugcrowd.com/engagements/mixed-scope",
                policy_url="https://bugcrowd.com/engagements/mixed-scope",
                submission_state="open",
                offers_bounties=True,
                resolved_report_count=20,
                max_payout=5000,
            ),
            policy_text="Bounty amounts range from $500 to $5,000 USD.",
            policy_evidence="Bounty amounts range from $500 to $5,000 USD.",
            cash_paying=True,
            cash_bounty_verified=True,
            assets=(
                ScopeAsset(platform="bugcrowd", program_handle="mixed-scope", asset_type="source", identifier="https://github.com/mixed/paid-repo", bounty_eligible=True),
                ScopeAsset(platform="bugcrowd", program_handle="mixed-scope", asset_type="source", identifier="https://github.com/mixed/ineligible-repo", bounty_eligible=False),
                ScopeAsset(platform="bugcrowd", program_handle="mixed-scope", asset_type="http", identifier="https://ineligible.mixed.test", origin="https://ineligible.mixed.test", paths=("/",), bounty_eligible=False),
            ),
            scope_hash="mixed-h",
        )
        reg.index_program(mixed_prog)
        self.assertIsNotNone(reg.resolve_best_program_for_repo("https://github.com/mixed/paid-repo"))
        self.assertIsNone(reg.resolve_best_program_for_repo("https://github.com/mixed/ineligible-repo"))
        self.assertIsNone(reg.resolve_best_program_for_origin("https://ineligible.mixed.test"))

        # 4. Handle validation rejects path traversal / query / fragment / backslash, and H1 uses json.dumps
        for bad_handle in ("../other", "foo?bar=1", "foo#frag", "foo\\bar", "bad handle", ""):
            with self.assertRaises(ValueError):
                bc_adp.fetch_program_detail(bad_handle)
            with self.assertRaises(ValueError):
                HackerOneAdapter().fetch_program_detail(bad_handle)

        # 5. Elastic-style scoped exclusion with positive payout range MUST remain eligible
        elastic_gql = {
            "data": {
                "team": {
                    "handle": "elastic",
                    "name": "Elastic",
                    "submission_state": "open",
                    "offers_bounties": True,
                    "resolved_report_count": 120,
                    "policy": "Note: Fizzy is not eligible for a bounty. Bounty amounts range from $100 to $10,000 and are paid at triage.",
                    "structured_scopes": {
                        "edges": [
                            {
                                "node": {
                                    "asset_type": "SOURCE_CODE",
                                    "asset_identifier": "https://github.com/elastic/kibana",
                                    "eligible_for_bounty": True,
                                    "max_severity": "critical",
                                    "archived_at": None,
                                }
                            }
                        ]
                    },
                }
            }
        }
        h1_elastic = HackerOneAdapter(
            fetcher=lambda u, **kw: (200, json.dumps(elastic_gql)) if "graphql" in u else (404, "{}")
        )
        el_det = h1_elastic.fetch_program_detail("elastic")
        self.assertTrue(el_det.cash_paying)
        self.assertTrue(el_det.cash_bounty_verified)
        self.assertTrue(h1_elastic.screen_cash_payability(el_det).eligible)

        # 6. default_http_fetch rejects CRLF and colon in header names/values
        with self.assertRaises(ValueError):
            default_http_fetch("https://127.0.0.1:1/test", headers={"X-Bad\r\nInjected": "1"})
        with self.assertRaises(ValueError):
            default_http_fetch("https://127.0.0.1:1/test", headers={"X-Ok": "val\nInjected: 1"})
        with self.assertRaises(ValueError):
            default_http_fetch("https://127.0.0.1:1/test", headers={"Bad:Name": "1"})

    def test_urllib_loopback_http_fetch(self):
        from bounty_hunter.platforms.base import default_http_fetch

        class _Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                body = json.dumps({"ok": True}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format, *args):
                return

        server = HTTPServer(("127.0.0.1", 0), _Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            status, text = default_http_fetch(f"http://127.0.0.1:{port}/ping")
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(text), {"ok": True})
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
