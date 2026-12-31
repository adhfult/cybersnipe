"""Tests for fail-closed source pin discovery and mixed-eligibility scope handling."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from bounty_hunter.core.models import (
    ProgramDetail,
    ProgramSummary,
    ScopeAsset,
    utc_now,
)
from bounty_hunter.discovery.lead_queue import DiscoveryLead, LeadQueue
from bounty_hunter.discovery.source_pins import (
    PinResolution,
    SourcePinResolver,
    concrete_repo_slug,
    eligible_source_assets,
    is_concrete_repo_identifier,
    local_repo_head,
    normalized_source_url,
    remote_head_ref,
)
from bounty_hunter.roles._common import build_scope_dict
from bounty_hunter.security import contracts

SHA_LOCAL = "a" * 40
SHA_REMOTE = "b" * 40
SHA_PIN = "c" * 40
ELIGIBLE_URL = "https://github.com/acme/auth"
INELIGIBLE_URL = "https://github.com/acme/ineligible"


def _asset(
    identifier: str,
    *,
    asset_type: str = "source",
    eligible: bool = True,
    ref: str = "",
) -> ScopeAsset:
    return ScopeAsset(
        platform="hackerone",
        program_handle="acme",
        asset_type=asset_type,
        identifier=identifier,
        bounty_eligible=eligible,
        ref=ref,
    )


def _program(assets: tuple[ScopeAsset, ...]) -> ProgramDetail:
    return ProgramDetail(
        summary=ProgramSummary(
            platform="hackerone",
            handle="acme",
            name="Acme",
            program_url="https://hackerone.com/acme",
            policy_url="https://hackerone.com/acme",
            submission_state="open",
            offers_bounties=True,
            resolved_report_count=42,
            max_payout=50000,
            payout_currency="USD",
            has_source=True,
        ),
        policy_text="We award cash bounties up to $50,000.",
        policy_evidence="We award cash bounties up to $50,000",
        cash_paying=True,
        cash_bounty_verified=True,
        allow_active_testing=False,
        assets=assets,
        verified_at=utc_now(),
        scope_hash="scope-hash-acme",
    )


def _lead(
    target: str,
    *,
    asset_type: str = "source",
    metadata=None,
    evidence=None,
) -> DiscoveryLead:
    return DiscoveryLead(
        lead_id="lead-test",
        program_key="hackerone:acme",
        lane="ast_sweep",
        title="Auth bypass in handler",
        trigger_summary="unchecked authorization in handler.py:42",
        target_asset=target,
        asset_type=asset_type,
        ev_score=8.0,
        freshness_score=0.5,
        fixability_score=0.9,
        priority=60,
        metadata=dict(metadata or {}),
        evidence=dict(evidence or {}),
    )


class ConcreteRepoIdentifierTests(unittest.TestCase):
    def test_good_forge_urls_and_plain_slugs(self):
        good = [
            "https://github.com/acme/auth",
            "http://github.com/acme/auth",
            "https://github.com/acme/auth.git",
            "https://github.com/acme/auth/",
            "https://gitlab.com/group/project",
            "https://gitlab.com/group/project.git",
            "https://codeberg.org/owner/repo",
            "https://bitbucket.org/team/repo",
            "acme/auth",
            "acme/auth.git",
            "Acme/Auth",
        ]
        for identifier in good:
            with self.subTest(identifier=identifier):
                self.assertTrue(is_concrete_repo_identifier(identifier))
                self.assertTrue(concrete_repo_slug(identifier))
                self.assertTrue(normalized_source_url(identifier).startswith("https://"))

    def test_concrete_slug_and_normalized_url(self):
        self.assertEqual(concrete_repo_slug("https://github.com/Acme/Auth.git"), "acme/auth")
        self.assertEqual(concrete_repo_slug("Acme/Auth/"), "acme/auth")
        self.assertEqual(normalized_source_url("acme/auth"), "https://github.com/acme/auth")
        self.assertEqual(normalized_source_url("http://github.com/acme/auth"), "https://github.com/acme/auth")

    def test_rejects_wildcards_ips_bare_hosts_non_forge_and_extra_paths(self):
        bad = [
            "https://github.com/coinbase/*",
            "https://github.com/base/*",
            "54.175.255.192/27",
            "chat-api.swapcard.com/graphql",
            "https://github.com/x402-foundation/",
            "https://github.com/acme/auth/tree/main",
            "https://github.com/",
            "https://example.com/acme/auth",
            "https://github.com/acme/auth?ref=main",
            "git" + "@" + "github.com:acme/auth.git",
            "https://" + "user" + "@" + "github.com/acme/auth",
            "github.com/acme/auth",
            "https://github.com/acme//auth",
            "",
            "*",
            "Snaps Development Packages",
        ]
        for identifier in bad:
            with self.subTest(identifier=identifier):
                self.assertFalse(is_concrete_repo_identifier(identifier))
                self.assertEqual(concrete_repo_slug(identifier), "")
                self.assertEqual(normalized_source_url(identifier), "")


class EligibleSourceAssetTests(unittest.TestCase):
    def test_filters_ineligible_and_non_source_assets(self):
        program = _program(
            (
                _asset(ELIGIBLE_URL, eligible=True),
                _asset(INELIGIBLE_URL, eligible=False),
                _asset("https://github.com/acme/contract", asset_type="contract", eligible=True),
                _asset("https://github.com/acme/no-flag", asset_type="source", eligible=None),  # type: ignore[arg-type]
                _asset("https://app.acme.test", asset_type="http", eligible=True),
            )
        )
        identifiers = [a.identifier for a in eligible_source_assets(program)]
        self.assertEqual(identifiers, [ELIGIBLE_URL, "https://github.com/acme/contract"])


class LocalAndRemoteHeadTests(unittest.TestCase):
    def test_local_repo_head_runs_git_safely_and_validates_sha(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo_dir = base / "acme" / "auth"
            repo_dir.mkdir(parents=True)
            with mock.patch(
                "bounty_hunter.discovery.source_pins.subprocess.run",
                return_value=SimpleNamespace(returncode=0, stdout=SHA_LOCAL + "\n"),
            ) as run:
                result = local_repo_head(base, "acme/auth", timeout=3.0)
            self.assertEqual(result, SHA_LOCAL)
            args, kwargs = run.call_args
            self.assertEqual(args[0], ["git", "-C", str(repo_dir.resolve()), "rev-parse", "HEAD"])
            self.assertEqual(kwargs["env"]["GIT_TERMINAL_PROMPT"], "0")
            self.assertEqual(kwargs["timeout"], 3.0)
            self.assertNotIn("shell", kwargs)

    def test_local_repo_head_rejects_bad_output_and_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "acme" / "auth").mkdir(parents=True)
            for stdout in ("not-a-sha\n", "a" * 39 + "\n", ""):
                with mock.patch(
                    "bounty_hunter.discovery.source_pins.subprocess.run",
                    return_value=SimpleNamespace(returncode=0, stdout=stdout),
                ):
                    self.assertEqual(local_repo_head(base, "acme/auth"), "")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            outside = root / "outside"
            outside.mkdir()
            cache = root / "cache"
            (cache / "acme").mkdir(parents=True)
            (cache / "acme" / "auth").symlink_to(outside)
            with mock.patch("bounty_hunter.discovery.source_pins.subprocess.run") as run:
                self.assertEqual(local_repo_head(cache, "acme/auth"), "")
                run.assert_not_called()

    def test_remote_head_ref_parses_first_line_and_rejects_non_concrete(self):
        with mock.patch(
            "bounty_hunter.discovery.source_pins.subprocess.run",
            return_value=SimpleNamespace(returncode=0, stdout=f"{SHA_REMOTE}\tHEAD\n"),
        ) as run:
            result = remote_head_ref(ELIGIBLE_URL, timeout=4.0)
        self.assertEqual(result, SHA_REMOTE)
        args, kwargs = run.call_args
        self.assertEqual(args[0], ["git", "ls-remote", ELIGIBLE_URL, "HEAD"])
        self.assertEqual(kwargs["env"]["GIT_TERMINAL_PROMPT"], "0")
        self.assertEqual(kwargs["timeout"], 4.0)

        with mock.patch(
            "bounty_hunter.discovery.source_pins.subprocess.run",
            side_effect=AssertionError("must not spawn"),
        ):
            for bad in ("chat-api.swapcard.com/graphql", "https://github.com/coinbase/*", "http://github.com/acme/auth"):
                with self.subTest(bad=bad):
                    self.assertEqual(remote_head_ref(bad), "")

        with mock.patch(
            "bounty_hunter.discovery.source_pins.subprocess.run",
            return_value=SimpleNamespace(returncode=0, stdout="garbage\n"),
        ):
            self.assertEqual(remote_head_ref(ELIGIBLE_URL), "")


class SourcePinResolverTests(unittest.TestCase):
    def test_explicit_ref_wins_over_subprocess(self):
        asset = _asset(ELIGIBLE_URL, ref="v1.2.3")
        resolver = SourcePinResolver(allow_remote=True)
        with mock.patch(
            "bounty_hunter.discovery.source_pins.subprocess.run",
            side_effect=AssertionError("must not spawn"),
        ):
            self.assertEqual(resolver.resolve_asset(asset), "v1.2.3")

    def test_configured_pin_wins_over_subprocess_by_identifier_or_url(self):
        cases = [
            ({"acme/auth": "v1.0.0"}, "acme/auth"),
            ({ELIGIBLE_URL: "v1.0.0"}, ELIGIBLE_URL),
            ({ELIGIBLE_URL.upper(): "v1.0.0"}, ELIGIBLE_URL),
        ]
        for pinned_refs, asset_identifier in cases:
            with self.subTest(pinned_refs=pinned_refs, asset=asset_identifier):
                resolver = SourcePinResolver(pinned_refs=pinned_refs, allow_remote=True)
                with mock.patch(
                    "bounty_hunter.discovery.source_pins.subprocess.run",
                    side_effect=AssertionError("must not spawn"),
                ):
                    self.assertEqual(resolver.resolve_asset(_asset(asset_identifier)), "v1.0.0")
                    # Normalized URL pin also matches a plain owner/repo identifier.
                    if ELIGIBLE_URL in pinned_refs or ELIGIBLE_URL.upper() in pinned_refs:
                        self.assertEqual(resolver.resolve_asset(_asset("acme/auth")), "v1.0.0")

    def test_non_concrete_pinned_asset_resolves_without_subprocess(self):
        identifier = "chat-api.swapcard.com/graphql"
        resolver = SourcePinResolver(pinned_refs={identifier: "v2.0.0"}, allow_remote=True)
        with mock.patch(
            "bounty_hunter.discovery.source_pins.subprocess.run",
            side_effect=AssertionError("must not spawn"),
        ):
            self.assertEqual(resolver.resolve_asset(_asset(identifier)), "v2.0.0")

    def test_local_cached_head_used_without_remote(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "acme" / "auth").mkdir(parents=True)

            def fake_run(args, **kwargs):
                self.assertIn("rev-parse", args)
                return SimpleNamespace(returncode=0, stdout=SHA_LOCAL + "\n")

            resolver = SourcePinResolver(repo_cache_dir=tmp, allow_remote=True)
            with mock.patch(
                "bounty_hunter.discovery.source_pins.subprocess.run",
                side_effect=fake_run,
            ) as run:
                self.assertEqual(resolver.resolve_asset(_asset(ELIGIBLE_URL)), SHA_LOCAL)
            self.assertEqual(run.call_count, 1)

    def test_remote_head_used_when_no_cache_and_result_cached(self):
        resolver = SourcePinResolver(repo_cache_dir=None, allow_remote=True)
        with mock.patch(
            "bounty_hunter.discovery.source_pins.subprocess.run",
            return_value=SimpleNamespace(returncode=0, stdout=f"{SHA_REMOTE}\tHEAD\n"),
        ) as run:
            self.assertEqual(resolver.resolve_asset(_asset(ELIGIBLE_URL)), SHA_REMOTE)
            self.assertEqual(resolver.resolve_asset(_asset(ELIGIBLE_URL)), SHA_REMOTE)
        self.assertEqual(run.call_count, 1)

    def test_non_concrete_never_calls_subprocess(self):
        resolver = SourcePinResolver(allow_remote=True)
        with mock.patch(
            "bounty_hunter.discovery.source_pins.subprocess.run",
            side_effect=AssertionError("must not spawn"),
        ):
            for identifier in (
                "chat-api.swapcard.com/graphql",
                "https://github.com/coinbase/*",
                "https://github.com/x402-foundation/",
                "54.175.255.192/27",
            ):
                with self.subTest(identifier=identifier):
                    self.assertEqual(resolver.resolve_asset(_asset(identifier)), "")

    def test_unresolved_program_is_incomplete_with_missing(self):
        program = _program(
            (
                _asset(ELIGIBLE_URL, eligible=True),
                _asset(INELIGIBLE_URL, eligible=False),
            )
        )
        resolver = SourcePinResolver(allow_remote=False)
        with mock.patch(
            "bounty_hunter.discovery.source_pins.subprocess.run",
            side_effect=AssertionError("must not spawn"),
        ):
            result = resolver.resolve_program(program)
        self.assertIsInstance(result, PinResolution)
        self.assertFalse(result.complete)
        self.assertEqual(result.refs, {})
        self.assertEqual(result.missing, [ELIGIBLE_URL])

        with mock.patch(
            "bounty_hunter.discovery.source_pins.subprocess.run",
            side_effect=AssertionError("must not spawn"),
        ):
            empty = resolver.pins_for_program(_program((_asset(INELIGIBLE_URL, eligible=False),)))
        self.assertFalse(empty.complete)
        self.assertEqual(empty.refs, {})
        self.assertEqual(empty.missing, [])

    def test_resolve_program_maps_normalized_url_and_raw_identifier(self):
        program = _program((_asset("acme/auth", eligible=True),))
        resolver = SourcePinResolver(pinned_refs={"acme/auth": "v9.9.9"})
        result = resolver.resolve_program(program)
        self.assertTrue(result.complete)
        self.assertEqual(result.missing, [])
        self.assertEqual(result.refs["https://github.com/acme/auth"], "v9.9.9")
        self.assertEqual(result.refs["acme/auth"], "v9.9.9")


class MixedEligibilityScopeTests(unittest.TestCase):
    def _mixed_program(self, *, eligible_ref: str = "") -> ProgramDetail:
        return _program(
            (
                _asset(ELIGIBLE_URL, eligible=True, ref=eligible_ref),
                _asset(INELIGIBLE_URL, eligible=False, ref="deadbeef"),
            )
        )

    def test_build_scope_dict_excludes_ineligible_and_allows_pinned_cash_scope(self):
        program = self._mixed_program()
        scope = build_scope_dict(program, pinned_refs={ELIGIBLE_URL: SHA_PIN})
        self.assertEqual(len(scope["source_assets"]), 1)
        source = scope["source_assets"][0]
        self.assertEqual(source["url"], ELIGIBLE_URL)
        self.assertEqual(source["ref"], SHA_PIN)
        self.assertIs(source["bounty_eligible"], True)
        self.assertTrue(contracts.check_cash(scope))

    def test_build_scope_dict_skips_non_https_identifiers(self):
        program = _program(
            (
                _asset(ELIGIBLE_URL, eligible=True, ref=SHA_PIN),
                _asset("not-a-source", eligible=True, ref=SHA_PIN),
            )
        )
        scope = build_scope_dict(program)
        self.assertEqual([s["url"] for s in scope["source_assets"]], [ELIGIBLE_URL])
        self.assertTrue(contracts.check_cash(scope))

    def test_lead_queue_qualifies_eligible_pinned_source_in_mixed_program(self):
        queue = LeadQueue()
        program = self._mixed_program()
        cases = [
            _lead(ELIGIBLE_URL, metadata={"pinned_refs": {ELIGIBLE_URL: SHA_PIN}}),
            _lead(ELIGIBLE_URL, metadata={"pinned_ref": SHA_PIN}),
        ]
        for lead in cases:
            with self.subTest(lead=lead):
                ok, reason = queue.qualify_lead(lead, program=program)
                self.assertTrue(ok, reason)
                self.assertEqual(reason, "ok")

        ok, reason = queue.qualify_lead(_lead(ELIGIBLE_URL), program=self._mixed_program(eligible_ref=SHA_PIN))
        self.assertTrue(ok, reason)

    def test_lead_queue_still_rejects_unpinned_and_ineligible_targets(self):
        queue = LeadQueue()
        ok, reason = queue.qualify_lead(_lead(ELIGIBLE_URL), program=self._mixed_program())
        self.assertFalse(ok)
        self.assertIn("pinned", reason.lower())
        self.assertIn("source", reason.lower())

        ok, reason = queue.qualify_lead(
            _lead(INELIGIBLE_URL, metadata={"pinned_refs": {INELIGIBLE_URL: SHA_PIN}}),
            program=self._mixed_program(eligible_ref=SHA_PIN),
        )
        self.assertFalse(ok)
        self.assertIn("bounty-eligible", reason.lower())

        ok, reason = queue.qualify_lead(
            _lead(ELIGIBLE_URL, asset_type="contract", metadata={"pinned_refs": {ELIGIBLE_URL: SHA_PIN}}),
            program=_program((_asset(ELIGIBLE_URL, asset_type="contract", eligible=True, ref=SHA_PIN),)),
        )
        self.assertTrue(ok, reason)


if __name__ == "__main__":
    unittest.main()
