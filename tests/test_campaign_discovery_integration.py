"""Regression tests for campaign discovery pinning and LLM reachability."""

from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path

from bounty_hunter import campaign, cli
from bounty_hunter.core.settings import load_workspace_config
from bounty_hunter.core.store import Store
from bounty_hunter.llm.types import Completion

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "platforms"
PINS_BLOCK = (
    '  # Optional operator-pinned refs: map source asset URL to exact tag/commit\n'
    '  # pinned_refs:\n'
    '  #   https://github.com/org/repo: v1.2.3\n'
)
PINS_CONFIG = (
    '  pinned_refs:\n'
    '    "https://github.com/ml-org/inference": "v1.4.2"\n'
    '    "https://github.com/eubank/psd2-gateway": "v1.4.2"\n'
)


def _setup_workspace(tmp_path: Path, *, pins: bool = False) -> Path:
    ws = tmp_path / "workspace"
    with contextlib.redirect_stdout(io.StringIO()):
        rc = cli.main(["setup", "--workspace", str(ws), "--json"])
    assert rc == 0
    if pins:
        path = ws / "config" / "pipeline.yaml"
        text = path.read_text(encoding="utf-8")
        assert PINS_BLOCK in text
        path.write_text(text.replace(PINS_BLOCK, PINS_CONFIG), encoding="utf-8")
    return ws


def _registry():
    return cli._build_registry(fixtures_dir=FIXTURES)


class _RecordingRouter:
    """Minimal router that records role calls and rejects leads after the LLM response."""

    def __init__(self) -> None:
        self.calls: list[dict] = []
        self.roles: dict = {}

    async def complete(self, role, messages, **kwargs):
        self.calls.append({"role": role, "messages": list(messages), **kwargs})
        return Completion(
            content=json.dumps(
                {
                    "reachable": False,
                    "confidence": 0.2,
                    "severity": "low",
                    "disqualified_reason": "offline test rejection",
                    "rationale": "offline test",
                }
            ),
            model="test-model",
            family="test",
        )


def test_offline_discovery_auto_pins_cached_repo_without_pipeline_pins(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.delenv("BOUNTY_ALERT_WEBHOOK_URL", raising=False)
    monkeypatch.delenv("BOUNTY_ALERT_WEBHOOK_TOKEN", raising=False)
    ws = _setup_workspace(tmp_path, pins=False)
    assert campaign.set_dispatch(ws, True)["ok"] is True

    from bounty_hunter.discovery import source_pins

    sha = "a" * 40

    def _fake_local_head(cache_dir, slug, *, timeout=10.0, should_stop=None):
        return sha if str(slug).lower() == "ml-org/inference" else ""

    monkeypatch.setattr(source_pins, "local_repo_head", _fake_local_head)

    from bounty_hunter.core.models import TaskStatus

    async def _done(_task):
        return TaskStatus.DONE

    report = campaign.run_cycle(
        ws,
        fixtures_dir=FIXTURES,
        registry=_registry(),
        task_runner=_done,
        max_leads=5,
    )
    assert report["ok"] is True, report["errors"]
    assert report["leads_enqueued"] >= 1
    enqueued_programs = {item["program_key"] for item in report["enqueued"]}
    assert "huntr:ml-inference" in enqueued_programs
    assert "intigriti:eu-bank" not in enqueued_programs
    assert any(
        "pinned ref" in str(item.get("reason") or "")
        for item in report["rejected"]
        if item.get("program_key") == "intigriti:eu-bank"
    )

    store = Store(ws / "state" / "pipeline.db")
    try:
        cases = [store.get_case(task.case_id) for task in store.list_tasks()]
    finally:
        store.close()
    huntr_cases = [c for c in cases if c is not None and c.program_key == "huntr:ml-inference"]
    assert huntr_cases
    meta = dict(huntr_cases[0].metadata or {})
    assert meta["pinned_refs"]["https://github.com/ml-org/inference"] == sha
    assert meta["pinned_ref"] == sha


def test_cycle_reaches_configured_llm_router_when_lead_enqueued(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.delenv("BOUNTY_ALERT_WEBHOOK_URL", raising=False)
    monkeypatch.delenv("BOUNTY_ALERT_WEBHOOK_TOKEN", raising=False)
    ws = _setup_workspace(tmp_path, pins=True)
    assert campaign.set_dispatch(ws, True)["ok"] is True
    router = _RecordingRouter()

    report = campaign.run_cycle(
        ws,
        fixtures_dir=FIXTURES,
        registry=_registry(),
        router=router,
        max_leads=1,
    )
    assert report["ok"] is True, report["errors"]
    assert report["leads_enqueued"] >= 1
    assert any(call["role"] == "lead_analyst" for call in router.calls)
    store = Store(ws / "state" / "pipeline.db")
    try:
        tasks = store.list_tasks()
    finally:
        store.close()
    assert {t.role.value for t in tasks} >= {"scout", "lead_analyst"}


def _live_program(
    platform: str,
    handle: str,
    identifiers: list[tuple[str, bool]],
    *,
    cash_paying: bool = True,
    cash_verified: bool = True,
    state: str = "open",
):
    from bounty_hunter.core.models import ProgramDetail, ProgramSummary, ScopeAsset, utc_now

    assets = tuple(
        ScopeAsset(
            platform=platform,
            program_handle=handle,
            asset_type="source",
            identifier=identifier,
            bounty_eligible=eligible,
        )
        for identifier, eligible in identifiers
    )
    return ProgramDetail(
        summary=ProgramSummary(
            platform=platform,
            handle=handle,
            name=handle,
            program_url=f"https://{platform}.example/{handle}",
            policy_url=f"https://{platform}.example/{handle}",
            submission_state=state,
            offers_bounties=cash_paying,
            has_source=bool(assets),
        ),
        policy_text="We award cash bounties.",
        cash_paying=cash_paying,
        cash_bounty_verified=cash_verified,
        assets=assets,
        verified_at=utc_now(),
        scope_hash=f"hash-{handle}",
    )


def test_live_like_discovery_filters_non_cash_and_fails_closed_on_unpinnable_sources(
    monkeypatch,
) -> None:
    from datetime import datetime, timezone

    from bounty_hunter.core.models import utc_now
    from bounty_hunter.discovery import source_pins
    from bounty_hunter.discovery.source_pins import SourcePinResolver

    expressvpn = _live_program(
        "yeswehack",
        "expressvpn-bug-bounty-program",
        [
            ("https://github.com/expressvpn/lightway", True),
            ("https://github.com/expressvpn/wolfssl-rs", True),
        ],
    )
    infomaniak = _live_program(
        "yeswehack",
        "infomaniak-bug-bounty-program",
        [
            ("https://github.com/Infomaniak/desktop-kDrive", True),
            ("https://github.com/Infomaniak/desktop-kMeet", True),
        ],
    )
    coinbase = _live_program(
        "hackerone",
        "coinbase",
        [
            ("https://github.com/coinbase/cb-mpc", True),
            ("https://github.com/coinbase/*", True),
            ("https://github.com/base/*", True),
            ("54.175.255.192/27", True),
        ],
    )
    swapcard = _live_program(
        "yeswehack",
        "swapcard",
        [("chat-api.swapcard.com/graphql", True)],
    )
    cloudflare = _live_program(
        "hackerone",
        "cloudflare",
        [("https://github.com/cloudflare/workers-sdk", True)],
        cash_paying=False,
    )
    closed = _live_program(
        "hackerone",
        "closed-program",
        [("https://github.com/acme/closed", True)],
        state="closed",
    )
    programs = {
        p.program_key: p for p in (expressvpn, infomaniak, coinbase, swapcard, cloudflare, closed)
    }

    eligible = campaign._eligible_discovery_programs(programs)
    assert set(eligible) == {
        "yeswehack:expressvpn-bug-bounty-program",
        "yeswehack:infomaniak-bug-bounty-program",
        "hackerone:coinbase",
        "yeswehack:swapcard",
    }

    shas = {
        "https://github.com/expressvpn/lightway": "1" * 40,
        "https://github.com/expressvpn/wolfssl-rs": "2" * 40,
        "https://github.com/infomaniak/desktop-kdrive": "3" * 40,
        "https://github.com/infomaniak/desktop-kmeet": "4" * 40,
    }

    def _fake_remote(url, *, timeout=15.0, should_stop=None):
        return shas.get(str(url).lower(), "")

    monkeypatch.setattr(source_pins, "remote_head_ref", _fake_remote)
    resolver = SourcePinResolver(repo_cache_dir=Path("/nonexistent-cache"), allow_remote=True)
    now = datetime.now(timezone.utc)

    leads = campaign._scope_recon_leads(eligible, {}, now=now, resolver=resolver)
    by_program = {lead.program_key: lead for lead in leads}
    assert set(by_program) == {
        "yeswehack:expressvpn-bug-bounty-program",
        "yeswehack:infomaniak-bug-bounty-program",
    }
    assert by_program["yeswehack:expressvpn-bug-bounty-program"].metadata["pinned_refs"] == {
        "https://github.com/expressvpn/lightway": "1" * 40,
        "https://github.com/expressvpn/wolfssl-rs": "2" * 40,
    }
    assert by_program["yeswehack:infomaniak-bug-bounty-program"].metadata["pinned_refs"] == {
        "https://github.com/infomaniak/desktop-kdrive": "3" * 40,
        "https://github.com/infomaniak/desktop-kmeet": "4" * 40,
    }

    repos = campaign._source_repos(eligible, resolver=resolver)
    slugs = {slug for _program, _asset, slug, _url in repos}
    assert "expressvpn/lightway" in slugs
    assert "infomaniak/desktop-kdrive" in slugs
    # Mixed/wildcard/IP and bogus non-forge identifiers never become repos.
    assert "coinbase/cb-mpc" not in slugs
    assert not any("swapcard" in slug for slug in slugs)


def test_live_like_mixed_ineligible_asset_stays_fail_closed() -> None:
    from datetime import datetime, timezone
    from types import SimpleNamespace

    from bounty_hunter.discovery.source_pins import SourcePinResolver

    program = _live_program(
        "hackerone",
        "mixed",
        [
            ("https://github.com/acme/auth", True),
            ("https://github.com/acme/ineligible", False),
        ],
    )
    resolver = SourcePinResolver(pinned_refs={"https://github.com/acme/auth": "v1.0.0"})
    now = datetime.now(timezone.utc)
    leads = campaign._scope_recon_leads(
        {program.program_key: program}, {}, now=now, resolver=resolver
    )
    assert len(leads) == 1
    assert leads[0].metadata["pinned_refs"] == {"https://github.com/acme/auth": "v1.0.0"}
    assert "https://github.com/acme/ineligible" not in leads[0].metadata["pinned_refs"]
