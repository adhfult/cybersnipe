"""Offline tests for persistent blanket live-hunting approval and immediate revocation.

Every test uses throwaway temp workspaces and loopback-only or injected fetchers. No test
contacts a real target, opens a live Kanban DB, or touches the operator's workspace.
"""

from __future__ import annotations

import importlib
import json
import os
import shutil
import socket
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
for _path in (str(ROOT), str(ROOT / "scripts"), str(ROOT / "src")):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from bounty_hunter.autonomy import live_ops  # noqa: E402
from bounty_hunter.discovery import mass_assignment as ma  # noqa: E402
from bounty_hunter.discovery.differential_auth import DifferentialAuthHarness  # noqa: E402
from bounty_hunter.discovery.stateful_scenarios import StatefulScenarioEngine  # noqa: E402
from bounty_hunter.harnesses.native import NativeHarness  # noqa: E402
from bounty_hunter.security import active_grant as core_grant  # noqa: E402
from bounty_hunter.security import proxy_manager, scope_guard  # noqa: E402
from bounty_hunter.tools.safe_agent import SafeTypedTools  # noqa: E402
from bounty_hunter.tools.sdk.base import ToolSafetyError  # noqa: E402

import active_testing_grant as script_grant  # noqa: E402
import researcher_scope  # noqa: E402
from standalone.native import autonomy_view  # noqa: E402

NOW = datetime(2027, 1, 1, 12, 0, 0, tzinfo=timezone.utc)


def _iso(value: datetime) -> str:
    return value.isoformat()


def _write_json(path: Path, doc: dict) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def _blanket(**overrides) -> dict:
    doc = {
        "owner_approved": True,
        "persistent": True,
        "approved_at": _iso(NOW - timedelta(hours=1)),
        "max_requests_per_second": 0.5,
        "allowed_programs": ["hackerone:acme"],
        "default_methods": ["GET", "HEAD", "POST"],
        "notes": "owner persistent approval",
    }
    doc.update(overrides)
    return doc


def _grant(**overrides) -> dict:
    doc = {
        "platform": "hackerone",
        "program_key": "hackerone:acme",
        "program": "acme",
        "owner_approved": True,
        "persistent": True,
        "approval_source": "BLANKET_APPROVAL.json",
        "blanket_approval": "BLANKET_APPROVAL.json",
        "policy_evidence": "Owner approves persistent active testing for acme.",
        "granted_at": _iso(NOW - timedelta(minutes=10)),
        "in_scope": ["api.acme.test"],
        "eligible_http_assets": [
            {
                "origin": "https://api.acme.test",
                "paths": ["/v1/"],
                "excluded_paths": ["/v1/admin/"],
                "bounty_eligible": True,
                "methods": ["GET"],
            }
        ],
        "rate_limits": {"requests_per_second": 0.25},
        "notes": "persistent grant",
    }
    doc.update(overrides)
    return doc


def _write_blanket(workspace: Path, doc: dict | None = None, **overrides) -> Path:
    payload = _blanket(**overrides) if doc is None else doc
    return _write_json(workspace / "state" / "active-testing" / "BLANKET_APPROVAL.json", payload)


def _write_canonical_grant(workspace: Path, doc: dict | None = None, **overrides) -> Path:
    payload = _grant(**overrides) if doc is None else doc
    return _write_json(workspace / "state" / "active-testing" / "hackerone__acme.json", payload)


def _scope_doc(*, active: bool = True, **overrides) -> dict:
    doc = {
        "platform": "hackerone",
        "handle": "acme",
        "program_key": "hackerone:acme",
        "status": "active" if active else "inactive",
        "allow_active_testing": bool(active),
        "program_name": "Acme",
        "program_url": "https://hackerone.com/acme",
        "policy_url": "https://hackerone.com/acme/policy",
        "verified_at": _iso(NOW - timedelta(hours=1)),
        "in_scope": ["api.acme.test"] if active else [],
        "out_of_scope": [],
        "rate_limits": {"requests_per_second": 0.2},
        "notes": "test scope",
        "source_assets": [],
    }
    if active:
        doc.update(
            {
                "cash_paying": True,
                "cash_bounty_verified": True,
                "policy_evidence": "Bounties are paid for valid findings.",
                "eligible_http_assets": [
                    {
                        "origin": "https://api.acme.test",
                        "paths": ["/v1/"],
                        "excluded_paths": ["/v1/admin/"],
                        "bounty_eligible": True,
                        "methods": ["GET"],
                    }
                ],
            }
        )
    doc.update(overrides)
    return doc


def _script_handoff(program: str = "example", **selected_overrides) -> dict:
    selected = {
        "program": program,
        "url": f"https://hackerone.com/{program}",
        "cash_paying": True,
        "bounty_eligible": True,
        "source_repository": "https://github.com/example/app",
        "source_ref": "v1.0.0",
        "active_testing_evidence": "In scope: https://app.example.test. Testing is permitted.",
        "in_scope_assets": [
            {
                "origin": "https://app.example.test",
                "paths": ["/api/"],
                "bounty_eligible": True,
                "quote": "In scope: https://app.example.test",
                "methods": ["GET"],
            }
        ],
    }
    selected.update(selected_overrides)
    return {
        "idempotency_key": "scout:test",
        "selected": selected,
        "reason": "selected",
        "verified_at": "2027-01-01T11:00:00Z",
    }


def _script_blanket(**overrides) -> dict:
    doc = {
        "owner_approved": True,
        "persistent": True,
        "approved_at": _iso(NOW - timedelta(hours=1)),
        "max_requests_per_second": 0.5,
        "allowed_programs": ["example"],
        "default_methods": ["GET", "HEAD"],
        "require_policy_evidence": True,
    }
    doc.update(overrides)
    return doc


def _write_script_blanket(workspace: Path, **overrides) -> Path:
    return _write_json(
        workspace / "state" / "active-testing" / "BLANKET_APPROVAL.json",
        _script_blanket(**overrides),
    )


def _write_config(workspace: Path) -> Path:
    return _write_json(
        workspace / "config" / "pipeline.json",
        {
            "pipeline": {
                "dispatch_enabled": False,
                "cron_paused": True,
                "allow_active_testing_default": False,
                "max_scope_age_hours": 24,
                "max_review_age_hours": 24,
                "max_approval_age_hours": 24,
            },
            "autonomy": {
                "enabled": False,
                "redacted_livestream": True,
                "operator_inbox_enabled": True,
            },
        },
    )


def _write_proxy_socket(workspace: Path) -> None:
    state = workspace / "state"
    state.mkdir(parents=True, exist_ok=True)
    os.chmod(state, 0o700)
    proxy_state = state / "researcher-proxies"
    proxy_state.mkdir(parents=True, exist_ok=True)
    os.chmod(proxy_state, 0o700)
    sock_path = proxy_manager.socket_for("case-1", proxy_state)
    sock_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(sock_path.parent, 0o700)
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.bind(str(sock_path))
    finally:
        sock.close()


def _live_workspace(workspace: Path) -> Path:
    _write_config(workspace)
    case_dir = workspace / "cases" / "case-1"
    case_dir.mkdir(parents=True, exist_ok=True)
    (case_dir / "scope.json").write_text(
        json.dumps(_scope_doc(active=True)), encoding="utf-8"
    )
    _write_proxy_socket(workspace)
    _write_blanket(workspace)
    return workspace


@pytest.fixture()
def ws() -> Path:
    path = Path(tempfile.mkdtemp(prefix="cs-blanket-"))
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


# ---------------------------------------------------------------------------
# Core active_grant
# ---------------------------------------------------------------------------

class TestCoreBlanketApproval:
    def test_blanket_has_no_expiry_and_loads_defaults(self, ws):
        _write_blanket(ws)
        loaded = core_grant.load_blanket_approval(workspace=ws, now=NOW)
        assert loaded["owner_approved"] is True
        assert loaded["persistent"] is True
        assert loaded["approval_source"] == "BLANKET_APPROVAL.json"
        assert loaded["blanket_approval"] == "BLANKET_APPROVAL.json"
        assert loaded["approved_at"] == _iso(NOW - timedelta(hours=1))
        assert loaded["max_requests_per_second"] == 0.5
        assert loaded["default_methods"] == ["GET", "HEAD", "POST"]
        assert "expires_at" not in loaded
        assert core_grant.blanket_approval_present(ws) is True

    def test_granted_at_alias_is_accepted(self, ws):
        doc = _blanket()
        doc.pop("approved_at")
        doc["granted_at"] = _iso(NOW - timedelta(hours=2))
        _write_blanket(ws, doc)
        loaded = core_grant.load_blanket_approval(workspace=ws, now=NOW)
        assert loaded["approved_at"] == _iso(NOW - timedelta(hours=2))

    @pytest.mark.parametrize(
        "overrides",
        [
            {"owner_approved": False},
            {"owner_approved": "yes"},
            {"persistent": False},
            {"expires_at": _iso(NOW + timedelta(days=1))},
            {"revoked": True},
            {"revoked": "false"},
            {"revoked_at": _iso(NOW)},
            {"approved_at": _iso(NOW + timedelta(minutes=6))},
            {"approved_at": None},
            {"approved_at": "not-a-time"},
            {"max_requests_per_second": 0},
            {"max_requests_per_second": 1.1},
            {"max_requests_per_second": True},
            {"allowed_programs": []},
            {"allowed_programs": [""]},
            {"allowed_programs": "hackerone:acme"},
            {"default_methods": []},
            {"default_methods": ["GET", "CONNECT"]},
            {"default_methods": "GET"},
        ],
    )
    def test_invalid_blanket_fails_closed(self, ws, overrides):
        _write_blanket(ws, **overrides)
        with pytest.raises(core_grant.GrantError):
            core_grant.load_blanket_approval(workspace=ws, now=NOW)

    def test_blanket_symlink_and_large_file_are_refused(self, ws):
        target = _write_json(ws / "elsewhere.json", _blanket())
        link = ws / "state" / "active-testing" / "BLANKET_APPROVAL.json"
        link.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(target, link)
        with pytest.raises(core_grant.GrantError):
            core_grant.load_blanket_approval(workspace=ws, now=NOW)
        link.unlink()
        link.write_text(" " * (1024 * 1024 + 1), encoding="utf-8")
        with pytest.raises(core_grant.GrantError):
            core_grant.load_blanket_approval(workspace=ws, now=NOW)

    def test_persistent_grant_loads_and_never_expires(self, ws):
        _write_blanket(ws)
        _write_canonical_grant(ws)
        loaded = core_grant.load_grant("hackerone:acme", workspace=ws, now=NOW)
        assert loaded["persistent"] is True
        assert loaded["approval_source"] == "BLANKET_APPROVAL.json"
        assert loaded["blanket_approval"] == "BLANKET_APPROVAL.json"
        assert loaded["program_key"] == "hackerone:acme"
        assert "expires_at" not in loaded
        assert loaded["rate_limits"]["requests_per_second"] == 0.25

        far_future = NOW + timedelta(days=400)
        still = core_grant.load_grant("hackerone:acme", workspace=ws, now=far_future)
        assert still["persistent"] is True
        assert "expires_at" not in still

    def test_persistent_grant_defaults_rate_limit_to_blanket_ceiling(self, ws):
        _write_blanket(ws)
        doc = _grant()
        doc.pop("rate_limits")
        _write_canonical_grant(ws, doc)
        loaded = core_grant.load_grant("hackerone:acme", workspace=ws, now=NOW)
        assert loaded["rate_limits"]["requests_per_second"] == 0.5

    @pytest.mark.parametrize(
        "mutation",
        ["delete", "owner_approved_false", "revoked_true", "revoked_at"],
    )
    def test_blanket_revocation_immediately_invalidates_persistent_grant(self, ws, mutation):
        _write_blanket(ws)
        _write_canonical_grant(ws)
        assert core_grant.load_grant("hackerone:acme", workspace=ws, now=NOW)["persistent"]
        blanket_path = ws / "state" / "active-testing" / "BLANKET_APPROVAL.json"
        if mutation == "delete":
            blanket_path.unlink()
            # Without a blanket file, a persistent grant is corrupt/missing authority.
            with pytest.raises(core_grant.GrantError):
                core_grant.load_grant("hackerone:acme", workspace=ws, now=NOW)
            return
        payload = json.loads(blanket_path.read_text(encoding="utf-8"))
        if mutation == "owner_approved_false":
            payload["owner_approved"] = False
        elif mutation == "revoked_true":
            payload["revoked"] = True
        else:
            payload["revoked_at"] = _iso(NOW)
        blanket_path.write_text(json.dumps(payload), encoding="utf-8")
        with pytest.raises(core_grant.GrantError):
            core_grant.load_grant("hackerone:acme", workspace=ws, now=NOW)
        with pytest.raises(core_grant.GrantError):
            core_grant.validate_persistent_grant(_grant(), workspace=ws, now=NOW)

    @pytest.mark.parametrize(
        "overrides",
        [
            {"persistent": False},
            {"expires_at": _iso(NOW + timedelta(hours=1))},
            {"approval_source": None, "blanket_approval": None},
            {"approval_source": "AUTHORIZATION.json", "blanket_approval": None},
            {"blanket_approval": "OTHER.json"},
            {"granted_at": _iso(NOW + timedelta(minutes=6))},
            {"program": "other"},
            {"program_key": "hackerone:other"},
            {"platform": "bugcrowd"},
            {"eligible_http_assets": []},
            {"rate_limits": {"requests_per_second": 0.6}},
            {"rate_limits": {"min_interval_seconds": 1.0}},
            {"rate_limits": {"requests_per_second": 0.0}},
        ],
    )
    def test_tampered_persistent_grant_fails_closed(self, ws, overrides):
        _write_blanket(ws)
        _write_canonical_grant(ws, **overrides)
        with pytest.raises(core_grant.GrantError):
            core_grant.load_grant("hackerone:acme", workspace=ws, now=NOW)

    def test_method_widening_beyond_blanket_defaults_is_refused(self, ws):
        _write_blanket(ws, default_methods=["GET", "HEAD"])
        _write_canonical_grant(ws, eligible_http_assets=[{
            "origin": "https://api.acme.test", "paths": ["/v1/"],
            "bounty_eligible": True, "methods": ["GET", "POST"],
        }])
        with pytest.raises(core_grant.GrantError):
            core_grant.load_grant("hackerone:acme", workspace=ws, now=NOW)

    def test_blanket_allowlist_controls_persistent_grants(self, ws):
        _write_blanket(ws, allowed_programs=["other:program"])
        _write_canonical_grant(ws)
        with pytest.raises(core_grant.GrantError):
            core_grant.load_grant("hackerone:acme", workspace=ws, now=NOW)

        _write_blanket(ws, allowed_programs=["hackerone:acme"])
        assert core_grant.load_grant("hackerone:acme", workspace=ws, now=NOW)["persistent"]

        # A non-HackerOne platform must be named by canonical key, not by bare handle.
        _write_blanket(ws, allowed_programs=["acme"])
        bc = _grant(
            platform="bugcrowd", program_key="bugcrowd:acme", program="acme",
        )
        _write_json(
            ws / "state" / "active-testing" / "bugcrowd__acme.json", bc
        )
        with pytest.raises(core_grant.GrantError):
            core_grant.load_grant("bugcrowd:acme", workspace=ws, now=NOW)

        _write_blanket(ws, allowed_programs=["bugcrowd:acme"])
        loaded = core_grant.load_grant("bugcrowd:acme", workspace=ws, now=NOW)
        assert loaded["platform"] == "bugcrowd"
        assert loaded["program_key"] == "bugcrowd:acme"

    def test_blanket_precedence_disables_expiring_grants(self, ws):
        auth = {
            "owner_approved": True,
            "created_at": _iso(NOW - timedelta(hours=1)),
            "expires_at": _iso(NOW + timedelta(days=1)),
            "max_grant_hours": 4,
            "max_requests_per_second": 0.5,
            "allowed_programs": None,
            "default_methods": ["GET", "HEAD"],
        }
        _write_json(ws / "state" / "active-testing" / "AUTHORIZATION.json", auth)
        expiring = {
            "program": "acme",
            "owner_approved": True,
            "policy_evidence": "Owner approved testing.",
            "granted_at": _iso(NOW - timedelta(minutes=10)),
            "expires_at": _iso(NOW + timedelta(hours=2)),
            "in_scope": ["api.acme.test"],
            "eligible_http_assets": [{
                "origin": "https://api.acme.test", "paths": ["/v1/"],
                "excluded_paths": [], "bounty_eligible": True,
            }],
        }
        _write_json(ws / "state" / "active-testing" / "hackerone__acme.json", expiring)

        # Backward-compatible expiring grant works when no blanket file exists.
        assert "expires_at" in core_grant.load_grant(
            "hackerone:acme", workspace=ws, now=NOW
        )

        # Adding an invalid/revoked blanket disables the expiring fallback and fails closed.
        _write_blanket(ws, revoked=True)
        with pytest.raises(core_grant.GrantError):
            core_grant.load_grant("hackerone:acme", workspace=ws, now=NOW)
        handoff = {
            "selected": {
                "platform": "hackerone", "program": "acme",
                "program_key": "hackerone:acme", "cash_paying": True,
                "bounty_eligible": True,
                "active_testing_evidence": "In scope",
                "in_scope_assets": [{
                    "origin": "https://api.acme.test", "paths": ["/v1/"],
                    "methods": ["GET"],
                }],
            }
        }
        assert core_grant.ensure_grant_for(
            "hackerone:acme", handoff, workspace=ws, now=NOW
        ) is None

        # Even a valid blanket disables expiring per-program grants.
        _write_blanket(ws, revoked=False)
        with pytest.raises(core_grant.GrantError):
            core_grant.load_grant("hackerone:acme", workspace=ws, now=NOW)

    def test_ensure_grant_for_derives_persistent_record_and_fails_after_revoke(self, ws):
        _write_blanket(ws)
        handoff = {
            "selected": {
                "platform": "hackerone", "program": "acme",
                "program_key": "hackerone:acme", "cash_paying": True,
                "bounty_eligible": True,
                "active_testing_evidence": "In scope: https://api.acme.test",
                "in_scope_assets": [{
                    "origin": "https://api.acme.test", "paths": ["/v1/"],
                    "bounty_eligible": True, "methods": ["GET"],
                }],
            }
        }
        derived = core_grant.ensure_grant_for(
            "hackerone:acme", handoff, workspace=ws, now=NOW
        )
        assert derived is not None
        assert derived["persistent"] is True
        assert "expires_at" not in derived
        path = ws / "state" / "active-testing" / "hackerone__acme.json"
        assert path.is_file()
        assert "expires_at" not in json.loads(path.read_text(encoding="utf-8"))

        _write_blanket(ws, revoked=True)
        assert core_grant.ensure_grant_for(
            "hackerone:acme", handoff, workspace=ws, now=NOW
        ) is None

    def test_grant_from_scope_enforces_scope_and_live_blanket(self, ws):
        _write_blanket(ws)
        blanket = core_grant.load_blanket_approval(workspace=ws, now=NOW)
        scope = _scope_doc(active=True)
        derived = core_grant.grant_from_scope(scope, blanket, now=NOW)
        assert derived["persistent"] is True
        assert "expires_at" not in derived
        assert derived["program_key"] == "hackerone:acme"
        checked = core_grant.validate_persistent_grant(
            derived, workspace=ws, program_key="hackerone:acme", now=NOW,
            assets=derived["eligible_http_assets"],
        )
        assert checked["blanket_approval"]["persistent"] is True

        with pytest.raises(core_grant.GrantError):
            core_grant.grant_from_scope(
                _scope_doc(active=True, cash_paying=False), blanket, now=NOW
            )
        with pytest.raises(core_grant.GrantError):
            core_grant.grant_from_scope(
                _scope_doc(active=True, cash_bounty_verified=False), blanket, now=NOW
            )
        with pytest.raises(core_grant.GrantError):
            core_grant.grant_from_scope(
                _scope_doc(active=True, policy_evidence=""), blanket, now=NOW
            )
        with pytest.raises(core_grant.GrantError):
            core_grant.grant_from_scope(
                _scope_doc(active=True, eligible_http_assets=[]), blanket, now=NOW
            )

        _write_blanket(ws, allowed_programs=["other:program"])
        blanket = core_grant.load_blanket_approval(workspace=ws, now=NOW)
        with pytest.raises(core_grant.GrantError):
            core_grant.grant_from_scope(_scope_doc(active=True), blanket, now=NOW)

        _write_blanket(ws, approved_at=_iso(NOW), revoked=True)
        with pytest.raises(core_grant.GrantError):
            core_grant.validate_persistent_grant(
                derived, workspace=ws, program_key="hackerone:acme", now=NOW,
                assets=derived["eligible_http_assets"],
            )


# ---------------------------------------------------------------------------
# scripts/active_testing_grant + researcher_scope + provision_scopes
# ---------------------------------------------------------------------------

class TestScriptPersistentBlanket:
    def test_script_persistent_grant_derived_and_scoped(self, ws):
        _write_script_blanket(ws)
        handoff = _script_handoff()
        derived = script_grant.ensure_grant_for("example", handoff, workspace=ws, now=NOW)
        assert derived is not None
        assert derived["persistent"] is True
        assert "expires_at" not in derived
        assert derived["approval_source"] == "BLANKET_APPROVAL.json"
        assert derived["program_key"] == "hackerone:example"
        assert script_grant.has_grant("example", workspace=ws, now=NOW) is True
        assert script_grant.blanket_allows_program("example", workspace=ws, now=NOW) is True
        assert "expires_at" not in json.loads(
            (ws / "state" / "active-testing" / "example.json").read_text(encoding="utf-8")
        )
        far = script_grant.load_grant(
            "example", workspace=ws, now=NOW + timedelta(days=400)
        )
        assert far["persistent"] is True

        case = ws / "cases" / "research-example"
        path = researcher_scope.write_researcher_scope(
            case, handoff, now=NOW, workspace=ws
        )
        scope = json.loads(path.read_text(encoding="utf-8"))
        assert scope["allow_active_testing"] is True
        assert scope["grant_persistent"] is True
        assert scope["approval_source"] == "BLANKET_APPROVAL.json"
        assert scope["blanket_approval"] == "BLANKET_APPROVAL.json"
        assert scope["grant_program_key"] == "hackerone:example"
        assert "grant_expires_at" not in scope
        assert "persistent blanket approval" in scope["notes"]
        assert scope["rate_limits"]["requests_per_second"] == 0.5
        scope_guard.validate_scope(scope)

        provision_scopes = importlib.import_module("provision_scopes")
        assert provision_scopes._grant_needs_refresh(path, ws) is False

        # Revoking the blanket invalidates the stored scope and forces a refresh.
        _write_script_blanket(ws, revoked=True)
        assert provision_scopes._grant_needs_refresh(path, ws) is True
        republished = researcher_scope.write_researcher_scope(
            case, handoff, now=NOW, workspace=ws
        )
        source_only = json.loads(republished.read_text(encoding="utf-8"))
        assert source_only["allow_active_testing"] is False
        assert "grant_persistent" not in source_only
        assert "grant_expires_at" not in source_only
        assert provision_scopes._grant_needs_refresh(republished, ws) is False

    def test_script_invalid_blanket_disables_expiring_fallback(self, ws):
        auth = {
            "owner_approved": True,
            "created_at": _iso(NOW - timedelta(hours=1)),
            "expires_at": _iso(NOW + timedelta(days=1)),
            "max_grant_hours": 4,
            "max_requests_per_second": 0.5,
            "allowed_programs": None,
            "default_methods": ["GET", "HEAD"],
            "require_policy_evidence": True,
        }
        _write_json(ws / "state" / "active-testing" / "AUTHORIZATION.json", auth)
        # No blanket: the legacy expiring path still derives a grant.
        legacy = script_grant.ensure_grant_for(
            "example", _script_handoff(), workspace=ws, now=NOW
        )
        assert legacy is not None and "expires_at" in legacy

        # A revoked blanket present on disk fails closed, not back to AUTHORIZATION.json.
        _write_script_blanket(ws, revoked=True)
        assert script_grant.ensure_grant_for(
            "example", _script_handoff(), workspace=ws, now=NOW
        ) is None
        with pytest.raises(script_grant.GrantError):
            script_grant.load_grant("example", workspace=ws, now=NOW)

    def test_script_persistent_grant_rejects_widening_and_wrong_program(self, ws):
        _write_script_blanket(ws, allowed_programs=["example"])
        widened = _script_handoff()
        widened["selected"]["in_scope_assets"][0]["methods"] = ["GET", "POST"]
        assert script_grant.ensure_grant_for(
            "example", widened, workspace=ws, now=NOW
        ) is None

        wrong = script_grant.validate_persistent_grant
        raw = {
            "program": "other",
            "platform": "bugcrowd",
            "program_key": "bugcrowd:other",
            "owner_approved": True,
            "persistent": True,
            "approval_source": "BLANKET_APPROVAL.json",
            "granted_at": _iso(NOW - timedelta(minutes=1)),
            "eligible_http_assets": [{
                "origin": "https://app.example.test", "paths": ["/api/"],
                "methods": ["GET"],
            }],
        }
        # Caller program must not be silently overridden by the grant's program_key.
        with pytest.raises(script_grant.GrantError):
            wrong(raw, workspace=ws, program="example", now=NOW)
        with pytest.raises(script_grant.GrantError):
            wrong(raw, workspace=ws, program="hackerone:example", now=NOW)
        with pytest.raises(script_grant.GrantError):
            wrong(
                {**raw, "platform": "bugcrowd", "program_key": "hackerone:other"},
                workspace=ws, program="bugcrowd:other", now=NOW,
            )

    def test_provision_refresh_detects_malformed_active_scope(self, ws):
        provision_scopes = importlib.import_module("provision_scopes")
        scope_path = ws / "cases" / "case-1" / "researcher-scope.json"
        _write_json(scope_path, {
            "allow_active_testing": True,
            "in_scope": ["api.acme.test"],
            "eligible_http_assets": [{
                "origin": "https://api.acme.test", "paths": ["/v1/"],
                "bounty_eligible": True,
            }],
            "notes": "missing grant markers",
        })
        assert provision_scopes._grant_needs_refresh(scope_path, ws) is True
        _write_json(scope_path, {"allow_active_testing": False, "in_scope": []})
        assert provision_scopes._grant_needs_refresh(scope_path, ws) is False


# ---------------------------------------------------------------------------
# live_ops preflight, readiness, enablement
# ---------------------------------------------------------------------------

class TestLiveOpsPersistentBlanket:
    def test_preflight_ready_with_blanket_only_and_revocation_blocks(self, ws):
        _live_workspace(ws)
        report = live_ops.live_preflight(ws, now=NOW)
        assert report.ready is True
        assert report.blockers == []
        grant_check = next(c for c in report.checks if c["name"] == "active_grant")
        assert grant_check["ok"] is True
        assert "persistent" in grant_check["detail"]
        assert "BLANKET_APPROVAL.json" in grant_check["detail"]
        expiry_check = next(c for c in report.checks if c["name"] == "active_grant_expiry")
        assert expiry_check["ok"] is True
        assert expiry_check["severity"] == "info"
        assert "no expiry" in expiry_check["detail"]

        # Revoke immediately: preflight must fail closed with blanket remediation.
        _write_blanket(ws, revoked=True)
        blocked = live_ops.live_preflight(ws, now=NOW)
        assert blocked.ready is False
        assert any(b.startswith("active_grant:") for b in blocked.blockers)
        check = next(c for c in blocked.checks if c["name"] == "active_grant")
        assert "blanket approval" in check["remediation"].lower()
        assert "BLANKET_APPROVAL.json" in check["remediation"]

    def test_readiness_guide_exposes_blanket_path_and_reminder(self, ws):
        _live_workspace(ws)
        before = sorted(str(p.relative_to(ws)) for p in ws.rglob("*"))
        guide = live_ops.readiness_guide(ws, now=NOW, active_testing=True)
        assert guide["ready"] is True
        assert guide["paths"]["blanket_approval_present"] is True
        assert guide["paths"]["blanket_approval"].endswith(
            "state/active-testing/BLANKET_APPROVAL.json"
        )
        assert "BLANKET_APPROVAL.json" in guide["owner_approval_reminder"]
        assert "revocable" in guide["owner_approval_reminder"].lower() or (
            "revoke" in guide["owner_approval_reminder"].lower()
        )
        assert before == sorted(str(p.relative_to(ws)) for p in ws.rglob("*"))
        text = live_ops.format_readiness_guide(ws, now=NOW, active_testing=True)
        assert "BLANKET_APPROVAL.json" in text

        rows = autonomy_view.go_live_paths({"go_live": guide}, limit=12)
        assert any(label == "Blanket approval" and "BLANKET_APPROVAL.json" in value
                   for label, value in rows)
        assert any("BLANKET_APPROVAL.json" in line
                   for line in autonomy_view.go_live_scope_explainer())
        overview = autonomy_view.go_live_overview({"go_live": guide})
        assert overview["ready"] is True
        assert "72 hours" in " ".join(
            line for line in autonomy_view.go_live_scope_explainer()
        )

    def test_enable_live_hunting_with_persistent_blanket(self, ws):
        _live_workspace(ws)
        result = live_ops.enable_live_hunting(
            ws,
            acknowledge_authorized_scope=True,
            enable_dispatch=False,
            allow_active_testing=True,
            now=NOW,
        )
        assert result["ok"] is True
        assert result["allow_active_testing_default"] is True
        assert result["dispatch_enabled"] is False
        # Revoking approval after enabling blocks the next preflight, but does not silently
        # rewrite live capabilities; the operator or desktop must explicitly disable.
        _write_blanket(ws, owner_approved=False)
        blocked = live_ops.live_preflight(ws, now=NOW)
        assert blocked.ready is False


# ---------------------------------------------------------------------------
# SafeTypedTools, NativeHarness, discovery validators
# ---------------------------------------------------------------------------

class TestRuntimeGrantConsumers:
    def test_safe_typed_tools_revalidate_persistent_grant_every_request(self, ws):
        _write_blanket(ws)
        case = ws / "cases" / "case-1"
        case.mkdir(parents=True, exist_ok=True)
        now = datetime.now(timezone.utc)
        scope = _scope_doc(active=True, verified_at=_iso(now - timedelta(hours=1)))

        calls = []

        class FakeHttpx:
            def probe(self, urls, *, grant, extra_args=(), strict=False):
                calls.append(list(urls))
                from bounty_hunter.tools.sdk import ToolFinding, ToolResult
                return ToolResult(
                    tool="httpx", ok=True,
                    findings=(ToolFinding(tool="httpx", rule_id="probe",
                                          url=urls[0], message="ok"),),
                )

        grant_doc = {
            "owner_approved": True,
            "persistent": True,
            "approval_source": "BLANKET_APPROVAL.json",
            "blanket_approval": "BLANKET_APPROVAL.json",
            "program_key": "hackerone:acme",
            "program": "acme",
            "policy_evidence": "Owner approves persistent active testing.",
            "granted_at": _iso(now - timedelta(minutes=1)),
            "in_scope": ["api.acme.test"],
            "eligible_http_assets": [{
                "origin": "https://api.acme.test", "paths": ["/v1/"],
                "excluded_paths": [], "bounty_eligible": True,
                "methods": ["GET"],
            }],
            "rate_limits": {"requests_per_second": 0.25},
        }
        # Replace the fixed NOW blanket with a current-time one for SafeTypedTools.
        approx_now = datetime.now(timezone.utc)
        _write_blanket(ws, approved_at=_iso(approx_now - timedelta(minutes=1)))
        tools = SafeTypedTools(
            case_dir=case, workspace=ws, scope=scope, active_grant=grant_doc,
            proxy_url="http://127.0.0.1:18080",
            safe_harbor_headers={"X-Bug-Bounty": "test"},
            sdk_overrides={"httpx": FakeHttpx()}, now=now,
        )
        import asyncio
        output, progress, err = asyncio.run(
            tools.execute("httpx_probe", {"url": "https://api.acme.test/v1/health"})
        )
        payload = json.loads(output)
        assert payload["ok"] is True, payload
        assert err is None and progress
        assert len(calls) == 1

        _write_blanket(ws, approved_at=_iso(approx_now - timedelta(minutes=1)),
                       revoked=True)
        output, progress, err = asyncio.run(
            tools.execute("httpx_probe", {"url": "https://api.acme.test/v1/health"})
        )
        payload = json.loads(output)
        assert payload["ok"] is False
        assert err == 403
        assert payload["code"] == "invalid_grant"
        assert len(calls) == 1

    def test_safe_typed_tools_rejects_expiring_grant_when_blanket_exists(self, ws):
        _write_blanket(ws)
        case = ws / "cases" / "case-1"
        case.mkdir(parents=True, exist_ok=True)
        now = datetime.now(timezone.utc)
        _write_blanket(ws, approved_at=_iso(now - timedelta(minutes=1)))
        scope = _scope_doc(active=True, verified_at=_iso(now - timedelta(hours=1)))
        expiring = {
            "owner_approved": True,
            "program_key": "hackerone:acme",
            "program": "acme",
            "policy_evidence": "Owner approved.",
            "granted_at": _iso(now - timedelta(minutes=1)),
            "expires_at": _iso(now + timedelta(hours=1)),
            "in_scope": ["api.acme.test"],
            "eligible_http_assets": [{
                "origin": "https://api.acme.test", "paths": ["/v1/"],
                "bounty_eligible": True,
            }],
        }
        tools = SafeTypedTools(
            case_dir=case, workspace=ws, scope=scope, active_grant=expiring,
            proxy_url="http://127.0.0.1:18080",
            safe_harbor_headers={"X-Bug-Bounty": "test"}, now=now,
        )
        with pytest.raises(Exception) as exc:
            tools._require_grant_config()
        assert "blanket" in str(exc.value).lower()

    def test_native_harness_derives_from_scope_and_drops_after_revoke(self, ws):
        _write_blanket(ws)
        case = ws / "cases" / "case-1"
        case.mkdir(parents=True, exist_ok=True)
        (case / "scope.json").write_text(
            json.dumps(_scope_doc(active=True)), encoding="utf-8"
        )
        harness = NativeHarness.__new__(NativeHarness)
        tools = harness._build_safe_tools(case, ws, None, None)
        grant = tools.active_grant
        assert isinstance(grant, dict)
        assert grant.get("persistent") is True
        assert grant.get("approval_source") == "BLANKET_APPROVAL.json"
        assert "expires_at" not in grant

        _write_blanket(ws, revoked=True)
        tools2 = harness._build_safe_tools(case, ws, None, None)
        assert tools2.active_grant is None

    def test_stateful_and_differential_validators_enforce_live_blanket(self, ws):
        _write_blanket(ws)
        doc = {
            "program_key": "hackerone:acme",
            "program": "acme",
            "owner_approved": True,
            "persistent": True,
            "approval_source": "BLANKET_APPROVAL.json",
            "policy_evidence": "Owner approved.",
            "granted_at": _iso(NOW - timedelta(minutes=1)),
            "in_scope": ["app.acme.com"],
            "eligible_http_assets": [{
                "origin": "https://app.acme.com", "paths": ["/", "/api/"],
                "excluded_paths": ["/api/admin/"], "bounty_eligible": True,
                "methods": ["GET", "POST"],
            }],
            "rate_limits": {"requests_per_second": 0.2},
        }
        engine = StatefulScenarioEngine(
            http_fetcher=lambda *a, **k: (404, {}, ""), throttle_seconds=0.0
        )
        checked = engine._validate_grant_doc(doc, None, now=NOW, workspace=ws)
        assert checked is not None
        diff_checked = DifferentialAuthHarness._validate_grant_doc(
            doc, None, now=NOW, workspace=ws
        )
        assert diff_checked is not None

        _write_blanket(ws, revoked=True)
        with pytest.raises(ToolSafetyError):
            engine._validate_grant_doc(doc, None, now=NOW, workspace=ws)
        with pytest.raises(ToolSafetyError):
            DifferentialAuthHarness._validate_grant_doc(
                doc, None, now=NOW, workspace=ws
            )

        # Expiring grants are rejected whenever a blanket file exists.
        expiring = dict(doc)
        expiring.pop("persistent")
        expiring.pop("approval_source")
        expiring["granted_at"] = _iso(NOW - timedelta(minutes=1))
        expiring["expires_at"] = _iso(NOW + timedelta(hours=1))
        with pytest.raises(ToolSafetyError):
            engine._validate_grant_doc(
                expiring, None, now=NOW, workspace=ws
            )

    def test_mass_assignment_persistent_grant_revalidates_per_policy(self, ws):
        _write_blanket(ws)
        grant = {
            "owner_approved": True,
            "persistent": True,
            "approval_source": "BLANKET_APPROVAL.json",
            "program_key": "hackerone:acme",
            "program": "acme",
            "granted_at": _iso(NOW - timedelta(minutes=1)),
            "eligible_http_assets": [{
                "origin": "https://app.acme.com", "paths": ["/users"],
                "bounty_eligible": True, "methods": ["POST"],
            }],
            "rate_limits": {"requests_per_second": 0.2},
        }
        policy = ma.MassAssignmentPolicy(
            mode="live", owner_approved=True, grant=grant,
            min_interval=0.0, max_requests=5, now=NOW, workspace=ws,
        )
        variant = ma.generate_variants(["role"]).privileged[0]
        tester = ma.MassAssignmentTester(
            policy,
            fetcher=lambda *a, **k: (200, {"Content-Type": "application/json"},
                                     '{"ok": true}'),
            state_callback=lambda stage: {"role": "user"},
        )
        result = tester.run_variant("https://app.acme.com/users", variant)
        assert result is not None

        _write_blanket(ws, revoked=True)
        policy2 = ma.MassAssignmentPolicy(
            mode="live", owner_approved=True, grant=grant,
            min_interval=0.0, max_requests=5, now=NOW, workspace=ws,
        )
        tester2 = ma.MassAssignmentTester(
            policy2, fetcher=lambda *a, **k: (200, {}, "{}")
        )
        with pytest.raises(ma.PolicyViolation):
            tester2.run_variant("https://app.acme.com/users", variant)


# ---------------------------------------------------------------------------
# Script/cron dispatch awareness + submission approval regression
# ---------------------------------------------------------------------------

class TestDispatchAndTickBlanketAwareness:
    def test_script_handoff_accepts_blanket_program_without_repos(self, ws):
        import dispatch_with_scopes as dws
        import source_programs

        _write_script_blanket(ws, allowed_programs=["example"])
        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(dws, "_resolve_program", lambda _name: "example")
            mp.setattr(source_programs, "cached", lambda **_k: {"programs": []})
            handoff = dws.script_handoff("research-example", workspace=ws)
            assert handoff is not None
            assert handoff["selected"]["program"] == "example"
            assert handoff["selected"].get("allow_active_testing") is None

            _write_script_blanket(ws, allowed_programs=["example"], revoked=True)
            assert dws.script_handoff("research-example", workspace=ws) is None

    def test_tick_does_not_park_blanket_program_and_parks_after_revoke(self, ws):
        import bounty_scout_tick as tick

        _write_script_blanket(ws, allowed_programs=["example"])
        case = ws / "cases" / "scout-blanket"
        case.mkdir(parents=True)
        (case / "handoff.json").write_text(
            json.dumps({
                "selected": {
                    "program": "example",
                    "target": "https://app.example.test — unauthenticated GET/HEAD",
                },
                "research_case": "research-example",
            }),
            encoding="utf-8",
        )
        assert tick.record_grantless_selections(workspace=ws) == []
        assert not (ws / "state" / "parked-selections.json").exists()

        _write_script_blanket(ws, allowed_programs=["example"], revoked=True)
        assert tick.record_grantless_selections(workspace=ws) == ["example"]
        parked = json.loads((ws / "state" / "parked-selections.json").read_text())
        assert "example" in parked["programs"]

    def test_public_submission_still_requires_explicit_per_report_approval(self, ws):
        from scripts import handoff_guard as guard

        blanket_path = _write_blanket(ws)
        blanket = json.loads(blanket_path.read_text(encoding="utf-8"))
        # A persistent live-hunting blanket is never a public report approval.
        with pytest.raises(guard.HandoffDenied):
            guard.check_submission_approval(blanket, "case-1", "F1", now=NOW)

        base = {
            "approver": "owner",
            "case_id": "case-1",
            "finding_id": "F1",
            "action": "submit-public-report",
            "approved": True,
            "approval_id": "approval-1",
            "scope_hash": "hash-1",
            "approved_at": _iso(NOW),
        }
        assert guard.check_submission_approval(base, "case-1", "F1", now=NOW) == "approval-1"

        for overrides in (
            {"case_id": "case-2"},
            {"finding_id": "F2"},
            {"action": "submit-all"},
            {"approved": False},
            {"approval_id": ""},
            {"scope_hash": ""},
            {"consumed": True},
            {"approved_at": _iso(NOW - timedelta(days=2))},
            {"approved_at": _iso(NOW + timedelta(minutes=10))},
            {"blanket": True, "persistent": True, "case_id": None},
        ):
            with pytest.raises(guard.HandoffDenied):
                guard.check_submission_approval(
                    {**base, **overrides}, "case-1", "F1", now=NOW
                )
        # Providing the persistent blanket file does not change the per-report rule.
        _write_blanket(ws, revoked=True)
        assert guard.check_submission_approval(base, "case-1", "F1", now=NOW) == "approval-1"
        with pytest.raises(guard.HandoffDenied):
            guard.check_submission_approval(blanket, "case-1", "F1", now=NOW)
