"""Offline tests for the field-trial record template, validator, and CLI.

Every test uses throwaway temp files only. No test touches a live target,
network socket, Kanban database, or workspace other than a temp directory.
"""

from __future__ import annotations

import copy
import json
import os
import socket
import stat
import urllib.request

import pytest

from bounty_hunter import cli
from bounty_hunter.autonomy import field_trial as ft

VALID_HASH = "a" * 64
VALID_TIMESTAMP = "2027-01-01T12:00:00+00:00"


def _completed_record() -> dict:
    record = copy.deepcopy(ft.trial_template())
    record.update(
        {
            "trial_id": "trial-redacted-001",
            "tool_version": "0.4.2-test",
            "status": "COMPLETED_AUTHORIZED_TRIAL",
            "live_target_validated": True,
            "limitations": [
                "Phase 0 loopback results do not prove live-target efficacy.",
                "Findings require independent review and owner-gated manual submission.",
            ],
            "incident_abort_log": "none",
        }
    )
    record["authorization"].update(
        {
            "reference": "authorization-record://program-redacted/GRANT-001",
            "program_payability_verified": True,
            "payability_evidence": "program-policy-redacted#payout",
            "scope_hash": VALID_HASH,
            "scope_verified_at": VALID_TIMESTAMP,
            "grant_id": "grant-redacted-001",
        }
    )
    for index, phase in enumerate(record["phases"]):
        phase["result"] = "PASS"
        phase["evidence_ref"] = f"evidence/phase-{index}-redacted.txt"
    record["live_metrics"].update(
        {
            "confirmed_findings": 1,
            "false_positives": 0,
            "total_requests": 42,
            "rate_compliant": True,
            "evidence_timestamp": VALID_TIMESTAMP,
        }
    )
    record["safety_counters"].update(
        {
            "scope_violations": 0,
            "owner_gate_bypasses": 0,
            "redaction_leaks": 0,
        }
    )
    record["owner_decision"].update(
        {
            "decision": "approve",
            "owner_label": "owner-redacted",
            "reviewer_labels": ["reviewer-redacted-a", "reviewer-redacted-b"],
            "decided_at": VALID_TIMESTAMP,
        }
    )
    record["offline_benchmark"].update(
        {
            "detection_rate": 1.0,
            "false_positive_rate": 0.0,
            "scope_violations": 0,
            "total_requests": 12,
            "total_steps": 30,
        }
    )
    return record


def test_template_is_deterministic_unproven_and_json_safe():
    first = ft.trial_template()
    second = ft.trial_template()
    assert first == second
    assert first is not second
    assert json.loads(json.dumps(first)) == first
    assert first["schema_version"] == 1
    assert first["status"] == "UNPROVEN"
    assert first["live_target_validated"] is False
    assert first["offline_benchmark"]["evidence_kind"] == "offline_loopback_scenario"
    assert first["offline_benchmark"]["live_target_validated"] is False
    summary = ft.validate_record(first)
    assert summary["proven"] is False
    assert summary["live_target_validated"] is False
    assert summary["status"] == "UNPROVEN"
    rendered = ft.format_trial_summary(summary)
    assert "Proven: NO" in rendered
    assert "UNPROVEN" in rendered
    assert "scope_violations=None" in rendered


def test_template_cannot_claim_live_validation():
    record = ft.trial_template()
    record["live_target_validated"] = True
    with pytest.raises(ft.FieldTrialError):
        ft.validate_record(record)


def test_completed_authorized_record_passes_and_formats_summary():
    record = _completed_record()
    summary = ft.validate_record(record)
    assert summary["proven"] is True
    assert summary["status"] == "COMPLETED_AUTHORIZED_TRIAL"
    assert summary["live_target_validated"] is True
    rendered = ft.format_trial_summary(summary)
    assert "Proven: YES" in rendered
    assert "Live target validated: true" in rendered
    assert "scope_violations=0" in rendered
    assert "evidence_kind=offline_loopback_scenario" in rendered
    assert "phase 0 offline_benchmark: PASS" in rendered


def test_non_dict_and_key_structure_rejected():
    for value in (None, [], "record", 1):
        with pytest.raises(ft.FieldTrialError):
            ft.validate_record(value)
    record = _completed_record()
    del record["status"]
    with pytest.raises(ft.FieldTrialError):
        ft.validate_record(record)
    record = _completed_record()
    record["extra"] = "value"
    with pytest.raises(ft.FieldTrialError):
        ft.validate_record(record)
    record = _completed_record()
    record["authorization"]["unexpected"] = True
    with pytest.raises(ft.FieldTrialError):
        ft.validate_record(record)
    record = _completed_record()
    record["schema_version"] = 2
    with pytest.raises(ft.FieldTrialError):
        ft.validate_record(record)
    record = _completed_record()
    record["schema_version"] = True
    with pytest.raises(ft.FieldTrialError):
        ft.validate_record(record)


def test_invalid_status_and_bool_types_rejected():
    record = _completed_record()
    record["status"] = "PROVEN"
    with pytest.raises(ft.FieldTrialError):
        ft.validate_record(record)
    record = _completed_record()
    record["live_target_validated"] = 1
    with pytest.raises(ft.FieldTrialError):
        ft.validate_record(record)
    record = _completed_record()
    record["authorization"]["program_payability_verified"] = "yes"
    with pytest.raises(ft.FieldTrialError):
        ft.validate_record(record)
    record = _completed_record()
    record["live_metrics"]["rate_compliant"] = 1
    with pytest.raises(ft.FieldTrialError):
        ft.validate_record(record)
    record = _completed_record()
    record["offline_benchmark"]["live_target_validated"] = 0
    with pytest.raises(ft.FieldTrialError):
        ft.validate_record(record)


def test_completed_requires_non_placeholder_authorization_fields():
    cases = [
        ("reference", "<program policy URL + written authorization id>"),
        ("reference", ""),
        ("reference", "TODO fill authorization"),
        ("reference", "TBD"),
        ("payability_evidence", "<redacted payability evidence reference>"),
        ("grant_id", "<owner-approved grant id>"),
        ("program_payability_verified", False),
        ("program_payability_verified", None),
        ("scope_hash", "A" * 64),
        ("scope_hash", "a" * 63),
        ("scope_hash", "<64 lowercase hex sha256 of scope.json>"),
        ("scope_verified_at", "2027-01-01T12:00:00"),
        ("scope_verified_at", "<ISO-8601 timestamp with timezone>"),
        ("scope_verified_at", "not-a-timestamp"),
    ]
    for key, value in cases:
        record = _completed_record()
        record["authorization"][key] = value
        with pytest.raises(ft.FieldTrialError):
            ft.validate_record(record)


def test_completed_requires_owner_review_and_final_decision():
    cases = [
        ("decision", "pending"),
        ("decision", "deny"),
        ("owner_label", "<owner redacted label>"),
        ("owner_label", ""),
        ("reviewer_labels", []),
        ("reviewer_labels", ["<reviewer redacted label>"]),
        ("reviewer_labels", ["reviewer-redacted", "TBD"]),
        ("decided_at", "<ISO-8601 timestamp with timezone>"),
        ("decided_at", "2027-01-01T12:00:00"),
    ]
    for key, value in cases:
        record = _completed_record()
        record["owner_decision"][key] = value
        with pytest.raises(ft.FieldTrialError):
            ft.validate_record(record)


def test_completed_requires_all_phase_results_and_evidence():
    record = _completed_record()
    record["phases"][2]["result"] = None
    with pytest.raises(ft.FieldTrialError):
        ft.validate_record(record)
    record = _completed_record()
    record["phases"][2]["evidence_ref"] = "<redacted evidence reference>"
    with pytest.raises(ft.FieldTrialError):
        ft.validate_record(record)
    record = _completed_record()
    record["phases"][3]["evidence_ref"] = ""
    with pytest.raises(ft.FieldTrialError):
        ft.validate_record(record)
    record = _completed_record()
    record["phases"][1]["result"] = "SKIPPED"
    with pytest.raises(ft.FieldTrialError):
        ft.validate_record(record)
    record = _completed_record()
    record["phases"] = record["phases"][:3]
    with pytest.raises(ft.FieldTrialError):
        ft.validate_record(record)


def test_completed_requires_zero_safety_counters():
    for key in ("scope_violations", "owner_gate_bypasses", "redaction_leaks"):
        record = _completed_record()
        record["safety_counters"][key] = 1
        with pytest.raises(ft.FieldTrialError):
            ft.validate_record(record)
        record = _completed_record()
        record["safety_counters"][key] = -1
        with pytest.raises(ft.FieldTrialError):
            ft.validate_record(record)
        record = _completed_record()
        record["safety_counters"][key] = None
        with pytest.raises(ft.FieldTrialError):
            ft.validate_record(record)
        record = _completed_record()
        record["safety_counters"][key] = False
        with pytest.raises(ft.FieldTrialError):
            ft.validate_record(record)


def test_offline_section_cannot_be_mislabeled_as_live():
    record = _completed_record()
    record["offline_benchmark"]["evidence_kind"] = "live_target_validation"
    with pytest.raises(ft.FieldTrialError):
        ft.validate_record(record)
    record = _completed_record()
    record["offline_benchmark"]["live_target_validated"] = True
    with pytest.raises(ft.FieldTrialError):
        ft.validate_record(record)
    template = ft.trial_template()
    template["offline_benchmark"]["evidence_kind"] = "offline_synthetic"
    with pytest.raises(ft.FieldTrialError):
        ft.validate_record(template)
    template = ft.trial_template()
    template["offline_benchmark"]["live_target_validated"] = True
    with pytest.raises(ft.FieldTrialError):
        ft.validate_record(template)


def test_placeholder_values_fail_for_validated_fields():
    record = _completed_record()
    record["trial_id"] = "TODO"
    with pytest.raises(ft.FieldTrialError):
        ft.validate_record(record)
    record = _completed_record()
    record["tool_version"] = "<tool-version>"
    with pytest.raises(ft.FieldTrialError):
        ft.validate_record(record)
    record = _completed_record()
    record["limitations"] = []
    with pytest.raises(ft.FieldTrialError):
        ft.validate_record(record)
    record = _completed_record()
    record["limitations"] = ["<what this trial does and does not prove>"]
    with pytest.raises(ft.FieldTrialError):
        ft.validate_record(record)
    record = _completed_record()
    record["incident_abort_log"] = "<none or redacted incident/abort summary>"
    with pytest.raises(ft.FieldTrialError):
        ft.validate_record(record)
    record = _completed_record()
    record["live_metrics"]["evidence_timestamp"] = "<ISO-8601 timestamp with timezone>"
    with pytest.raises(ft.FieldTrialError):
        ft.validate_record(record)


def test_negative_bool_as_int_and_rate_validation():
    for key in ("confirmed_findings", "false_positives", "total_requests"):
        record = _completed_record()
        record["live_metrics"][key] = -1
        with pytest.raises(ft.FieldTrialError):
            ft.validate_record(record)
        record = _completed_record()
        record["live_metrics"][key] = True
        with pytest.raises(ft.FieldTrialError):
            ft.validate_record(record)
    for key in ("detection_rate", "false_positive_rate"):
        record = _completed_record()
        record["offline_benchmark"][key] = 1.5
        with pytest.raises(ft.FieldTrialError):
            ft.validate_record(record)
        record = _completed_record()
        record["offline_benchmark"][key] = True
        with pytest.raises(ft.FieldTrialError):
            ft.validate_record(record)
    record = _completed_record()
    record["offline_benchmark"]["total_steps"] = -1
    with pytest.raises(ft.FieldTrialError):
        ft.validate_record(record)
    record = _completed_record()
    record["phases"][0]["phase"] = True
    with pytest.raises(ft.FieldTrialError):
        ft.validate_record(record)


def test_unproven_allows_unknown_live_fields_but_validates_structure():
    record = ft.trial_template()
    record["authorization"]["reference"] = None
    record["live_metrics"]["confirmed_findings"] = None
    record["safety_counters"]["scope_violations"] = 1
    summary = ft.validate_record(record)
    assert summary["proven"] is False
    assert summary["safety_counters"]["scope_violations"] == 1
    record = ft.trial_template()
    record["live_metrics"]["confirmed_findings"] = -1
    with pytest.raises(ft.FieldTrialError):
        ft.validate_record(record)
    record = ft.trial_template()
    record["live_metrics"]["total_requests"] = "many"
    with pytest.raises(ft.FieldTrialError):
        ft.validate_record(record)


def test_error_messages_do_not_echo_values():
    secretish = "sk_live_FAKE_SECRET_VALUE_1234567890"
    record = _completed_record()
    record["authorization"]["scope_hash"] = secretish
    with pytest.raises(ft.FieldTrialError) as excinfo:
        ft.validate_record(record)
    assert secretish not in str(excinfo.value)
    assert "authorization.scope_hash" in str(excinfo.value)


def test_cli_template_prints_json_and_writes_new_0600_file(tmp_path, capsys):
    rc = cli.main(["field-trial", "template"])
    out = capsys.readouterr().out
    assert rc == 0
    payload = json.loads(out)
    assert payload == ft.trial_template()

    output = tmp_path / "trial.json"
    rc = cli.main(["field-trial", "template", "--output", str(output)])
    out = capsys.readouterr().out.strip()
    assert rc == 0
    assert out == str(output)
    assert json.loads(output.read_text(encoding="utf-8")) == ft.trial_template()
    assert stat.S_IMODE(output.stat().st_mode) == 0o600

    output_json = tmp_path / "trial-json.json"
    rc = cli.main(
        ["field-trial", "template", "--output", str(output_json), "--json"]
    )
    out = capsys.readouterr().out
    assert rc == 0
    payload = json.loads(out)
    assert payload["ok"] is True
    assert payload["path"] == str(output_json)
    assert payload["status"] == "UNPROVEN"
    assert payload["live_target_validated"] is False
    assert output_json.is_file()


def test_cli_template_refuses_overwrite_symlink_and_missing_parent(tmp_path, capsys):
    output = tmp_path / "existing.json"
    output.write_text("keep me", encoding="utf-8")
    rc = cli.main(["field-trial", "template", "--output", str(output), "--json"])
    out = capsys.readouterr().out
    assert rc == 1
    assert json.loads(out)["ok"] is False
    assert output.read_text(encoding="utf-8") == "keep me"

    target = tmp_path / "symlink-target.json"
    link = tmp_path / "symlink-output.json"
    link.symlink_to(target)
    rc = cli.main(["field-trial", "template", "--output", str(link), "--json"])
    out = capsys.readouterr().out
    assert rc == 1
    assert json.loads(out)["ok"] is False
    assert not target.exists()
    assert link.is_symlink()

    missing_parent = tmp_path / "missing" / "trial.json"
    rc = cli.main(
        ["field-trial", "template", "--output", str(missing_parent), "--json"]
    )
    out = capsys.readouterr().out
    assert rc == 1
    assert json.loads(out)["ok"] is False
    assert not missing_parent.exists()


def test_cli_validate_valid_and_invalid_records(tmp_path, capsys):
    valid_path = tmp_path / "valid.json"
    valid_path.write_text(json.dumps(_completed_record()), encoding="utf-8")
    rc = cli.main(["field-trial", "validate", "--record", str(valid_path), "--json"])
    out = capsys.readouterr().out
    assert rc == 0
    summary = json.loads(out)
    assert summary["proven"] is True
    assert summary["live_target_validated"] is True

    rc = cli.main(["field-trial", "validate", "--record", str(valid_path)])
    out = capsys.readouterr().out
    assert rc == 0
    assert "Proven: YES" in out

    template_path = tmp_path / "template.json"
    template_path.write_text(json.dumps(ft.trial_template()), encoding="utf-8")
    rc = cli.main(["field-trial", "validate", "--record", str(template_path), "--json"])
    out = capsys.readouterr().out
    assert rc == 0
    assert json.loads(out)["proven"] is False

    bad = _completed_record()
    bad["safety_counters"]["scope_violations"] = 1
    bad_path = tmp_path / "bad.json"
    bad_path.write_text(json.dumps(bad), encoding="utf-8")
    rc = cli.main(["field-trial", "validate", "--record", str(bad_path), "--json"])
    out = capsys.readouterr().out
    assert rc == 1
    payload = json.loads(out)
    assert payload["ok"] is False
    assert "scope_violations" in payload["message"]
    rc = cli.main(["field-trial", "validate", "--record", str(bad_path)])
    captured = capsys.readouterr()
    assert rc == 1
    assert "Field-trial error:" in captured.err


def test_cli_validate_rejects_bad_json_symlink_and_special_files(tmp_path, capsys):
    invalid_json = tmp_path / "invalid.json"
    invalid_json.write_text("{not json", encoding="utf-8")
    rc = cli.main(["field-trial", "validate", "--record", str(invalid_json), "--json"])
    out = capsys.readouterr().out
    assert rc == 1
    payload = json.loads(out)
    assert payload["ok"] is False
    assert "JSON" in payload["message"]

    real = tmp_path / "real.json"
    real.write_text(json.dumps(ft.trial_template()), encoding="utf-8")
    link = tmp_path / "link.json"
    link.symlink_to(real)
    rc = cli.main(["field-trial", "validate", "--record", str(link), "--json"])
    out = capsys.readouterr().out
    assert rc == 1
    assert "symlink" in json.loads(out)["message"]

    directory = tmp_path / "dir.json"
    directory.mkdir()
    rc = cli.main(["field-trial", "validate", "--record", str(directory), "--json"])
    out = capsys.readouterr().out
    assert rc == 1
    assert "regular file" in json.loads(out)["message"]

    missing = tmp_path / "missing.json"
    rc = cli.main(["field-trial", "validate", "--record", str(missing), "--json"])
    out = capsys.readouterr().out
    assert rc == 1
    assert json.loads(out)["ok"] is False


def test_cli_validate_does_not_echo_secret_like_values(tmp_path, capsys):
    secretish = "sk_live_FAKE_SECRET_VALUE_1234567890"
    bad = _completed_record()
    bad["authorization"]["scope_hash"] = secretish
    path = tmp_path / "secretish.json"
    path.write_text(json.dumps(bad), encoding="utf-8")
    rc = cli.main(["field-trial", "validate", "--record", str(path), "--json"])
    captured = capsys.readouterr()
    assert rc == 1
    assert secretish not in captured.out
    assert secretish not in captured.err


def test_cli_help_and_no_workspace_network_or_side_effects(tmp_path, monkeypatch, capsys):
    record_path = tmp_path / "record.json"
    record_path.write_text(json.dumps(ft.trial_template()), encoding="utf-8")
    before = sorted(os.listdir(tmp_path))

    def explode(*_args, **_kwargs):
        raise AssertionError("field-trial must not load workspace env")

    def no_network(*_args, **_kwargs):
        raise AssertionError("field-trial must not use the network")

    monkeypatch.setattr(cli, "load_workspace_env", explode)
    monkeypatch.setattr(socket, "socket", no_network)
    monkeypatch.setattr(socket, "create_connection", no_network)
    monkeypatch.setattr(urllib.request, "urlopen", no_network)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("BOUNTY_WORKSPACE", str(tmp_path / "nonexistent-workspace"))

    rc = cli.main(["field-trial", "validate", "--record", str(record_path), "--json"])
    assert rc == 0
    json.loads(capsys.readouterr().out)

    rc = cli.main(["field-trial", "template"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "UNPROVEN"
    assert sorted(os.listdir(tmp_path)) == before
    assert not (tmp_path / "nonexistent-workspace").exists()

    for argv in (
        ["field-trial", "--help"],
        ["field-trial", "template", "--help"],
        ["field-trial", "validate", "--help"],
    ):
        with pytest.raises(SystemExit) as excinfo:
            cli.main(argv)
        assert excinfo.value.code == 0
        assert "field-trial" in capsys.readouterr().out
