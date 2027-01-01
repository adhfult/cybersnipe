"""Policy checks for the offline maintenance workflow and release docs."""

from __future__ import annotations

import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github" / "workflows" / "maintenance.yml"
RELEASE_DOC = ROOT / "docs" / "RELEASE.md"

CHECKOUT_PIN = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
SETUP_PYTHON_PIN = "actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0"


def _compact(value: object) -> str:
    return " ".join(str(value).split())


def _load_workflow() -> dict:
    document = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    assert isinstance(document, dict)
    return document


def _triggers(document: dict) -> dict:
    # PyYAML implements YAML 1.1, where the unquoted key ``on`` is boolean True.
    triggers = document.get("on", document.get(True))
    assert isinstance(triggers, dict)
    return triggers


def _assert_main_push_gate(condition: object, *, require_always: bool = False) -> str:
    text = _compact(condition)
    if require_always:
        assert text.startswith("always() &&")
    assert "github.event_name == 'pull_request'" in text
    assert "github.event_name == 'workflow_dispatch'" in text
    assert "github.ref_type == 'tag'" in text
    assert "github.event_name == 'push'" in text
    assert "github.ref_type == 'branch'" in text
    assert "github.ref == 'refs/heads/main'" in text
    assert "schedule" not in text
    return text


def _step(job: dict, name_fragment: str) -> dict:
    for step in job["steps"]:
        if name_fragment in str(step.get("name", "")):
            return step
    raise AssertionError(f"missing step containing {name_fragment!r}")


def _assert_single_version_single_os_expression(expression: object, marker: str) -> str:
    text = _compact(expression)
    assert "fromJSON(" in text
    assert f"&& '{marker}'" in text
    prefix = text.split(f"&& '{marker}'", 1)[0]
    assert "github.event_name == 'pull_request'" in prefix
    assert "github.event_name == 'push'" in prefix
    assert "github.ref_type == 'branch'" in prefix
    assert "github.ref == 'refs/heads/main'" in prefix
    return text


def test_workflow_triggers_permissions_and_hardening() -> None:
    document = _load_workflow()
    triggers = _triggers(document)

    assert triggers["push"] == {"branches": ["main"], "tags": ["v*"]}
    assert "pull_request" in triggers
    assert "workflow_dispatch" in triggers
    assert triggers["schedule"] == [{"cron": "17 5 * * 1"}]

    assert document["permissions"] == {"contents": "read"}
    concurrency = document["concurrency"]
    assert concurrency["group"] == (
        "maintenance-${{ github.event_name }}-${{ github.workflow }}-${{ github.ref }}"
    )
    assert concurrency["cancel-in-progress"] is True


def test_actions_are_pinned_to_reviewed_commits() -> None:
    document = _load_workflow()
    seen: set[str] = set()
    for job in document["jobs"].values():
        for step in job["steps"]:
            uses = step.get("uses")
            if uses is None:
                continue
            seen.add(uses)
            assert re.fullmatch(r"[^@\s]+@[0-9a-f]{40}", uses), uses
    assert CHECKOUT_PIN in seen
    assert SETUP_PYTHON_PIN in seen


def test_credential_scan_always_runs_and_keeps_checks() -> None:
    document = _load_workflow()
    scan = document["jobs"]["scan"]
    assert "if" not in scan
    assert scan["runs-on"] == "ubuntu-24.04"
    assert scan["timeout-minutes"] == 5

    checkout = scan["steps"][0]
    assert checkout["uses"] == CHECKOUT_PIN
    assert checkout["with"] == {"fetch-depth": 0, "persist-credentials": False}

    run = _compact(scan["steps"][1]["run"])
    assert "bash tools/scan_git.sh history" in run
    assert "bash tools/test_scan_git.sh" in run
    assert "python3 -m tools.privacy_audit --check-current" in run
    assert "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb" in run


def test_linux_job_covers_pr_main_and_full_matrix_on_manual_or_tag() -> None:
    document = _load_workflow()
    linux = document["jobs"]["linux"]
    _assert_main_push_gate(linux["if"])
    assert linux["runs-on"] == "ubuntu-24.04"
    assert linux["timeout-minutes"] == 15

    versions = _assert_single_version_single_os_expression(
        linux["strategy"]["matrix"]["python"], '["3.13"]'
    )
    assert "'[\"3.11\",\"3.12\",\"3.13\",\"3.14\"]'" in versions

    checkout = next(step for step in linux["steps"] if step.get("uses") == CHECKOUT_PIN)
    assert checkout["with"] == {"persist-credentials": False}
    setup = next(step for step in linux["steps"] if step.get("uses") == SETUP_PYTHON_PIN)
    assert setup["with"]["python-version"] == "${{ matrix.python }}"

    check_run = _compact(_step(linux, "Run offline tests")["run"])
    assert "bash tools/check_offline.sh --tests-only" in check_run
    assert "bash tools/check_offline.sh" in check_run
    assert 'if [[ "$GITHUB_EVENT_NAME" == pull_request ]]' in check_run
    assert '"$GITHUB_REF_TYPE" == branch' in check_run
    assert '"$GITHUB_REF" == refs/heads/main' in check_run


def test_portable_job_single_windows_on_pr_and_main_full_matrix_otherwise() -> None:
    document = _load_workflow()
    linux = document["jobs"]["linux"]
    portable = document["jobs"]["portable"]
    _assert_main_push_gate(portable["if"])
    assert portable["runs-on"] == "${{ matrix.os }}"
    assert portable["timeout-minutes"] == 10

    matrix = portable["strategy"]["matrix"]
    assert matrix["python"] == linux["strategy"]["matrix"]["python"]
    os_expression = _assert_single_version_single_os_expression(
        matrix["os"], '["windows-latest"]'
    )
    assert "'[\"macos-latest\",\"windows-latest\"]'" in os_expression

    run = _compact(_step(portable, "Check local health")["run"])
    assert run == "python -I -S tests/test_portable_maintenance.py"


def test_release_checks_aggregates_all_jobs_events_and_blocks_skips() -> None:
    document = _load_workflow()
    release_checks = document["jobs"]["release_checks"]
    assert release_checks["name"] == "CyberSnipe release checks"
    assert release_checks["needs"] == ["scan", "linux", "portable"]
    assert release_checks["runs-on"] == "ubuntu-24.04"
    assert release_checks["timeout-minutes"] == 3
    condition = _assert_main_push_gate(release_checks["if"], require_always=True)
    assert "github.ref_type == 'tag'" in condition

    step = release_checks["steps"][0]
    assert step["env"] == {
        "SCAN": "${{ needs.scan.result }}",
        "LINUX": "${{ needs.linux.result }}",
        "PORTABLE": "${{ needs.portable.result }}",
    }
    run = _compact(step["run"])
    assert run == 'test "$SCAN" = success && test "$LINUX" = success && test "$PORTABLE" = success'


def test_release_docs_ci_scope_table_matches_workflow() -> None:
    text = RELEASE_DOC.read_text(encoding="utf-8")
    start = text.index("### CI scope")
    end = text.index("### Detached approval signatures", start)
    section = text[start:end]
    compact_section = _compact(section)
    lower_section = compact_section.lower()

    rows: dict[str, tuple[str, str]] = {}
    for line in section.splitlines():
        stripped = line.strip()
        if not stripped.startswith("|"):
            continue
        cells = [cell.strip() for cell in stripped.strip("|").split("|")]
        if len(cells) != 3 or cells[0] in {"Trigger", "---"}:
            continue
        if set(cells[0]) <= {"-", " "}:
            continue
        rows[cells[0]] = (cells[1], cells[2])

    assert set(rows) == {
        "Pull request",
        "Push to main",
        "Monday schedule",
        "Manual run or push of a `v*` tag",
    }
    for trigger in ("Pull request", "Push to main"):
        jobs, coverage = rows[trigger]
        assert jobs == "4", trigger
        lowered = coverage.lower()
        assert "credential scan" in lowered
        assert "linux offline tests" in lowered
        assert "windows" in lowered
        assert "python 3.13" in lowered
        assert "aggregate check" in lowered

    jobs, coverage = rows["Monday schedule"]
    assert jobs == "1"
    assert "credential scan" in coverage.lower()

    jobs, coverage = rows["Manual run or push of a `v*` tag"]
    assert jobs == "14"
    lowered = coverage.lower()
    assert "linux release verification" in lowered
    assert "macos and windows" in lowered
    assert "python 3.11 through 3.14" in lowered
    assert "aggregate check" in lowered

    assert "on a pr or push to main" in lower_section
    assert "`bash tools/check_offline.sh --tests-only`" in compact_section
    assert "requires all three prerequisite jobs to succeed" in lower_section
    assert "runs on every trigger" in lower_section
