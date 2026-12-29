"""Check benchmark invariants independently of machine speed."""

import io
import json
from pathlib import Path
import subprocess
import sys
from unittest.mock import Mock

import pytest

from bounty_hunter import maintenance
from bounty_hunter.core.config import load_workspace_config
from bounty_hunter.core.settings import load_maintenance_config
from experiments.auditstream import compare
from experiments.auditstream.main import run
from tools import bench_offline, soak_offline


def test_metrics_and_budget_boundaries():
    stats = bench_offline.distribution(list(range(1, 21)))
    assert (stats["median_ms"], stats["p95_ms"], stats["max_ms"]) == (10.5, 19, 20)
    report = {k: {"p95_ms": limit} for k, limit in bench_offline.BUDGETS.items()}
    assert not bench_offline.check_budgets(report)
    report["fresh_status"]["p95_ms"] += 1
    assert bench_offline.check_budgets(report) == ["fresh_status"]


def test_startup_sample_count_must_be_positive(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["bench_offline", "--startup-runs", "0"])
    with pytest.raises(SystemExit) as exc:
        bench_offline.main()
    assert exc.value.code == 2
    assert "--startup-runs must be positive" in capsys.readouterr().err


def test_status_argument_contract(tmp_path):
    full = maintenance._parser()
    status = maintenance._parser(status_only=True)
    for flags in ([], ["--json", "--workspace", "."], ["--record", "--json"]):
        argv = ["status", *flags]
        assert vars(status.parse_args(argv)) == vars(full.parse_args(argv))
    with pytest.raises(SystemExit) as exc:
        maintenance.main(["status", "--workspace", str(tmp_path), "--rec"])
    assert exc.value.code == 2
    assert not list(tmp_path.iterdir())


def test_fresh_status_skips_history_and_backup_modules(tmp_path):
    src = Path(__file__).resolve().parents[1] / "src"
    code = """
import sys
sys.path.insert(0, sys.argv[1])
from bounty_hunter import maintenance
result = maintenance.main(["status", "--workspace", ".", "--json"])
assert "bounty_hunter.core.history" not in sys.modules
assert "bounty_hunter.core.provenance" not in sys.modules
raise SystemExit(result)
"""
    process = subprocess.run([sys.executable, "-I", "-S", "-c", code, str(src)],
                             cwd=tmp_path, capture_output=True, text=True, check=True)
    assert json.loads(process.stdout)["database"] == {"state": "absent"}
    assert not list(tmp_path.iterdir())


def test_missing_config_matches_empty_directory_and_rechecks_paths(tmp_path):
    defaults = load_maintenance_config(tmp_path)
    directory = tmp_path / "config"
    directory.mkdir()
    assert load_maintenance_config(tmp_path) == defaults
    pipeline = directory / "pipeline.json"
    pipeline.write_text('{"pipeline": {"dispatch_enabled": true}}')
    assert not maintenance.status(tmp_path)["healthy"]  # No matching dispatch marker.
    pipeline.unlink()
    directory.rmdir()
    assert maintenance.status(tmp_path)["healthy"]
    directory.symlink_to(tmp_path / "missing", target_is_directory=True)
    assert not maintenance.status(tmp_path)["healthy"]


def test_packaged_defaults_do_not_load_yaml_or_leak_mutations(tmp_path):
    root = Path(__file__).resolve().parents[1]
    code = """
import sys
sys.path.insert(0, sys.argv[1])
from bounty_hunter.core.config import load_workspace_config
assert not load_workspace_config('.').pipeline['pipeline']['dispatch_enabled']
assert 'yaml' not in sys.modules
"""
    subprocess.run([sys.executable, "-I", "-S", "-c", code, str(root / "src")], cwd=tmp_path, check=True)
    load_workspace_config(tmp_path, repo_root=tmp_path).pipeline["pipeline"]["cron_paused"] = False
    assert load_workspace_config(tmp_path, repo_root=tmp_path).pipeline["pipeline"]["cron_paused"] is True
    folder = tmp_path / "config"
    folder.mkdir()
    for age in (7, 2):
        (folder / "pipeline.yaml").write_text(f"pipeline:\n  max_review_age_hours: {age}\n")
        assert load_workspace_config(tmp_path, repo_root=tmp_path).pipeline["pipeline"]["max_review_age_hours"] == age


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux procfs measurements")
def test_resource_smoke(monkeypatch):
    # Control only the sampling clock. Keep the database, backups and procfs checks real.
    clock = Mock(wraps=soak_offline.time)
    clock.monotonic.side_effect = [0.0, 0.04, 0.04, 0.08, 0.08, 0.12, 0.12]
    clock.sleep.return_value = None
    monkeypatch.setattr(soak_offline, "time", clock)
    result = soak_offline.run(0.1, 0.01)
    assert result["stable"]
    assert result["cycles"] == 3
    assert clock.sleep.call_count == 2
    assert result["final"]["fds"] == result["initial"]["fds"]


@pytest.mark.parametrize("data,summary,redacted", [*compare.fixtures(), compare.generate(500)])
def test_stream_protocol(data, summary, redacted):
    for mode, expected in [(b"S", summary), (b"R", redacted)]:
        output = io.BytesIO()
        assert run(io.BytesIO(mode + data), output) == 0
        assert output.getvalue() == expected
    for line in redacted.splitlines():
        assert set(json.loads(line)) == {"status", "ms"}


def test_stream_invalid_mode():
    for invalid in (b"", b"?private"):
        output = io.BytesIO()
        assert run(io.BytesIO(invalid), output) == 2
        assert output.getvalue() == b""


def test_recovery_benchmark_verifies_sample(tmp_path):
    result = bench_offline.recovery_sample(tmp_path, 5, 2)
    assert result["rows"] == 5
    assert result["n"] == 2
    assert result["bytes"] == (tmp_path / "snapshot.db").stat().st_size


def test_regression_review_excludes_noise():
    baseline = dict(schema=2, architecture="test", python="3", sqlite="3",
                    fast={"p95_ms": 1}, slow={"p95_ms": 100})
    new = dict(baseline, fast={"p95_ms": 2}, slow={"p95_ms": 130})
    result = bench_offline.compare(new, baseline)
    assert not result["fast"]["review"] and result["slow"]["review"]
    with pytest.raises(ValueError):
        bench_offline.compare(dict(new, python="4"), baseline)
