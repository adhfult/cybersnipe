"""Line-oriented terminal sessions with throwaway files and no desktop."""

from datetime import datetime, timezone
import io
import os
import sys

import pytest

from bounty_hunter import case_cli, maintenance
from bounty_hunter.case_projects import project_text, record
from bounty_hunter.core import history
from bounty_hunter.local_cases import SAMPLES


class Terminal(io.StringIO):
    def isatty(self):
        return True


def session(monkeypatch, main, args, keys, expected=0):
    output = Terminal()
    with monkeypatch.context() as patch:
        patch.setattr(sys, "stdin", Terminal(keys))
        patch.setattr(sys, "stdout", output)
        result = main(["browse", *args])
    assert result == expected
    assert "\x1b" not in output.getvalue()
    return output.getvalue()


def test_demo_lists_then_reveals_values_only_on_request(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    listing = session(monkeypatch, case_cli.main, ["--demo"], "?\nh 1\n")
    for sample in SAMPLES:
        assert sample["title"] in listing
    assert "No recorded comparisons" in listing
    assert "retention_days" not in listing
    detail = session(monkeypatch, case_cli.main, ["--demo"], "1\nQ\n2\n")
    assert "retention_days" in detail and "observed '45'" in detail
    assert "restore" not in detail
    assert not list(tmp_path.iterdir())


def test_search_and_paging_keep_case_numbers_and_protect_notes(tmp_path, monkeypatch):
    entries = [
        dict(fields=dict(SAMPLES[0], title=f"Entry {i}"), tags=[], history=[], notes="private note")
        for i in range(1, 12)
    ]
    last = entries[-1]
    last["tags"] = ["sample-tag"]
    record(last)
    last["fields"]["observed"] = last["fields"]["expected"]
    record(last)
    path = tmp_path / "demo.json"
    before = project_text(entries).encode()
    path.write_bytes(before)
    output = session(monkeypatch, case_cli.main, [str(path)],
                     "p\nn\nn\np\n/missing\n1\n/SAMPLE-tag\nh 11\n11\n/\nl\nq\n")
    assert "No previous page" in output and "No next page" in output
    assert output.count("Cases 1-10 of 11") == 4
    assert "Cases 11-11 of 11" in output
    assert "No cases matched" in output and "Choose a listed case" in output
    assert "Cases 1-1 of 1\n 11" in output
    assert "Matched  Fields changed 1" in output
    assert "Tags  sample-tag" in output and "3 of 3 fields matched" in output
    assert "private note" not in output and "observed '45'" not in output
    assert list(tmp_path.iterdir()) == [path] and path.read_bytes() == before


@pytest.mark.parametrize("main,args,code", [
    (maintenance.main, [], 1), (case_cli.main, ["--demo"], 2),
])
@pytest.mark.parametrize("redirect", ["stdin", "stdout"])
def test_requires_interactive_streams(monkeypatch, main, args, code, redirect):
    error = io.StringIO()
    monkeypatch.setattr(sys, "stderr", error)
    monkeypatch.setattr(sys, "stdin", Terminal())
    monkeypatch.setattr(sys, "stdout", Terminal())
    monkeypatch.setattr(sys, redirect, io.StringIO())
    assert main(["browse", *args]) == code
    assert "interactive terminal" in error.getvalue()


def test_interrupt_exits_cleanly(tmp_path, monkeypatch):
    def interrupt(prompt):
        raise KeyboardInterrupt

    monkeypatch.setattr("builtins.input", interrupt)
    session(monkeypatch, case_cli.main, ["--demo"], "", expected=130)
    session(monkeypatch, maintenance.main, ["--workspace", str(tmp_path)], "", expected=130)
    assert not list(tmp_path.iterdir())


def test_workspace_refresh_on_request_only(tmp_path, monkeypatch):
    output = session(monkeypatch, maintenance.main, ["--workspace", str(tmp_path)],
                     "h\nd\nunknown\nr\nq\nr\n")
    assert output.count("Database  absent") == 2
    assert "No recorded samples" in output and "sqlite" in output
    assert "Unknown command" in output
    assert str(tmp_path) not in output
    assert not list(tmp_path.iterdir())


def test_unhealthy_workspace_and_unreadable_history_are_redacted(tmp_path, monkeypatch):
    config = tmp_path / "config"
    config.mkdir()
    (config / "routing.json").write_text('{"private-value":')
    state = tmp_path / "state"
    state.mkdir()
    (state / "diagnostics.sqlite3").write_bytes(b"private-value")
    output = session(monkeypatch, maintenance.main, ["--workspace", str(tmp_path)], "h\n", expected=1)
    assert "Needs attention" in output and "History unavailable" in output
    assert "private-value" not in output and str(tmp_path) not in output


@pytest.mark.skipif(os.name != "posix", reason="private diagnostic samples require POSIX")
def test_workspace_history_shows_latest_ten_without_recording(tmp_path, monkeypatch):
    path = tmp_path / "state/diagnostics.sqlite3"
    for minute in range(11):
        history.record(path, maintenance.status(tmp_path), datetime(2026, 1, 1, 0, minute, tzinfo=timezone.utc))
    before = path.read_bytes()
    output = session(monkeypatch, maintenance.main, ["--workspace", str(tmp_path)], "h\nq\n")
    assert output.count("2026-01-01") == 10 and "00:00" not in output
    assert output.index("00:10") < output.index("00:01")
    assert path.read_bytes() == before
