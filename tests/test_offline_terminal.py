"""Line-oriented terminal sessions with throwaway files and no desktop."""

from datetime import datetime, timezone
import io
import os
import sys

import pytest

from bounty_hunter import case_cli, maintenance
from bounty_hunter.case_projects import project_text, record
from bounty_hunter.core import desktop_history, history
from bounty_hunter.local_cases import SAMPLES


class Terminal(io.StringIO):
    def isatty(self):
        return True


def session(monkeypatch, main, args, keys, expected=0, *, columns=80):
    output = Terminal()
    with monkeypatch.context() as patch:
        patch.setattr(sys, "stdin", Terminal(keys))
        patch.setattr(sys, "stdout", output)
        patch.setenv("COLUMNS", str(columns))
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


def test_case_filters_stack_and_clear_without_renumbering(tmp_path, monkeypatch):
    path = tmp_path / "filters.json"
    path.write_text(project_text([
        dict(fields=example, tags=["checks" if i else "checks-old"], history=[], notes="")
        for i, example in enumerate(SAMPLES)
    ]), encoding="utf-8")
    output = session(monkeypatch, case_cli.main, [str(path), "--tag", "CHECKS", "--state", "Matched"],
                     "summary\nstate all\nsearch backup\ndetail 3\ndetail 2\n"
                     "state missing\ntag checks-old\nclear\nsummary\nquit\n")
    assert "Selected 1 of 3 cases" in output and "Selected 3 of 3 cases" in output
    assert "Filtering by tag, state" in output and "Filtering by text, tag" in output
    assert "Choose a listed case" in output and "Case 2  /  Backup verification" in output
    assert "Available states" in output and "No cases matched" in output
    assert "retention_days" not in output


def test_values_from_history_require_an_explicit_run(tmp_path, monkeypatch):
    path = tmp_path / "history.json"
    row = dict(fields=dict(SAMPLES[0]), tags=[], history=[], notes="private note")
    record(row)
    row["fields"]["observed"] = row["fields"]["expected"]
    record(row)
    path.write_text(project_text([row]), encoding="utf-8")
    listing = session(monkeypatch, case_cli.main, [str(path)], "history 1\nchanges 1 1\nv 1 300\nq\n")
    assert "Run 2" in listing and listing.count("Choose a run") == 2
    assert "retention_days" not in listing
    detail = session(monkeypatch, case_cli.main, [str(path)], "changes 1 2\nall 1\nquit\n")
    assert "before  expected '30', observed '45'" in detail
    assert "after  expected '30', observed '30'" in detail
    assert "Matched  owner" in detail and "private note" not in detail


def test_shared_command_palette_and_feedback_are_read_only(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    for main, args, label in [(case_cli.main, ["--demo"], "Cases"),
                              (maintenance.main, ["--workspace", str(tmp_path)], "Health")]:
        output = session(monkeypatch, main, args, ":history\nhelp page\n? unseen-command\nfeedback\nquit\n")
        assert "h  history" in output and "next" in output and "previous" in output
        assert "No commands matched" in output and "unseen-command" not in output
        assert f"Terminal  /  {label}" in output and "Nothing was saved or sent" in output
        assert str(tmp_path) not in output
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("flag", ["--screen-reader", "--plain", "--no-color"])
def test_plain_output_labels_rows_even_on_wide_terminals(monkeypatch, flag):
    output = session(monkeypatch, case_cli.main, ["--demo", flag], "?\nq\n")
    assert "Case 1. Retention review. In review." in output
    assert "h or history NUMBER" in output


def test_narrow_terminal_wraps_without_discarding_data(tmp_path, monkeypatch):
    path = tmp_path / "compact.json"
    rows = [dict(fields=dict(SAMPLES[1], title="A" * 72), tags=[], history=[], notes="")] * 6
    path.write_text(project_text(rows), encoding="utf-8")
    output = session(monkeypatch, case_cli.main, [str(path)], "next\n6\nq\n", columns=22)
    assert "Cases 1-5 of 6" in output and "Cases 6-6 of 6" in output
    assert "A" * 72 in "".join(output.splitlines())
    # StringIO omits the terminal's own newline after each typed command.
    assert max(map(len, output.replace("> ", "").splitlines())) <= 22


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


def test_spend_is_displayed_only_when_requested(tmp_path, monkeypatch):
    from bounty_hunter.core import spend

    reads = []
    def report(workspace):
        reads.append(workspace)
        return {"text": "Workspace spend\nExample provider $0.004"}

    monkeypatch.setattr(spend, "daily_report", report)
    args = ["--workspace", str(tmp_path), "--screen-reader"]
    assert "Example provider" not in session(monkeypatch, maintenance.main, args, "? spend\nr\nq\n")
    assert reads == []
    text = session(monkeypatch, maintenance.main, args, "u\nspend\nq\n")
    assert reads == [tmp_path, tmp_path]
    assert text.count("Example provider $0.004") == 2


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
    extra = session(monkeypatch, maintenance.main, ["--workspace", str(tmp_path)],
                    "history\nnext\n/00:00\ns\n11\n1\nrefresh\n11\nquit\n")
    assert "Workspace checks 11-11 of 11" in extra and "Selected 1 of 11" in extra
    assert "db bytes  0" in extra and "Choose a listed record" in extra
    assert "Open h for workspace history" in extra
    assert path.read_bytes() == before


def test_desktop_events_require_an_explicit_request_and_are_separate(tmp_path, monkeypatch):
    events = (
        dict(at=1767225660, kind="sample", age_s=60, metrics={"render_p95_ms": 36}),
        dict(at=1767225600, kind="opened", age_s=0, metrics={"startup_ms": 140}),
    )
    reads = []

    def read():
        reads.append(True)
        return events

    monkeypatch.setattr(desktop_history, "read_history", read)
    args = ["--workspace", str(tmp_path), "--plain"]
    session(monkeypatch, maintenance.main, args, "? desktop\nh\nr\nq\n")
    assert not reads
    output = session(monkeypatch, maintenance.main, args,
                     "desktop\n/opened\nsummary\n1\n2\nclear\nh\n2\nq\n")
    assert len(reads) == 1 and "Desktop events 1-2 of 2" in output
    assert "Selected 1 of 2" in output and "Record 2." in output
    assert "startup ms  140" in output and "render p95" not in output
    assert "No recorded samples" in output and "Open h for workspace history" in output
    assert not list(tmp_path.iterdir())
