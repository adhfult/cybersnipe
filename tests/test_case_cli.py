"""User-facing contracts for the offline comparison CLI and desktop interchange."""

import json
import subprocess
import sys

import pytest

from bounty_hunter.case_cli import main
from bounty_hunter.local_cases import SAMPLES, from_files, read_case, snapshot
from standalone.native.casebook import Casebook


def test_desktop_route_without_gui_or_workspace(tmp_path):
    from tools.build_admin import sources
    from tools.export_bundle import ROOT, release_files

    files = dict(release_files(ROOT))
    app = tmp_path / "app"
    for name, data in sources(files).items():
        if name.startswith("src/"):
            path = app / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
    for module in ("__init__", "local_cases", "case_projects", "case_cli"):
        path = f"src/bounty_hunter/{module}.py"
        (app / path).parent.mkdir(parents=True, exist_ok=True)
        (app / path).write_bytes(files[path])
    desktop = app / "desktop.py"
    desktop.write_bytes(files["standalone/native/desktop.py"])
    cmd = [sys.executable, "-I", "-S", "-B", str(desktop), "cases"]
    subprocess.run([*cmd, "sample", "-o", "case file.json"], cwd=tmp_path, check=True)
    result = subprocess.run([*cmd, "check", "case file.json", "--json", "--strict"],
                            cwd=tmp_path, capture_output=True, text=True)
    assert result.returncode == 1 and result.stderr == ""
    assert json.loads(result.stdout)["summary"] == {"In review": 1}
    assert set(tmp_path.iterdir()) == {app, tmp_path / "case file.json"}
    assert not (app / "demo").exists()


def test_cli_desktop_round_trip(tmp_path, capsys):
    expected, observed = tmp_path / "baseline.txt", tmp_path / "drill.json"
    expected.write_bytes(b"Copies = 3\r\nregion/east = true\r\n")
    observed.write_text('{"region/EAST":true,"copies":2}')
    output = tmp_path / "drill case.json"
    assert main(["compare", str(expected), str(observed), "--impact", "One copy missing",
                 "-o", str(output), "--json"]) == 0
    result = json.loads(capsys.readouterr().out)["results"][0]
    assert result["fields"] == [
        dict(name="copies", expected="3", observed="2", status="Different"),
        dict(name="region/east", expected="true", observed="true", status="Matched"),
    ]
    assert str(tmp_path) not in output.read_text()
    book = Casebook(tmp_path / "session")
    try:
        fields, notes = read_case(output)
        key = book.save(fields, notes=notes)
        assert book.run(key) == result["state"] == "In review"
        book.review(key, True, "Private note")
        output.write_text(book.snapshot(key))
    finally:
        book.db.close()
    assert main(["check", str(output), "--json"]) == 0
    out = capsys.readouterr().out
    assert "Private note" not in out
    assert json.loads(out)["results"][0]["state"] == "In review"


def test_extra_observation_is_visible_in_both_interfaces(tmp_path, capsys):
    fields = dict(SAMPLES[2], observed=SAMPLES[2]["observed"] + "\nother = extra")
    path = tmp_path / "extra.json"
    path.write_text(snapshot(fields))
    assert main(["check", str(path), "--strict"]) == 1
    assert "Extra observations" in capsys.readouterr().out
    book = Casebook(tmp_path / "session")
    try:
        key = book.save(fields)
        assert book.run(key) == "Extra observations"
        assert "You recorded “extra” for “other” without an expected value." in book.evidence(key)
        with pytest.raises(ValueError):
            book.review(key, True, "Cannot accept a match.")
    finally:
        book.db.close()


def test_batch_reports_invalid_cases_and_continues(tmp_path, capsys):
    paths = [tmp_path / f"{i}.json" for i in range(3)]
    paths[0].write_text("invalid")
    paths[1].write_text(snapshot(SAMPLES[1]))
    paths[2].write_text(snapshot(SAMPLES[2]))
    assert main(["check", *map(str, paths), "--json", "--strict"]) == 2
    out = capsys.readouterr()
    assert not out.err
    payload = json.loads(out.out)
    assert payload["summary"] == {"Invalid": 1, "Needs evidence": 1, "Matched": 1}
    assert [item["file"] for item in payload["results"]] == list(map(str, paths))
    assert main(["check", str(paths[2]), "--strict"]) == 0


@pytest.mark.parametrize("content", [
    '{"a":1,"A":2}', '{"a":1,"a":2}', '{"a":null}', '{"nested":{"b":1}}',
    '{"a":"x\\ny = other"}', '{"a=b":"c"}', '{"a":NaN}', '[]',
])
def test_lossy_json_conversions_rejected(tmp_path, content):
    path = tmp_path / "invalid.json"
    path.write_text(content)
    with pytest.raises(ValueError):
        from_files(path, path)


def test_no_clobber_and_regular_input_only(tmp_path, capsys):
    path = tmp_path / "existing.json"
    path.write_text("keep")
    assert main(["sample", "-o", str(path)]) == 2
    assert "already exists" in capsys.readouterr().err
    assert path.read_text() == "keep"
    assert main(["compare", str(tmp_path), str(path)]) == 2
    assert "regular file" in capsys.readouterr().err


def test_project_round_trip_tags_history_and_fresh_review(tmp_path, capsys):
    from bounty_hunter.case_projects import load_entries, project_text, timeline

    saved = tmp_path / "drill.json"
    saved.write_text(snapshot(SAMPLES[0]), encoding="utf-8")
    project = tmp_path / "project.json"
    assert main(["project", str(saved), "--add-tag", "Audit", "--add-tag", "audit", "-o", str(project)]) == 0
    first = tmp_path / "first.json"
    assert main(["check", str(project), "--record", str(first), "--tag", "AUDIT"]) == 0
    capsys.readouterr()
    book = Casebook(tmp_path / "session")
    try:
        key = book.import_entries(load_entries(first))
        assert book.db.get_case(key).status == "Ready"
        assert book.entry(key)["tags"] == ["audit"]
        assert book.run(key) == "In review"
        book.review(key, True, "Local review")
        clone = book.import_entries(load_entries(first))
        assert clone != key
        approved = tmp_path / "approved.json"
        approved.write_text(project_text([book.entry(key)]), encoding="utf-8")
        other = book.import_entries(load_entries(approved))
        with pytest.raises(ValueError):
            book.report(other)
        assert book.entry(other)["notes"] == "Local review"
        fields = book.entry(key)["fields"]
        book.save(dict(fields, observed=fields["expected"]), case_id=key)
        assert book.run(key) == "Matched"
        project2 = tmp_path / "project2.json"
        project2.write_text(project_text([book.entry(key), book.entry(clone)]), encoding="utf-8")
    finally:
        book.db.close()
    assert main(["history", str(project2), "--search", "retent", "--state", "Matched", "--json"]) == 0
    result, = json.loads(capsys.readouterr().out)["results"]
    assert result["history"] == timeline(load_entries(project2)[0])
    change, = result["history"][-1]["changes"]
    assert (change["before"]["observed"], change["after"]["observed"]) == ("45", "30")
    assert main(["check", str(project2), "--tag", "missing", "--strict"]) == 2


def test_template_and_feedback_data_boundaries(tmp_path):
    case = tmp_path / "case.json"
    case.write_text(snapshot(SAMPLES[0], "private note"), encoding="utf-8")
    template = tmp_path / "template.json"
    assert main(["template", str(case), "-o", str(template)]) == 0
    assert json.loads(template.read_bytes()) == {"retention_days": "30", "review": "current", "owner": "assigned"}
    assert main(["compare", str(template), str(template), "--strict"]) == 0
    feedback = tmp_path / "feedback.json"
    args = ["feedback", "--steps", "Open guide", "--expected", "Visible", "--actual", "Clipped", "-o", str(feedback)]
    assert main(args) == 0
    assert main(args) == 2
    assert json.loads(feedback.read_bytes()) == dict(format="cybersnipe-feedback-1", area="Terminal",
                                                     steps="Open guide", expected="Visible", actual="Clipped")


def test_invalid_batch_cannot_write_partial_project(tmp_path):
    valid = tmp_path / "valid.json"
    valid.write_text(snapshot(SAMPLES[0]), encoding="utf-8")
    invalid = tmp_path / "invalid.json"
    invalid.write_text('{"format":"cybersnipe-project-1","cases":[]}')
    target = tmp_path / "output.json"
    for cmd, flag in (("project", "-o"), ("check", "--record")):
        assert main([cmd, str(valid), str(invalid), flag, str(target)]) == 2
        assert not target.exists()


def test_history_bound_and_forged_project_metadata(tmp_path):
    from bounty_hunter.case_projects import MAX_HISTORY, load_entries, project_text, record

    entry = dict(fields=SAMPLES[1], tags=[], history=[], notes="")
    for _ in range(MAX_HISTORY + 3):
        record(entry)
    assert len(entry["history"]) == MAX_HISTORY
    project = json.loads(project_text([entry]))
    path = tmp_path / "project.json"
    item = project["cases"][0]
    for target in [item, item["history"][0]]:
        target["review"] = {"verdict": "pass"}
        path.write_text(json.dumps(project))
        with pytest.raises(ValueError):
            load_entries(path)
        del target["review"]


def test_multi_import_rolls_back_failed_writes(tmp_path, monkeypatch):
    from bounty_hunter.case_projects import load_entries

    path = tmp_path / "case.json"
    path.write_text(snapshot(SAMPLES[1]), encoding="utf-8")
    batch = load_entries(path) * 2
    book = Casebook(tmp_path / "session")
    try:
        saved = []
        original = book.db.save_checklist

        def fail_on_second(key, data):
            saved.append(key)
            if len(saved) == 2:
                raise OSError("no space")
            original(key, data)

        monkeypatch.setattr(book.db, "save_checklist", fail_on_second)
        with pytest.raises(OSError):
            book.import_entries(batch)
        assert len(saved) == 2 and not book.ids
        assert all(book.db.get_case(key) is None for key in saved)
    finally:
        book.db.close()
