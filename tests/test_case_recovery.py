"""Private fictional projects and disposable homes only."""

from hashlib import sha256
import os
from pathlib import Path
import subprocess
import sys
from unittest.mock import Mock

import pytest

from bounty_hunter import case_recovery
from bounty_hunter.case_projects import FORMAT, load_entries, record
from bounty_hunter.local_cases import SAMPLES


ROOT = Path(__file__).resolve().parents[1]
NATIVE = ROOT / "standalone/native"


def example():
    entry = dict(fields=SAMPLES[0].copy(), history=[], tags=["example"], notes="Fictional note")
    record(entry)
    return [entry]


def test_backup_moves_with_project_and_rejects_damage_and_unknown_versions(tmp_path):
    backup = tmp_path / "portable.json"
    entries = example()
    digest = case_recovery.write_backup(backup, entries)
    moved = tmp_path / "copy"
    moved.mkdir()
    for path in (backup, case_recovery.sidecar(backup)):
        path.rename(moved / path.name)
    backup = moved / backup.name
    data = backup.read_bytes()
    signature = case_recovery.sidecar(backup).read_bytes()
    assert digest == sha256(data).hexdigest()
    assert signature == (digest + "\n").encode("ascii")
    assert case_recovery.checked_entries(data, signature) == entries == load_entries(backup)
    with pytest.raises(ValueError, match="Checksum"):
        case_recovery.checked_entries(data + b" ", signature)
    future = data.replace(FORMAT.encode(), b"cybersnipe-project-904")
    with pytest.raises(ValueError, match="Unsupported"):
        case_recovery.checked_entries(future, (sha256(future).hexdigest() + "\n").encode())
    assert backup.read_bytes() == data


@pytest.mark.parametrize("existing", ["project", "digest"])
def test_backup_reserves_both_names(tmp_path, existing):
    backup = tmp_path / "existing.json"
    taken = backup if existing == "project" else case_recovery.sidecar(backup)
    taken.write_text("existing")
    with pytest.raises(FileExistsError):
        case_recovery.write_backup(backup, example())
    assert list(tmp_path.iterdir()) == [taken]
    assert taken.read_text() == "existing"


def test_failed_publication_removes_own_sidecar_and_keeps_concurrent_data(tmp_path, monkeypatch):
    backup = tmp_path / "project.json"
    write = case_recovery.private_write

    def race(path, text):
        if path == backup:
            backup.write_text("other session")
        write(path, text)

    monkeypatch.setattr(case_recovery, "private_write", race)
    with pytest.raises(FileExistsError):
        case_recovery.write_backup(backup, example())
    assert list(tmp_path.iterdir()) == [backup]
    assert backup.read_text() == "other session"


def test_failed_publication_keeps_replaced_sidecar(tmp_path, monkeypatch):
    backup = tmp_path / "project.json"
    write = case_recovery.private_write

    def fail(path, text):
        if path == backup:
            case_recovery.sidecar(path).write_text("concurrent change")
            raise OSError("Interrupted")
        write(path, text)

    monkeypatch.setattr(case_recovery, "private_write", fail)
    with pytest.raises(OSError):
        case_recovery.write_backup(backup, example())
    assert not backup.exists()
    assert case_recovery.sidecar(backup).read_text() == "concurrent change"


@pytest.fixture
def home(tmp_path, monkeypatch):
    pytest.importorskip("tkinter")
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.syspath_prepend(str(NATIVE))
    return tmp_path


def test_after_abrupt_exit_copy_needs_explicit_recovery_and_clear(home):
    from case_view import _Recovery

    script = """
import os, sys
from pathlib import Path
sys.path[:0] = sys.argv[1:]
from case_view import _Recovery
from bounty_hunter.local_cases import SAMPLES
from bounty_hunter.case_projects import record
item = dict(fields=SAMPLES[0], history=[], tags=["example"], notes="Fictional note")
record(item)
slot = _Recovery(Path.home() / "work")
slot.enable([item])
os._exit(17)
"""
    process = subprocess.run([sys.executable, "-I", "-B", "-c", script, str(NATIVE), str(ROOT / "src")],
                             cwd=home, timeout=15)
    assert process.returncode == 17
    slot = _Recovery(home / "work")
    assert not slot.active and slot.generation() is not None
    assert _Recovery(home / "other").generation() is None
    original = slot.path.read_bytes()
    with pytest.raises(ValueError):
        slot.enable(example())
    assert not slot.active and slot.path.read_bytes() == original
    gen = slot.generation()
    opened = slot.read(gen)
    assert opened[0]["fields"] == SAMPLES[0] and len(opened[0]["history"]) == 1
    slot.clear(gen)
    assert not slot.active and not slot.path.exists()


def test_snapshot_rejects_concurrent_windows_and_survives_interrupted_replace(home, monkeypatch):
    from case_view import _Recovery

    writer, other = _Recovery(home), _Recovery(home)
    assert not writer.active and not writer.path.parent.exists()
    entries = example()
    writer.enable(entries)
    try:
        old = writer.generation()
        original = writer.path.read_bytes()
        if os.name == "posix":
            assert writer.path.stat().st_mode & 0o077 == 0
        with pytest.raises(ValueError):
            other.clear(old)
        with monkeypatch.context() as patch:
            patch.setattr(os, "replace", Mock(side_effect=OSError("Simulated interruption")))
            with pytest.raises(OSError):
                writer.save(entries)
        assert writer.path.read_bytes() == original
        assert not list(writer.path.parent.glob("*.tmp-*"))
        entries[0]["notes"] = "Updated"
        writer.save(entries)
        assert writer.read(writer.generation()) == entries
    finally:
        writer.lock.close()
    with pytest.raises(ValueError):
        other.clear(old)
    assert writer.path.exists()
    writer.path.write_bytes(original[:-1])
    with pytest.raises(ValueError, match="Checksum"):
        other.read(other.generation())


@pytest.mark.skipif(os.name != "posix", reason="POSIX permissions and links")
def test_snapshot_rejects_links_and_broad_permissions(home):
    from case_view import _Recovery

    slot = _Recovery(home)
    slot.enable(example())
    slot.lock.close()
    slot.path.chmod(0o644)
    with pytest.raises(ValueError):
        slot.generation()
    slot.path.chmod(0o600)
    outside = home / "keep"
    slot.path.rename(outside)
    slot.path.symlink_to(outside)
    with pytest.raises(ValueError):
        slot.enable(example())
    assert outside.exists() and slot.path.is_symlink()


def test_case_recovery_controls_and_restore_do_not_transfer_decisions(home, monkeypatch):
    import tkinter as tk
    from tkinter import filedialog, messagebox
    import desktop

    class Offline(desktop.Desktop):
        def _initialized(self):
            return True

        def _schedule_refresh(self):
            pass

        def _queue_snapshot(self, delay=50):
            pass

    def labels(parent):
        for widget in parent.winfo_children():
            if isinstance(widget, tk.Label) and widget.winfo_viewable():
                yield widget
            yield from labels(widget)

    def click(name):
        surface = root.grab_current() or root
        button, = (widget for widget in labels(surface) if widget["text"] == name)
        assert button.winfo_width() >= button.winfo_reqwidth() - 2
        button.focus_force()
        button.event_generate("<space>")
        root.update()

    monkeypatch.setattr(messagebox, "askyesno", lambda *_, **kw: True)
    monkeypatch.setattr(messagebox, "showerror", Mock(side_effect=AssertionError("Unexpected dialog")))
    backup = home / "archive.json"
    monkeypatch.setattr(filedialog, "asksaveasfilename", lambda **kw: str(backup))
    monkeypatch.setattr(filedialog, "askopenfilename", lambda **kw: str(backup))
    errors = []
    for first in (True, False):
        try:
            root = tk.Tk()
        except tk.TclError as exc:
            pytest.skip(f"Tk unavailable: {exc}")
        root.report_callback_exception = lambda _, error, tb: errors.append(error)
        app = Offline(root, home / "work")
        app.scale = 120
        app.status = {"database": {"state": "Example"}}
        app._show_page("cases")
        root.geometry("960x630")
        root.update()
        cases = app.cases
        book = cases.book
        try:
            if first:
                click("Try examples")
                assert not cases.snapshot.path.exists()
                click("Recovery")
                click("Enable this session")
                click("Done")
                click("Compare pending (3)")
                monkeypatch.setattr("tkinter.simpledialog.askstring", lambda *args, **kw: "Local note")
                click("Create draft")
                assert book.db.get_case(cases.active).status == "Draft ready"
                click("Recovery on")
                click("Create backup")
                assert load_entries(backup) == cases.entries()
                click("Done")
                continue
            assert not book.ids
            click("Recover cases")
            click("Restore copy")
            assert len(book.ids) == 3 and cases.project_dirty
            original = tuple(book.ids)
            assert not cases.snapshot.active
            assert book.db.get_case(cases.active).status == "Ready"
            assert book.entry(cases.active)["notes"] == "Local note"
            with pytest.raises(ValueError):
                book.report(cases.active)
            click("Recover cases")
            click("Clear copy")
            assert not cases.snapshot.path.exists() and not cases.snapshot.active
            click("Check backup")
            assert tuple(book.ids[:3]) == original and len(book.ids) == 6
            assert book.entry(original[0]) == book.entry(book.ids[3])
        finally:
            cases.close()
            root.destroy()
            assert not errors
