"""Check Linux desktop accessibility with an isolated display, D-Bus and Orca."""

from contextlib import contextmanager
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import time


def _command(function, *args):
    code = f"import runpy, sys; runpy.run_path(sys.argv[1])['{function}'](*sys.argv[2:])"
    return [sys.executable, "-c", code, str(Path(__file__).resolve()), *args]


@contextmanager
def _child(command):
    with subprocess.Popen(command) as child:
        try:
            yield child
        finally:
            child.terminate()
            try:
                child.wait(timeout=3)
            except subprocess.TimeoutExpired:
                child.kill()


def _gtk_control():
    import gi
    gi.require_version("Gtk", "3.0")
    from gi.repository import Gtk

    window = Gtk.Window(title="Accessibility control")
    window.add(Gtk.Button(label="Test button"))
    window.show_all()
    Gtk.main()


def _probe(pid):
    import gi
    gi.require_version("Atspi", "2.0")
    from gi.repository import Atspi

    def has_named_control(node):
        if node.get_name() and node.get_role() in (
            Atspi.Role.PUSH_BUTTON, Atspi.Role.ENTRY, Atspi.Role.COMBO_BOX,
            Atspi.Role.CHECK_BOX, Atspi.Role.TOGGLE_BUTTON,
        ):
            return True
        return any(has_named_control(node.get_child_at_index(i)) for i in range(node.get_child_count()))

    Atspi.init()
    tree = Atspi.get_desktop(0)
    for i in range(tree.get_child_count()):
        app = tree.get_child_at_index(i)
        if app.get_process_id() == int(pid):
            sys.exit(0 if has_named_control(app) else 10)
    sys.exit(11)


def _views():
    source = Path(__file__).resolve().parents[1]
    sys.path[:0] = [str(source / "standalone" / "native"), str(source / "src")]
    import desktop

    class Window(desktop.Desktop):
        def _schedule_refresh(self):
            pass

        def _queue_snapshot(self, delay=50):
            pass

        def _initialized(self):
            return bool(self.status)

    root = desktop._load_tk().Tk(baseName="cybersnipe", className="CyberSnipe")
    ui = Window(root, Path.home() / "fictional")
    failed = []

    def check(name, key, target=None):
        root.update()
        root.event_generate(key)
        root.after(750, root.quit)
        root.mainloop()
        focus = root.focus_get()
        if not focus or not focus.winfo_viewable():
            raise RuntimeError(f"{name}: no visible focus target")
        if target and focus.winfo_class() != target:
            raise RuntimeError(f"{name} did not focus a {target}")
        if name in {"welcome", "cases", "health"} and ui._drawn_page != name:
            raise RuntimeError(f"Expected to see {name}")
        if name == "Privacy" and (ui.privacy_screen is None or ui.panel.winfo_viewable()):
            raise RuntimeError("Privacy did not hide the main panel")
        # Keep pumping Tk while the separate AT-SPI client queries this process.
        with _child(_command("_probe", str(os.getpid()))) as probe:
            deadline = time.monotonic() + 8
            while probe.poll() is None:
                if time.monotonic() > deadline:
                    raise TimeoutError("AT-SPI probe stalled")
                root.update()
                time.sleep(.01)
            status = probe.returncode
        outcomes = {0: "named control", 10: "no named control", 11: "no application node"}
        if status not in outcomes:
            raise RuntimeError(f"AT-SPI probe failed with status {status}")
        if status:
            failed.append(name)
        print(name, focus.winfo_class(), outcomes[status], flush=True)

    try:
        root.update()
        root.focus_force()
        check("welcome", "<Tab>")
        check("Commands", "<Control-k>", "Entry")
        root.event_generate("<Escape>")
        check("Appearance", "<Control-comma>", "TCombobox")
        root.event_generate("<Escape>")
        ui.status = {"initialized": True, "database": {"state": "Example"}}
        for page in ("cases", "health"):
            ui._show_page(page)
            check(page, "<Tab>")
        check("Privacy", "<Control-Shift-P>")
    finally:
        root.destroy()
    return failed


def _session():
    log = Path.home() / "orca.log"
    with _child(["orca", "--disable", "speech", "--disable", "braille",
                 "--debug", "--debug-file", str(log)]) as reader:
        with _child(_command("_gtk_control")) as control:
            window = subprocess.check_output(
                ["xdotool", "search", "--sync", "--onlyvisible", "--name", "^Accessibility control$"],
                timeout=12).strip()
            for _ in range(12):
                if reader.poll() is not None:
                    raise RuntimeError("Orca stopped before the control check")
                subprocess.run(["xdotool", "windowfocus", window, "key", "Tab"], check=True)
                time.sleep(1)
                if log.exists() and "Locus of focus is [button: 'Test button']" in log.read_text():
                    break
            else:
                raise RuntimeError("Orca did not report focus on the GTK control")
            subprocess.run(_command("_probe", str(control.pid)), timeout=10, check=True)
            print("Orca and AT-SPI identified the GTK test button", flush=True)
        failed = _views()
        if reader.poll() is not None:
            raise RuntimeError("Orca stopped during the check")
        if failed:
            sys.exit("Missing accessible controls on " + ", ".join(failed))


if __name__ == "__main__":
    with TemporaryDirectory() as folder:
        env = {k: os.environ[k] for k in ("PATH", "LD_LIBRARY_PATH", "GI_TYPELIB_PATH", "PYTHONPATH",
                                         "XDG_DATA_DIRS") if k in os.environ}
        env.update(HOME=folder, XDG_RUNTIME_DIR=folder, GSETTINGS_BACKEND="memory", LANG="C.UTF-8")
        result = subprocess.run(["xvfb-run", "-a", "dbus-run-session", "--", *_command("_session")],
                                env=env, cwd=folder)
        sys.exit(result.returncode)
