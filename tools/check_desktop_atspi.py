"""Check Linux desktop accessibility with an isolated display, D-Bus and Orca.

Exit 0 for success, 1 for unmet accessibility requirements, 2 for an
inconclusive run (for example, no working GTK/Orca positive control).
"""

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


CONTROLS = {
    "GTK": "Test button",
    "welcome": "Create workspace",
    "About": "Done",
    "Return": "Create workspace",
    "Commands": "Search commands",
    "Appearance": "Text and control size",
    "cases": "Try examples",
    "health": "View diagnostics",
    "Privacy": "Reveal workspace",
}
OUTCOMES = {
    0: "expected control and focus",
    10: "expected named control missing or incorrect role",
    11: "no application node",
    12: "AT-SPI focus does not match Tk",
    13: "workspace content still accessible in Privacy",
    14: "About action unavailable",
}


def _probe(pid, view, focus):
    import gi
    gi.require_version("Atspi", "2.0")
    from gi.repository import Atspi

    def descendants(node):
        yield node
        for i in range(node.get_child_count()):
            yield from descendants(node.get_child_at_index(i))

    Atspi.init()
    tree = Atspi.get_desktop(0)
    if not tree or tree.get_child_count() < 1:
        raise RuntimeError("AT-SPI desktop is unavailable or empty")
    nodes = []
    for i in range(tree.get_child_count()):
        app = tree.get_child_at_index(i)
        if app.get_process_id() == int(pid):
            nodes.extend(descendants(app))
    if not nodes:
        sys.exit(11)
    # Never print names or values retrieved from the accessibility tree.
    names = [(node.get_name(), node) for node in nodes]
    if view == "Privacy":
        hidden = (set(CONTROLS.values()) - {CONTROLS["Privacy"]}) | {"About & Feedback", "Setup guide"}
        if any(name in hidden or "offline-probe" in (name or "") for name, _ in names):
            sys.exit(13)
    roles = {
        "Commands": (Atspi.Role.ENTRY, Atspi.Role.TEXT),
        "Appearance": (Atspi.Role.COMBO_BOX,),
    }.get(view, (Atspi.Role.PUSH_BUTTON,))
    if not any(name == CONTROLS[view] and node.get_role() in roles for name, node in names):
        sys.exit(10)
    focused = [name for name, node in names if node.get_state_set().contains(Atspi.StateType.FOCUSED)]
    if not focus or focus not in focused:
        sys.exit(12)
    if view == "welcome":
        about = next((node for name, node in names
                      if name == "About & Feedback" and node.get_role() == Atspi.Role.PUSH_BUTTON), None)
        if not about or not Atspi.Action.get_n_actions(about) or not Atspi.Action.do_action(about, 0):
            sys.exit(14)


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
    ui = Window(root, Path.home() / "offline-probe")
    failed = []

    def check(name, key=None, target=None):
        root.update()
        if key:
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
        if name in {"Commands", "Appearance", "About", "Privacy"}:
            expected_focus = CONTROLS[name]
        elif name == "Return":
            expected_focus = "About & Feedback"
        elif isinstance(focus, ui.surface.NavItem):
            expected_focus = focus.itemcget(focus.title, "text")
        elif focus.winfo_class() == "Label":
            expected_focus = focus.cget("text")
        else:
            raise RuntimeError(f"{name}: unexpected focus target")
        if focus.winfo_class() == "Label" and focus.cget("text") != expected_focus:
            failed.append(name + " focus")
        # Keep pumping Tk while the separate AT-SPI client queries this process.
        with _child(_command("_probe", str(os.getpid()), name, expected_focus)) as probe:
            deadline = time.monotonic() + 8
            while probe.poll() is None:
                if time.monotonic() > deadline:
                    raise TimeoutError("AT-SPI probe stalled")
                root.update()
                time.sleep(.01)
            status = probe.returncode
        if status not in OUTCOMES:
            raise RuntimeError(f"AT-SPI probe failed with status {status}")
        if status:
            failed.append(name)
        print(name, focus.winfo_class(), OUTCOMES[status], flush=True)

    try:
        root.update()
        root.focus_force()
        check("welcome", "<Tab>")
        if not failed:
            root.after(500, root.quit)
            root.mainloop()
            modal = root.grab_current()
            if not modal or modal.title() != "About & Feedback":
                failed.append("About action")
            else:
                check("About")
                modal.event_generate("<Escape>")
                root.update()
                if root.grab_current() or ui._drawn_page != "welcome":
                    failed.append("return from About")
                else:
                    check("Return")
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
            subprocess.run(_command("_probe", str(control.pid), "GTK", CONTROLS["GTK"]), timeout=10, check=True)
            print("Orca and AT-SPI identified the GTK test button", flush=True)
        failed = _views()
        if reader.poll() is not None:
            raise RuntimeError("Orca stopped during the check")
        if failed:
            print("Accessibility checks failed on " + ", ".join(failed), file=sys.stderr)
            sys.exit(20)


if __name__ == "__main__":
    with TemporaryDirectory() as folder:
        env = {k: os.environ[k] for k in ("PATH", "LD_LIBRARY_PATH", "GI_TYPELIB_PATH", "PYTHONPATH",
                                         "XDG_DATA_DIRS") if k in os.environ}
        env.update(HOME=folder, XDG_RUNTIME_DIR=folder, GSETTINGS_BACKEND="memory", LANG="C.UTF-8")
        try:
            result = subprocess.run(["xvfb-run", "-a", "dbus-run-session", "--", *_command("_session")],
                                    env=env, cwd=folder)
        except FileNotFoundError:
            print("Xvfb launcher unavailable", file=sys.stderr)
            sys.exit(2)
        # Keep unmet accessibility requirements distinct from a failed test harness.
        sys.exit({0: 0, 20: 1}.get(result.returncode, 2))
