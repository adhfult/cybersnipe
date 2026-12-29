"""A local-only desktop session for the standalone private beta."""

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys

tk = filedialog = font = messagebox = simpledialog = None

ROOT = Path(__file__).resolve().parent
sys.path[:0] = [str(ROOT / "vendor"), str(ROOT / "src"), str(ROOT)]

def guide_text():
    return """CYBERSNIPE SETUP GUIDE

1. CLI FROM THE SAME LAUNCHER
The desktop launcher also runs the full command-line interface. Pass CLI arguments to the same launcher:
  ./CyberSnipe --help
  ./CyberSnipe setup --workspace ~/bounty-workspace
  ./CyberSnipe doctor --workspace ~/bounty-workspace
  ./CyberSnipe status --json
  ./CyberSnipe sync
  ./CyberSnipe diff
  ./CyberSnipe tick
  ./CyberSnipe run
  ./CyberSnipe board
  ./CyberSnipe prompt show
  ./CyberSnipe approve
  ./CyberSnipe verify
  ./CyberSnipe notify flush
On Windows, pass arguments to the CyberSnipe .exe from a console window. The launcher attaches and redirects output when a console is available; started without a console, CLI output has nowhere to appear. Use WSL, Linux or macOS for an interactive terminal, or redirect output to a file or pipe.

2. WORKSPACE SETUP
Run setup --workspace ~/bounty-workspace to prepare a private workspace. It copies safe example configuration files to:
  config/pipeline.yaml
  config/routing.yaml
  config/platforms.yaml
  config/harnesses.yaml
  config/sandboxes.yaml
It also creates .env.example (variable names only, no secrets) and prompts/. Existing files are never overwritten. Use --dry-run to preview changes and --json for machine-readable output.
Never put secrets in YAML. Credentials are environment variables named by config fields such as api_key_env. Copy .env.example to a private .env for the systemd units, or export the variables in your shell for direct CLI use.

3. PROVIDERS AND MODELS
Edit config/routing.yaml. Under providers, each provider sets type, base_url, api_key_env, family and local. Under roles, assign a provider and model to each role, including escalation and second_opinion roles (second_opinion requires at least two provider families).
Local llama.cpp (local_llama_server) needs no API key. Cloud providers read the environment variable named by api_key_env. Preview composed prompts with:
  ./CyberSnipe prompt show

4. EXTERNAL CLIs AND HARNESSES
Edit config/harnesses.yaml. Harnesses include native (the default) and optional hermes, opencode, acp_t3 and generic_cli, configured with command and args. The mcp_server tools include browser_job. External binaries and accounts are operator-supplied and disabled by default; install and enable them explicitly.

5. SANDBOXES AND TOOLS
Edit config/sandboxes.yaml for sandbox profiles and toolchains. Use bwrap or container isolation for execution. Optional tools such as semgrep, ast-grep, gitleaks, foundry, slither, nuclei, ffuf, katana, httpx and ripgrep are operator-supplied; ./CyberSnipe doctor reports what is missing.

6. AUTONOMY AND SAFE DEFAULTS
run is the orchestrator loop. tick is a one-shot queue, reconcile and notifications pass. sync and diff refresh and compare scopes. Optional schedules are available as systemd units in ops/systemd/ or legacy Hermes schedules.
Safe defaults in config/pipeline.yaml:
  dispatch_enabled: false
  cron_paused: true
  allow_active_testing_default: false
Autonomy is OFF until you explicitly change configuration and review the docs. No live targets or credentials are bundled. Public report submission is never autonomous: it requires independent review and explicit per-report owner approval.

7. BROWSER AND MAINTENANCE PAGE
The Maintenance page button starts only a local loopback maintenance dashboard (username maintenance, with the password you choose) for health checks and reports. It is not browser automation.
Browser automation uses the config/sandboxes.yaml profile browser_lp with browser_engine: lightpanda and the config/harnesses.yaml tool browser_job. Install Lightpanda (~/.local/bin/lightpanda or on PATH) or Chromium for visual/parser fallback. Browser runs are scope-enforced and fail closed; browser binaries are external and not bundled.

8. DOCUMENTATION
See docs/STANDALONE.md, docs/SETUP.md and README.md.
"""


def _load_tk():
    global tk, filedialog, font, messagebox, simpledialog
    if tk is None:
        import tkinter as tk_module
        from tkinter import filedialog as filedialog_module, font as font_module
        from tkinter import messagebox as messagebox_module, simpledialog as simpledialog_module

        tk = tk_module
        filedialog = filedialog_module
        font = font_module
        messagebox = messagebox_module
        simpledialog = simpledialog_module
    return tk


def measure(workspace):
    from workspace_care.core import diagnostics, history
    report = diagnostics.status(workspace, include_controls=True)
    config = report["configuration"]
    if not report["healthy"] or not diagnostics.restricted(config) or report["database"]["state"] != "absent":
        raise ValueError("Unexpected workspace state")
    now = datetime.now(timezone.utc)
    if os.name == "posix":
        history.record(workspace / "state/diagnostics.sqlite3", report, now)
    return {
        "utc": now.isoformat(timespec="milliseconds"),
        "healthy": report["healthy"], "duration_ms": report["elapsed_ms"],
        "cpu_ms": report["process"]["cpu_ms"], "warnings": config["warnings"],
        "controls": config["controls"],
    }


def export(path, runs):
    from workspace_care import __version__
    content = dict(product="CyberSnipe", version=__version__, mode="local session", runs=runs)
    # Never replace a file, including a link selected in the save dialog.
    with open(path, "x", encoding="utf-8", opener=lambda name, flags: os.open(name, flags, 0o600)) as stream:
        json.dump(content, stream, indent=2)


class Desktop:
    def __init__(self, root, workspace):
        _load_tk()
        from case_view import Cases
        self.root = root
        self.workspace = workspace
        self.runs = []
        self.server = None
        self.health_failed = False
        self.view = "home"
        self.light = False
        self.family = font.nametofont("TkDefaultFont").actual("family")
        root.title("CyberSnipe  ·  Private beta")
        root.geometry("900x642")
        root.minsize(880, 560)
        self.icon = tk.PhotoImage(file=str(ROOT / "icon.png"))
        self.logo = self.icon.subsample(2)
        self.scene = tk.PhotoImage(file=str(ROOT / "scene.png"))
        root.iconphoto(True, self.icon)
        self.panel = tk.Frame(root)
        self.panel.pack(fill="both", expand=True)
        root.bind("<F5>", lambda _: self.refresh())
        root.bind("<Control-r>", lambda _: self.refresh())
        self.cases = Cases(self)
        root.protocol("WM_DELETE_WINDOW", self.close)
        self.draw()

    def close(self):
        if (self.cases.unsaved or self.cases.project_dirty) and not messagebox.askyesno(
                "Discard changes?", "Closing will discard unsaved cases or comparison history. Close anyway?", default="no"):
            return
        self.root.destroy()

    def stop_server(self):
        if self.server:
            self.server.shutdown()
            self.server.server_close()
            self.server = None

    def refresh(self):
        import sqlite3
        if self.view != "health":
            return
        try:
            self.runs.insert(0, measure(self.workspace))
        except (ValueError, OSError, sqlite3.Error):
            self.health_failed = True
            self.stop_server()
            self.view = "cases"
            self.cases.notice = "Health unavailable. Save your cases before restarting CyberSnipe."
        del self.runs[100:]
        self.draw()

    def switch(self):
        self.light = not self.light
        self.draw()

    def save(self):
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        dest = filedialog.asksaveasfilename(title="Save session report", defaultextension=".json",
                initialdir=Path.home(), initialfile=f"CyberSnipe-{stamp}.json", filetypes=[("JSON report", "*.json")])
        if not dest:
            return
        try:
            export(Path(dest), self.runs)
        except OSError:
            messagebox.showerror("Unable to export", "Choose a new file name in a writable folder.")
            return
        self.note.configure(text="Report saved on this computer.")

    def browser(self):
        import threading
        import webbrowser
        from workspace_care import dashboard

        if self.server is None:
            password = simpledialog.askstring("Open maintenance page",
                "Choose a session password of 20–256 visible ASCII characters without spaces.\n"
                "This opens only the local loopback maintenance dashboard for health checks and reports.\n"
                "It is not browser automation.\n"
                "In your browser, sign in as maintenance using that password.\n"
                "Keep the desktop window open while using this local page.",
                parent=self.root, show="*")
            if password is None:
                return
            try:
                self.server = dashboard.make_server(self.workspace, 0, None, password)
            except ValueError:
                messagebox.showerror("Choose another password", "Use 20–256 visible ASCII characters without spaces.")
                return
            except OSError:
                messagebox.showerror("Browser unavailable", "Unable to open a local port. The desktop session is still active.")
                return
            threading.Thread(target=self.server.serve_forever, daemon=True).start()
        address = f"http://127.0.0.1:{self.server.server_port}/"
        self.note.configure(text=address + "    Username  maintenance")
        webbrowser.open(address)

    def _plain_window(self, title, content):
        window = tk.Toplevel(self.root)
        window.title(title)
        window.geometry(f"{min(710, window.winfo_screenwidth()-48)}x{min(510, window.winfo_screenheight()-110)}")
        text = tk.Text(window, wrap="word", padx=18, pady=14, width=1, height=1,
                       bg=self.card, fg=self.fg, borderwidth=0, font=(self.family, -13))
        bar = tk.Scrollbar(window, command=text.yview)
        text.configure(yscrollcommand=bar.set)
        bar.pack(side="right", fill="y")
        text.pack(fill="both", expand=True)
        text.insert("end", content)
        text.configure(state="disabled")
        window.bind("<Escape>", lambda _: window.destroy())

    def notices(self):
        content = "".join(
            path.stem + "\n\n" + path.read_text(encoding="utf-8", errors="replace") + "\n\n"
            for path in sorted((ROOT / "notices").glob("*.txt"))
        )
        self._plain_window("CyberSnipe  ·  Licenses", content)

    def quick_start(self):
        from case_dialogs import guide
        guide(self.cases)

    def guide(self):
        self._plain_window("CyberSnipe  ·  Setup guide", guide_text())

    def label(self, parent, text, size=13, color=None, weight="normal", **kw):
        return tk.Label(parent, text=text, font=(self.family, -size, weight), fg=color or self.fg,
                        bg=parent.cget("background"), borderwidth=0, padx=0, pady=0, **kw)

    def button(self, parent, title, action, primary=False):
        base = "#3874e9" if primary else self.soft
        hover = "#295fcc" if primary else self.edge
        btn = tk.Label(parent, text=title, font=(self.family, -13, "bold"), fg="white" if primary else self.fg,
                       bg=base, padx=12, pady=8, cursor="hand2", takefocus=True, highlightthickness=2,
                       highlightcolor=self.blue, highlightbackground=parent.cget("background"))
        btn.bind("<Enter>", lambda _: btn.configure(bg=hover))
        btn.bind("<Leave>", lambda _: btn.configure(bg=base))
        for event in ("<Button-1>", "<Return>", "<space>"):
            btn.bind(event, lambda _: action())
        btn.pack(side="right", padx=(8, 0))
        return btn

    def navigate(self, view):
        self.view = view
        if view == "health":
            self.refresh()
        else:
            self.draw()

    def home(self):
        hero = tk.Canvas(self.panel, height=140, bg="#101935", highlightthickness=0)
        hero.pack(fill="x")
        hero.create_image(0, 0, anchor="nw", image=self.scene)
        hero.create_text(26, 46, text="Desktop tools", anchor="w", fill="#f3f7ff",
                         font=(self.family, -29, "bold"))
        hero.create_text(27, 94, text="Choose a local tool. Opening this screen starts no jobs.",
                         anchor="w", fill="#c9d8ef", font=(self.family, -14))
        body = tk.Frame(self.panel, bg=self.page)
        body.pack(fill="both", expand=True, padx=22, pady=18)
        body.columnconfigure((0, 1), weight=1, uniform="tools")
        body.rowconfigure(0, weight=1)
        count = len(self.cases.book.ids) if self.cases.active else 0
        for i, (key, label, heading, caption, action) in enumerate((
            ("health", "DIAGNOSTICS", "Session health",
             "Check the temporary desktop session, view recent measurements and export a diagnostic report.",
             "Check session"),
            ("cases", "OFFLINE REVIEW", "Cases",
             "Open a saved project or compare supplied evidence. Start with Guide for a worked example.",
             f"Resume cases ({count})" if count else "Open cases"),
        )):
            card = tk.Frame(body, bg=self.card, padx=22, pady=22)
            card.grid(row=0, column=i, sticky="nsew", padx=(0, 7) if i == 0 else (7, 0))
            self.label(card, label, 12, self.blue, "bold").pack(anchor="w")
            self.label(card, heading, 21, weight="bold").pack(anchor="w", pady=(12, 8))
            self.label(card, caption, 14, self.muted, wraplength=335, justify="left").pack(anchor="w")
            if key == "health" and self.health_failed:
                self.label(card, "Unavailable until restart", 13, self.muted).pack(anchor="w", pady=18)
            else:
                row = tk.Frame(card, bg=self.card)
                row.pack(anchor="w", pady=20)
                self.button(row, action, lambda key=key: self.navigate(key), True).pack(side="left", padx=0)
                if key == "cases":
                    self.button(row, "Guide", self.quick_start)
        self.label(self.panel, "Save any changes before closing. Files you export stay on this computer.",
                   13, self.muted).pack(anchor="w", padx=24, pady=(0, 16))

    def draw(self):
        for child in self.panel.winfo_children():
            child.destroy()
        if self.light:
            self.page, self.card, self.soft, self.edge = "#edf2fa", "#ffffff", "#dfe9fc", "#cfdbef"
            self.fg, self.muted, self.green, self.blue = "#122441", "#516585", "#007760", "#225ace"
        else:
            self.page, self.card, self.soft, self.edge = "#0b0e14", "#151b26", "#232e42", "#303d54"
            self.fg, self.muted, self.green, self.blue = "#f1f5ff", "#a4b5ce", "#57e3bd", "#8cbaff"
        self.panel.configure(bg=self.page)
        top = tk.Frame(self.panel, bg=self.page)
        top.pack(fill="x", padx=22, pady=12)
        self.label(top, "", image=self.logo).pack(side="left")
        self.label(top, "CyberSnipe", 20, weight="bold").pack(side="left", padx=(8, 12))
        self.label(top, "BETA", 11, self.blue, "bold").pack(side="left")
        self.button(top, "Dark mode" if self.light else "Light mode", self.switch)
        if self.view == "home":
            self.button(top, "Licenses", self.notices)
            self.home()
            return
        self.button(top, "Home", lambda: self.navigate("home"))
        if self.view == "cases":
            self.button(top, "Guide", self.quick_start)
            self.cases.draw(top)
            return
        self.button(top, "Setup guide", self.guide)
        self.button(top, "Run check", self.refresh, True)
        self.button(top, "Export JSON", self.save)
        hero = tk.Canvas(self.panel, height=144, bg="#101935", highlightthickness=0)
        hero.pack(fill="x")
        hero.create_image(0, 0, anchor="nw", image=self.scene)
        for y, text, size, color in [
            (29, "TEMPORARY SESSION   /   HEALTH", 11, "#99bfff"),
            (68, "Session check passed", 29, "#f3f7ff"),
            (109, "This check covers the temporary session only.", 14, "#c9d8ef"),
        ]:
            hero.create_text(27, y, text=text, fill=color, anchor="w", font=(self.family, -size, "bold" if y!=109 else "normal"))
        self.metrics()
        footer = tk.Frame(self.panel, bg=self.page)
        footer.pack(side="bottom", fill="x", padx=22, pady=10)
        self.button(footer, "Licenses", self.notices)
        self.button(footer, "Maintenance page", self.browser)
        self.note = self.label(footer, "Close to discard this session. Saved reports remain.", 12, self.muted)
        self.note.pack(side="left")
        from workspace_care import __version__
        self.label(footer, "v" + __version__, 12, self.muted).pack(side="right")
        body = tk.Frame(self.panel, bg=self.page)
        body.pack(fill="both", expand=True, padx=24)
        self.settings(body)
        self.history(body)

    def metrics(self):
        import sqlite3
        from statistics import median
        row = tk.Frame(self.panel, bg=self.page)
        row.pack(fill="x", padx=24, pady=18)
        data = [
            ("Checks retained", str(len(self.runs))),
            ("Median duration", f"{median(r['duration_ms'] for r in self.runs):.2f} ms"),
            ("Latest CPU time", f"{self.runs[0]['cpu_ms']:.2f} ms"),
            ("SQLite version", sqlite3.sqlite_version),
        ]
        for i, (name, value) in enumerate(data):
            row.columnconfigure(i, weight=1, uniform="metric")
            cell = tk.Frame(row, bg=self.card, padx=16, pady=13)
            cell.grid(row=0, column=i, sticky="ew", padx=(10 if i else 0, 0))
            self.label(cell, name, 13, self.muted).pack(anchor="w")
            self.label(cell, value, 20, weight="bold").pack(anchor="w", pady=(5, 0))

    def settings(self, body):
        card = tk.Frame(body, bg=self.card, padx=18, pady=14)
        card.pack(side="right", fill="y", padx=(14, 0))
        self.label(card, "Safeguards", 16, weight="bold").pack(anchor="w", pady=(0, 10))
        for key, name in (("dispatch", "Dispatch"), ("scheduled", "Schedule"), ("testing", "Active testing")):
            row = tk.Frame(card, bg=self.card)
            row.pack(fill="x", pady=3)
            self.label(row, name).pack(side="left")
            self.label(row, self.runs[0]["controls"][key], 13, self.green, "bold").pack(side="right", padx=(32,0))
        tk.Frame(card, height=1, bg=self.edge).pack(fill="x", pady=12)
        warnings = self.runs[0]["warnings"]
        self.label(card, f"{warnings} configuration notices", 13, self.blue, "bold").pack(anchor="w")
        self.label(card, "Saved cases and external workspaces\nare outside this check.", 12, self.muted,
                   justify="left").pack(anchor="w", pady=(5,0))

    def history(self, body):
        card = tk.Frame(body, bg=self.card, padx=18, pady=14)
        card.pack(fill="both", expand=True)
        self.label(card, "Recent checks", 16, weight="bold").pack(anchor="w")
        self.label(card, "Latest 100 in this session  ·  Local time", 12, self.muted).pack(anchor="w", pady=(3,9))
        rows = tk.Listbox(card, height=1, bg=self.card, borderwidth=0, highlightthickness=0,
                          selectbackground=self.soft, selectforeground=self.fg, activestyle="none",
                          fg=self.fg, font=(self.family, -14), exportselection=False)
        bar = tk.Scrollbar(card, command=rows.yview)
        rows.configure(yscrollcommand=bar.set)
        for run in self.runs:
            clock = datetime.fromisoformat(run["utc"]).astimezone().strftime("%H:%M:%S")
            rows.insert("end", f"  {clock}        Health check        Passed        {run['duration_ms']:.2f} ms")
        rows.itemconfigure(0, fg=self.green)
        if len(self.runs) > 4:
            bar.pack(side="right", fill="y")
        rows.pack(fill="both", expand=True)


def main():
    if not sys.flags.isolated or not sys.flags.no_site:
        raise RuntimeError("Use the desktop launcher")
    args = sys.argv[1:]
    if args[:1] == ["cases"]:
        from bounty_hunter.case_cli import main as case_main
        raise SystemExit(case_main(args[1:], prog="CyberSnipe cases"))
    if args in (["--help"], ["-h"]):
        print("CyberSnipe desktop beta\n"
              "  CyberSnipe                         Open the desktop\n"
              "  CyberSnipe cases sample            Try a local comparison\n"
              "  CyberSnipe cases --help            Compare files and recheck saved cases\n")
    packaged_parts = [str(path) for path in (ROOT / "vendor", ROOT / "src", ROOT)]
    existing_parts = [part for part in os.environ.get("PYTHONPATH", "").split(os.pathsep)
                      if part and part not in packaged_parts]
    os.environ["PYTHONPATH"] = os.pathsep.join(packaged_parts + existing_parts)
    if args not in ([], ["--gui"], ["--self-test"]):
        if not os.environ.get("BOUNTY_WORKSPACE"):
            os.environ["BOUNTY_WORKSPACE"] = os.getcwd()
        from bounty_hunter.cli import main as cli_main
        raise SystemExit(cli_main(args))
    _load_tk()
    if sys.platform == "win32":
        import ctypes
        ctypes.windll.user32.SetProcessDPIAware()
    workspace = ROOT / "demo"
    workspace.mkdir(mode=0o700)
    root = tk.Tk(className="CyberSnipe")
    app = Desktop(root, workspace)
    try:
        if args == ["--self-test"]:
            root.update()
            app.navigate("cases")
            app.cases.examples()
            app.cases.run_pending()
            book = app.cases.book
            book.review(app.cases.active, True, "Offline test only")
            if "retention_days" not in book.report(app.cases.active):
                raise RuntimeError("Case workflow failed")
            app.navigate("health")
            app.refresh()
            app.switch()
            root.update()
            out = workspace / "session.json"
            export(out, app.runs)
            if len(json.loads(out.read_bytes())["runs"]) != 2 or not app.light:
                raise RuntimeError("Desktop smoke check failed")
            root.destroy()
        else:
            root.mainloop()
    finally:
        app.cases.close()
        app.stop_server()


if __name__ == "__main__":
    main()
