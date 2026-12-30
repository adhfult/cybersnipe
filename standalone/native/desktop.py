"""A local-only desktop session for the standalone private beta."""

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys

tk = filedialog = font = messagebox = simpledialog = ttk = None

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
  ./CyberSnipe campaign --workspace ~/bounty-workspace --once
  ./CyberSnipe campaign-status --workspace ~/bounty-workspace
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
In the desktop app, open or create a workspace from onboarding or the Setup page. Setup -> Workspace can create or initialize a workspace and remember the choice on this computer.
Never put secrets in YAML. Credentials are environment variables named by config fields such as api_key_env. In the desktop Setup page, API keys you enter are stored only in the private workspace .env file (mode 0600); they are never written to YAML or displayed again. Direct CLI commands and systemd units also load the workspace .env file; variables already set in your environment take precedence.

3. PROVIDERS AND MODELS
Edit config/routing.yaml, or use Setup -> Providers & API keys and Roles & models in the desktop app. Under providers, each provider sets type, base_url, api_key_env, family and local. Under roles, assign a provider and model to each role, including escalation and second_opinion roles (second_opinion requires at least two provider families). API keys entered in Setup go only to the private .env file.
Add provider includes presets for OpenAI, OpenCode, OpenCode Go, RouterPlus and a custom OpenAI-compatible endpoint. Selecting a preset fills the provider name, type, base URL, family and API key env var; every field stays editable. API key env var fields suggest known variable names, and keys are stored only in the private workspace .env file, never in YAML.
Local llama.cpp (local_llama_server) is optional and needs no API key; no local server or local model is required. Cloud providers read the environment variable named by api_key_env. Preview composed prompts with:
  ./CyberSnipe prompt show

4. EXTERNAL CLIs AND HARNESSES
Edit config/harnesses.yaml. Harnesses include native (the default) and optional hermes, opencode, acp_t3 and generic_cli, configured with command and args. The mcp_server tools include browser_job. External binaries and accounts are operator-supplied and disabled by default; install and enable them explicitly.

5. SANDBOXES AND TOOLS
Edit config/sandboxes.yaml for sandbox profiles and toolchains. Use bwrap or container isolation for execution. Optional tools such as semgrep, ast-grep, gitleaks, foundry, slither, nuclei, ffuf, katana, httpx and ripgrep are operator-supplied; ./CyberSnipe doctor reports what is missing.

6. AUTONOMY AND SAFE DEFAULTS
The desktop Autonomy page has Start autonomous campaign, Stop campaign, and Run one cycle. Autonomous reconnaissance and research discover, qualify, research, fix and prepare reports, and show live activity, metrics and Findings. The campaign starts only after an explicit Start/confirmation or explicit enable; it is never enabled automatically on launch.
run is the orchestrator loop. tick is a one-shot queue, reconcile and notifications pass. sync and diff refresh and compare scopes. Optional schedules are available as systemd units in ops/systemd/ or legacy Hermes schedules.
CLI campaign commands:
  ./CyberSnipe campaign --workspace ~/bounty-workspace --once
  ./CyberSnipe campaign-status --workspace ~/bounty-workspace
  ./CyberSnipe doctor --workspace ~/bounty-workspace
Safe defaults in config/pipeline.yaml:
  dispatch_enabled: false
  cron_paused: true
  allow_active_testing_default: false
Autonomy is OFF until you explicitly change configuration or press Start and review the docs. No live targets or credentials are bundled. Public report submission is never autonomous: it requires independent review and explicit per-report owner approval. The Findings page shows report readiness, review verdicts, second opinions and draft status, and always marks owner approval as required.

7. BROWSER AND MAINTENANCE PAGE
The Maintenance page button starts only a local loopback maintenance dashboard (username maintenance, with the password you choose) for health checks and reports. It is not browser automation.
Browser automation uses the config/sandboxes.yaml profile browser_lp with browser_engine: lightpanda and the config/harnesses.yaml tool browser_job. Install Lightpanda (~/.local/bin/lightpanda or on PATH) or Chromium for visual/parser fallback. Browser runs are scope-enforced and fail closed; browser binaries are external and not bundled.

8. DOCUMENTATION
See docs/STANDALONE.md, docs/SETUP.md and README.md.
"""


def _load_tk():
    global tk, filedialog, font, messagebox, simpledialog, ttk
    if tk is None:
        import tkinter as tk_module
        from tkinter import filedialog as filedialog_module, font as font_module
        from tkinter import messagebox as messagebox_module, simpledialog as simpledialog_module
        from tkinter import ttk as ttk_module

        tk = tk_module
        filedialog = filedialog_module
        font = font_module
        messagebox = messagebox_module
        simpledialog = simpledialog_module
        ttk = ttk_module
    return tk


_FALLBACK_PROVIDER_PRESETS = (
    {
        "id": "openai", "label": "OpenAI", "name": "openai", "type": "openai_compat",
        "base_url": "https://api.openai.com/v1", "family": "openai",
        "api_key_env": "OPENAI_API_KEY", "local": False,
        "description": "OpenAI API at api.openai.com.",
    },
    {
        "id": "opencode", "label": "OpenCode", "name": "opencode", "type": "openai_compat",
        "base_url": "https://opencode.ai/zen/v1", "family": "opencode",
        "api_key_env": "OPENCODE_API_KEY", "local": False,
        "description": "OpenCode Zen API; use OpenCode Go for the /zen/go/v1 endpoint.",
    },
    {
        "id": "opencode_go", "label": "OpenCode Go", "name": "opencode_go", "type": "openai_compat",
        "base_url": "https://opencode.ai/zen/go/v1", "family": "opencode",
        "api_key_env": "OPENCODE_API_KEY", "local": False,
        "description": "OpenCode Go API; the x-opencode-session header is added automatically.",
    },
    {
        "id": "routerplus", "label": "RouterPlus", "name": "routerplus", "type": "openai_compat",
        "base_url": "https://api.routerplus.com/v1", "family": "routerplus",
        "api_key_env": "ROUTERPLUS_API_KEY", "local": False,
        "description": "Personal RouterPlus OpenAI-compatible gateway.",
    },
    {
        "id": "openai_compat", "label": "OpenAI-compatible (custom endpoint)", "name": "custom_openai",
        "type": "openai_compat", "base_url": "", "family": "custom",
        "api_key_env": "OPENAI_COMPAT_API_KEY", "local": False,
        "description": "Any OpenAI-compatible /v1 endpoint; set Base URL, name and key env var.",
    },
)

_FALLBACK_API_KEY_ENVS = (
    "OPENAI_API_KEY", "OPENCODE_API_KEY", "ROUTERPLUS_API_KEY", "OPENAI_COMPAT_API_KEY",
    "OPENROUTER_API_KEY", "DEEPSEEK_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_API_KEY",
)

_PROVIDER_TYPES = ("openai_compat", "anthropic", "gemini", "litellm")


def _provider_presets(workspace_ui=None):
    getter = getattr(workspace_ui, "provider_presets", None)
    presets = []
    if callable(getter):
        try:
            raw = getter()
        except Exception:
            raw = []
        if isinstance(raw, (list, tuple)):
            for item in raw:
                if isinstance(item, dict) and item.get("label"):
                    presets.append(dict(item))
    if presets:
        return presets
    return [dict(item) for item in _FALLBACK_PROVIDER_PRESETS]


def _known_api_key_envs(workspace_ui=None, providers=()):
    names = []

    def add(value):
        text = str(value or "").strip()
        if text and text not in names:
            names.append(text)

    getter = getattr(workspace_ui, "known_api_key_envs", None)
    known = []
    if callable(getter):
        try:
            raw = getter()
        except Exception:
            raw = []
        if isinstance(raw, (list, tuple)):
            known = list(raw)
    if not known:
        known = list(_FALLBACK_API_KEY_ENVS)
    for item in known:
        add(item)
    for provider in providers or ():
        if isinstance(provider, dict):
            add(provider.get("api_key_env"))
    return names


def _version():
    try:
        from workspace_care import __version__
        return str(__version__)
    except Exception:
        return "beta"


def _error_text(error, fallback="unexpected error", limit=300):
    if isinstance(error, BaseException):
        text = str(error).strip() or error.__class__.__name__
    else:
        text = str(error or "").strip()
    text = " ".join(text.replace("\r", " ").replace("\n", " ").split())
    if not text:
        text = fallback
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _normalize_workspace(path):
    return Path(os.path.abspath(str(Path(path).expanduser())))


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
    def __init__(self, root, workspace, mode=None):
        _load_tk()
        from case_view import Cases
        self.root = root
        if workspace is None:
            try:
                import workspace_ui
                workspace = workspace_ui.load_workspace_preference() or workspace_ui.default_workspace()
            except Exception:
                workspace = Path.home() / "bounty-workspace"
        try:
            self.workspace = _normalize_workspace(workspace)
        except Exception:
            self.workspace = Path.home() / "bounty-workspace"
        if mode is None:
            try:
                demo_path = (ROOT / "demo").resolve()
                mode = "demo" if self.workspace.resolve() == demo_path else "live"
            except OSError:
                mode = "demo" if self.workspace == ROOT / "demo" else "live"
        self.mode = mode
        self.runs = []
        self.server = None
        self.health_failed = False
        self.view = "home"
        self.light = False
        self.family = font.nametofont("TkDefaultFont").actual("family")
        try:
            self.mono = font.nametofont("TkFixedFont").actual("family")
        except Exception:
            self.mono = self.family
        root.title("CyberSnipe  ·  Autonomous bug-bounty workspace")
        root.geometry("1120x760")
        root.minsize(960, 640)
        self.icon = self._image("icon.png")
        try:
            self.logo = self.icon.subsample(2)
        except Exception:
            self.logo = self.icon
        self.scene = self._image("scene.png")
        try:
            root.iconphoto(True, self.icon)
        except Exception:
            pass
        self.panel = tk.Frame(root)
        self.panel.pack(fill="both", expand=True)
        root.bind("<F5>", lambda _: self.refresh())
        root.bind("<Control-r>", lambda _: self.refresh())
        self.cases = Cases(self)
        self.page_name = "autonomy"
        self.status = {}
        self.selected_finding = None
        self.campaign_thread = None
        self.stop_event = None
        self._stop_requested = False
        self._campaign_workspace = None
        self._cycle_thread = None
        self._cycle_workspace = None
        self._worker_error = None
        self._cycle_error = None
        self._auto_refresh_id = None
        self.destroyed = False
        self._note_text = ""
        self._onboarding_error = ""
        self._last_status_sig = None
        self._setup_provider_widgets = {}
        self._setup_role_widgets = {}
        self._setup_rule_widgets = {}
        self._setup_lane_vars = {}
        self._setup_platform_vars = {}
        self.note = None
        if self.mode == "live":
            self.cases.visible = False
        root.protocol("WM_DELETE_WINDOW", self.close)
        root.bind("<Destroy>", self._on_destroy, add="+")
        if self.mode == "demo":
            self.refresh()
        else:
            self._fetch_status()
            self.draw()
            self._schedule_refresh()

    def _image(self, name):
        try:
            return tk.PhotoImage(file=str(ROOT / name))
        except Exception:
            try:
                return tk.PhotoImage(width=4, height=4)
            except Exception:
                return None

    # ------------------------------------------------------------------
    # Lifecycle and shared chrome
    # ------------------------------------------------------------------

    def _on_destroy(self, event=None):
        if event is not None and getattr(event, "widget", None) is not self.root:
            return
        self.destroyed = True
        if self._auto_refresh_id is not None:
            try:
                self.root.after_cancel(self._auto_refresh_id)
            except Exception:
                pass
            self._auto_refresh_id = None

    def close(self):
        if (self.cases.unsaved or self.cases.project_dirty) and not messagebox.askyesno(
                "Discard changes?", "Closing will discard unsaved cases or comparison history. Close anyway?", default="no"):
            return
        self._on_destroy()
        if self.campaign_thread is not None and self.campaign_thread.is_alive():
            if self.stop_event is not None:
                self.stop_event.set()
            try:
                import workspace_ui
                workspace_ui.request_campaign_stop(
                    getattr(self, "_campaign_workspace", None) or self.workspace)
            except Exception:
                pass
            self.campaign_thread.join(timeout=1.5)
        try:
            self.root.destroy()
        except Exception:
            pass

    def _apply_theme(self):
        if self.light:
            self.page, self.card, self.soft, self.edge = "#edf2fa", "#ffffff", "#dfe9fc", "#cfdbef"
            self.fg, self.muted, self.green, self.blue = "#122441", "#516585", "#007760", "#225ace"
            self.amber, self.red, self.chip = "#945200", "#b3261e", "#eef4ff"
        else:
            self.page, self.card, self.soft, self.edge = "#0b0e14", "#151b26", "#232e42", "#303d54"
            self.fg, self.muted, self.green, self.blue = "#f1f5ff", "#a4b5ce", "#57e3bd", "#8cbaff"
            self.amber, self.red, self.chip = "#ffbf77", "#ff8b8b", "#1b2638"

    def _set_note(self, text):
        self._note_text = text
        note = getattr(self, "note", None)
        if note is not None:
            try:
                if note.winfo_exists():
                    note.configure(text=text)
            except Exception:
                pass

    def stop_server(self):
        if self.server:
            self.server.shutdown()
            self.server.server_close()
            self.server = None

    def refresh(self):
        if getattr(self, "mode", "demo") == "live":
            self._sync_threads()
            self._fetch_status()
            self.draw()
            return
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
        self._set_note("Report saved on this computer.")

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
        self._set_note(address + "    Username  maintenance")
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

    def button(self, parent, title, action, primary=False, *, side="right", padx=(8, 0),
               fill=None, enabled=True):
        if not enabled:
            btn = tk.Label(parent, text=title, font=(self.family, -13, "bold"), fg=self.muted,
                           bg=self.soft, padx=15, pady=8)
            if side is not None:
                btn.pack(side=side, padx=padx, fill=fill)
            return btn
        base = "#3874e9" if primary else self.soft
        hover = "#295fcc" if primary else self.edge
        btn = tk.Label(parent, text=title, font=(self.family, -13, "bold"), fg="white" if primary else self.fg,
                       bg=base, padx=12, pady=8, cursor="hand2", takefocus=True, highlightthickness=2,
                       highlightcolor=self.blue, highlightbackground=parent.cget("background"))
        btn.bind("<Enter>", lambda _: btn.configure(bg=hover))
        btn.bind("<Leave>", lambda _: btn.configure(bg=base))
        for event in ("<Button-1>", "<Return>", "<space>"):
            btn.bind(event, lambda _: action())
        if side is not None:
            btn.pack(side=side, padx=padx, fill=fill)
        return btn

    # ------------------------------------------------------------------
    # Demo / offline session mode (kept for packaged smoke compatibility)
    # ------------------------------------------------------------------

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
        if self.mode == "demo":
            self._draw_demo()
            return
        self._draw_live()

    def _draw_demo(self):
        for child in self.panel.winfo_children():
            child.destroy()
        self._apply_theme()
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
            hero.create_text(27, y, text=text, fill=color, anchor="w", font=(self.family, -size, "bold" if y != 109 else "normal"))
        self.metrics()
        footer = tk.Frame(self.panel, bg=self.page)
        footer.pack(side="bottom", fill="x", padx=22, pady=10)
        self.button(footer, "Licenses", self.notices)
        self.button(footer, "Maintenance page", self.browser)
        self.note = self.label(footer, "Close to discard this session. Saved reports remain.", 12, self.muted)
        self.note.pack(side="left")
        self.label(footer, "v" + _version(), 12, self.muted).pack(side="right")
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
            self.label(row, self.runs[0]["controls"][key], 13, self.green, "bold").pack(side="right", padx=(32, 0))
        tk.Frame(card, height=1, bg=self.edge).pack(fill="x", pady=12)
        warnings = self.runs[0]["warnings"]
        self.label(card, f"{warnings} configuration notices", 13, self.blue, "bold").pack(anchor="w")
        self.label(card, "Saved cases and external workspaces\nare outside this check.", 12, self.muted,
                   justify="left").pack(anchor="w", pady=(5, 0))

    def history(self, body):
        card = tk.Frame(body, bg=self.card, padx=18, pady=14)
        card.pack(fill="both", expand=True)
        self.label(card, "Recent checks", 16, weight="bold").pack(anchor="w")
        self.label(card, "Latest 100 in this session  ·  Local time", 12, self.muted).pack(anchor="w", pady=(3, 9))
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

    # ------------------------------------------------------------------
    # Live workspace UI
    # ------------------------------------------------------------------

    def _fetch_status(self):
        try:
            import workspace_ui
            status = workspace_ui.workspace_status(self.workspace)
        except Exception as error:
            status = {"workspace": str(self.workspace), "ready": False,
                      "error": "workspace status unavailable: " + _error_text(error, "unknown error")}
        if not isinstance(status, dict):
            status = {"workspace": str(self.workspace), "ready": False,
                      "error": "workspace status unavailable: no status returned"}
        else:
            status = dict(status)
            status.setdefault("workspace", str(self.workspace))
        self.status = status
        return status

    def _status_signature(self):
        status = self.status if isinstance(self.status, dict) else {}
        campaign = status.get("campaign") if isinstance(status.get("campaign"), dict) else {}
        config = status.get("config") if isinstance(status.get("config"), dict) else {}
        controls = status.get("controls") if isinstance(status.get("controls"), dict) else {}
        stable = {
            "workspace": status.get("workspace"),
            "initialized": status.get("initialized"),
            "ready": status.get("ready"),
            "error": status.get("error"),
            "fallback": status.get("fallback"),
            "healthy": status.get("healthy"),
            "config": {"failures": config.get("failures"), "warnings": config.get("warnings")},
            "controls": controls,
            "dispatch_gate": status.get("dispatch_gate"),
            "dispatch_marker": status.get("dispatch_marker"),
            "providers": [
                (p.get("name"), p.get("configured"), p.get("local"), p.get("api_key_env"))
                for p in (status.get("providers") if isinstance(status.get("providers"), list) else [])
                if isinstance(p, dict)
            ],
            "roles": status.get("roles"),
            "missing_env": status.get("missing_env"),
            "tasks_by_status": status.get("tasks_by_status"),
            "tasks_total": status.get("tasks_total"),
            "cases_total": status.get("cases_total"),
            "leads_total": status.get("leads_total"),
            "programs_total": status.get("programs_total"),
            "programs_cash_paying": status.get("programs_cash_paying"),
            "daily_spend_usd": status.get("daily_spend_usd"),
            "database_state": (status.get("database") or {}).get("state")
            if isinstance(status.get("database"), dict) else status.get("database"),
            "recent_tasks": status.get("recent_tasks"),
            "findings": status.get("findings"),
            "campaign": {
                "running": campaign.get("running"),
                "cycle": campaign.get("cycle"),
                "stop_requested": campaign.get("stop_requested"),
            },
            "log_tail": status.get("log_tail"),
        }
        try:
            return json.dumps(stable, sort_keys=True, default=str)
        except Exception:
            return None

    def _initialized(self):
        try:
            import workspace_ui
            return bool(workspace_ui.workspace_initialized(self.workspace))
        except Exception:
            status = getattr(self, "status", None)
            return bool(isinstance(status, dict) and status.get("initialized"))

    def _sync_threads(self):
        if self.campaign_thread is not None and not self.campaign_thread.is_alive():
            workspace = getattr(self, "_campaign_workspace", None) or self.workspace
            self.campaign_thread = None
            self.stop_event = None
            self._stop_requested = False
            self._campaign_workspace = None
            try:
                import workspace_ui
                workspace_ui.save_rules(workspace, dispatch_enabled=False)
            except Exception:
                pass
            if self._worker_error:
                self._set_note(self._worker_error)
                self._worker_error = None
        if self._cycle_thread is not None and not self._cycle_thread.is_alive():
            self._cycle_thread = None
            self._cycle_workspace = None
            if self._cycle_error:
                self._set_note(self._cycle_error)
                self._cycle_error = None

    def _schedule_refresh(self):
        if self.mode != "live" or self.destroyed or self._auto_refresh_id is not None:
            return
        try:
            self._auto_refresh_id = self.root.after(1500, self._auto_refresh)
        except Exception:
            self._auto_refresh_id = None

    def _modal_open(self):
        try:
            return self.root.grab_current() is not None
        except Exception:
            return False

    def _auto_refresh(self):
        self._auto_refresh_id = None
        if self.destroyed or self.mode != "live":
            return
        try:
            if not self.root.winfo_exists():
                return
        except Exception:
            return
        try:
            self._sync_threads()
            self._fetch_status()
            signature = self._status_signature()
            if self.page_name in ("autonomy", "findings", "health") and not self._modal_open():
                if signature != self._last_status_sig:
                    self.draw()
            elif self.page_name == "setup":
                pass
            elif self.page_name == "cases":
                pass
        except Exception:
            pass
        finally:
            self._schedule_refresh()

    def _draw_live(self):
        for child in self.panel.winfo_children():
            child.destroy()
        self.note = None
        self._apply_theme()
        self.panel.configure(bg=self.page)
        if not self._initialized():
            self._draw_onboarding()
            try:
                self._last_status_sig = self._status_signature()
            except Exception:
                pass
            return
        top = tk.Frame(self.panel, bg=self.page)
        top.pack(fill="x", padx=22, pady=(12, 4))
        self.label(top, "", image=self.logo).pack(side="left")
        self.label(top, "CyberSnipe", 20, weight="bold").pack(side="left", padx=(8, 10))
        workspace_name = self.workspace.name or str(self.workspace)
        if len(workspace_name) > 28:
            workspace_name = workspace_name[:27] + "…"
        self.label(top, workspace_name, 13, self.blue, "bold").pack(side="left")
        workspace_path = str(self.workspace)
        if len(workspace_path) > 46:
            workspace_path = "…" + workspace_path[-45:]
        self.label(top, "  ·  " + workspace_path, 11, self.muted).pack(side="left")
        self.button(top, "Setup guide", self.guide)
        self.button(top, "Refresh", self.refresh)
        self.button(top, "Dark mode" if self.light else "Light mode", self.switch)
        nav = tk.Frame(self.panel, bg=self.page)
        nav.pack(fill="x", padx=22, pady=(2, 8))
        for key, title in (("autonomy", "Autonomy"), ("findings", "Findings"), ("setup", "Setup"),
                           ("health", "Health"), ("cases", "Cases")):
            self._nav_item(nav, key, title)
        if self.page_name == "cases":
            self.cases.visible = True
            self.cases.draw(top)
            return
        self.cases.visible = False
        self._live_footer()
        if self.page_name == "findings":
            self._page_findings(self.status)
        elif self.page_name == "setup":
            self._page_setup(self.status)
        elif self.page_name == "health":
            self._page_health(self.status)
        else:
            self.page_name = "autonomy"
            self._page_autonomy(self.status)
        try:
            self._last_status_sig = self._status_signature()
        except Exception:
            self._last_status_sig = None

    def _nav_item(self, parent, key, title):
        active = self.page_name == key
        bg = self.blue if active else self.card
        fg = "white" if active else self.fg
        item = tk.Label(parent, text=title, font=(self.family, -13, "bold"), fg=fg, bg=bg,
                        padx=16, pady=7, cursor="hand2")
        item.pack(side="left", padx=(0, 6))
        item.bind("<Button-1>", lambda _: self._show_page(key))
        item.bind("<Return>", lambda _: self._show_page(key))
        return item

    def _show_page(self, name):
        self.page_name = name
        self.cases.visible = name == "cases"
        if name in ("autonomy", "findings", "health"):
            self._sync_threads()
            self._fetch_status()
        self.draw()

    def _live_footer(self):
        footer = tk.Frame(self.panel, bg=self.page)
        footer.pack(side="bottom", fill="x", padx=22, pady=(6, 10))
        self.button(footer, "Licenses", self.notices)
        self.button(footer, "Maintenance page", self.browser)
        self.note = self.label(footer, self._note_text or "Public submission always requires your approval.", 12, self.muted)
        self.note.pack(side="left")
        self.label(footer, "v" + _version(), 12, self.muted).pack(side="right")

    def _draw_onboarding(self):
        top = tk.Frame(self.panel, bg=self.page)
        top.pack(fill="x", padx=22, pady=12)
        self.label(top, "", image=self.logo).pack(side="left")
        self.label(top, "CyberSnipe", 20, weight="bold").pack(side="left", padx=(8, 12))
        self.label(top, "PRIVATE BETA", 11, self.blue, "bold").pack(side="left")
        self.button(top, "Setup guide", self.guide)
        self.button(top, "Dark mode" if self.light else "Light mode", self.switch)
        body = tk.Frame(self.panel, bg=self.page)
        body.pack(fill="both", expand=True, padx=40, pady=30)
        card = tk.Frame(body, bg=self.card, padx=30, pady=26)
        card.pack(fill="x")
        self.label(card, "Open or create a workspace", 26, weight="bold").pack(anchor="w")
        self.label(card, "CyberSnipe keeps configuration and evidence in a local workspace you choose.",
                   13, self.muted).pack(anchor="w", pady=(6, 14))
        self.label(card, "Workspace", 12, self.muted, "bold").pack(anchor="w")
        self.label(card, str(self.workspace), 14, self.fg).pack(anchor="w", pady=(2, 6))
        self.label(card,
                   "Creating a workspace copies safe example configs, .env.example and prompts/ "
                   "without overwriting existing files. API keys are stored only in the private .env file.",
                   12, self.muted, justify="left", wraplength=880).pack(anchor="w", pady=(0, 14))
        if self._onboarding_error:
            self.label(card, self._onboarding_error, 12, self.red, justify="left", wraplength=880).pack(anchor="w", pady=(0, 10))
        buttons = tk.Frame(card, bg=self.card)
        buttons.pack(fill="x")
        self.button(buttons, "Create workspace", self._initialize_current, True, side="left", padx=(0, 8))
        self.button(buttons, "Choose folder", self._choose_folder, side="left", padx=(0, 8))
        self.button(buttons, "Setup guide", self.guide, side="left", padx=(0, 8))
        self.label(card,
                   "Safe defaults stay off until you explicitly configure and start a campaign. "
                   "Public submission is never autonomous.",
                   12, self.muted, justify="left", wraplength=880).pack(anchor="w", pady=(16, 0))

    # ------------------------------------------------------------------
    # Workspace switching and campaign control
    # ------------------------------------------------------------------

    def _set_workspace(self, path, *, save_preference=True):
        campaign = getattr(self, "campaign_thread", None)
        if campaign is not None and campaign.is_alive():
            messagebox.showerror("Campaign running",
                                 "Stop the running campaign before changing workspaces.",
                                 parent=self.root)
            return
        cycle = getattr(self, "_cycle_thread", None)
        if cycle is not None and cycle.is_alive():
            messagebox.showerror("Cycle running",
                                 "Wait for the current cycle to finish before changing workspaces.",
                                 parent=self.root)
            return
        try:
            target = _normalize_workspace(path)
        except Exception as error:
            messagebox.showerror("Unable to use workspace",
                                 _error_text(error, "The workspace path is not valid."),
                                 parent=self.root)
            return
        if target != self.workspace:
            try:
                book = self.cases.__dict__.get("book")
                if book is not None:
                    book.db.close()
            except Exception:
                pass
            previous_page = getattr(self, "page_name", "autonomy")
            self.workspace = target
            from case_view import Cases
            self.cases = Cases(self)
            self.cases.visible = False
            self.page_name = "setup" if previous_page == "setup" else "autonomy"
            self.selected_finding = None
            self.status = {}
            self._last_status_sig = None
        if save_preference:
            try:
                import workspace_ui
                workspace_ui.save_workspace_preference(self.workspace)
            except Exception as error:
                messagebox.showerror("Unable to save workspace preference",
                                     _error_text(error, "Workspace preference could not be saved."),
                                     parent=self.root)
        self._onboarding_error = ""
        self._fetch_status()
        self.draw()

    def _choose_folder(self):
        start = self.workspace.parent if self.workspace.parent.is_dir() else Path.home()
        try:
            chosen = filedialog.askdirectory(title="Choose a workspace folder", initialdir=str(start))
        except Exception as error:
            messagebox.showerror("Unable to choose folder",
                                 _error_text(error, "The folder chooser could not be opened."),
                                 parent=self.root)
            return
        if not chosen:
            return
        try:
            target = Path(chosen).expanduser()
        except Exception as error:
            messagebox.showerror("Choose a folder",
                                 _error_text(error, "Select an existing folder for the workspace."),
                                 parent=self.root)
            return
        if not target.is_dir():
            messagebox.showerror("Choose a folder", "Select an existing folder for the workspace.", parent=self.root)
            return
        self._set_workspace(target, save_preference=True)

    def _initialize_current(self):
        try:
            import workspace_ui
            payload = workspace_ui.initialize_workspace(self.workspace)
        except Exception as error:
            message = "Workspace setup failed: " + _error_text(error, "unknown error")
            self._onboarding_error = message
            messagebox.showerror("Unable to create workspace", message, parent=self.root)
            self.draw()
            return
        if not isinstance(payload, dict) or payload.get("ok") is not True:
            error = payload.get("error") if isinstance(payload, dict) else None
            self._onboarding_error = _error_text(error, "Workspace setup failed.")
            messagebox.showerror("Unable to create workspace", self._onboarding_error, parent=self.root)
            self.draw()
            return
        self._onboarding_error = ""
        try:
            import workspace_ui
            workspace_ui.save_workspace_preference(self.workspace)
        except Exception as error:
            messagebox.showerror("Unable to save workspace preference",
                                 _error_text(error, "Workspace preference could not be saved."),
                                 parent=self.root)
        self._set_note("Workspace ready. Configure providers and API keys in Setup, then start from Autonomy.")
        self._fetch_status()
        self.page_name = "setup"
        self.draw()

    def _campaign_running(self):
        if self.campaign_thread is not None and self.campaign_thread.is_alive():
            return True
        campaign = self.status.get("campaign") if isinstance(self.status, dict) else None
        return bool(isinstance(campaign, dict) and campaign.get("running"))

    def _confirm_start_campaign(self):
        if not messagebox.askyesno(
                "Start autonomous campaign",
                "Start autonomous reconnaissance and research?\n\n"
                "• The campaign may call the model providers you configured (local or cloud) and use "
                "the API keys stored in this workspace's private .env.\n"
                "• Scope checks fail closed: missing, stale, paused or non-paying scope stops work.\n"
                "• Safe defaults stay in place: dispatch is enabled only by this explicit Start action, "
                "and active testing stays off unless you enable it in Setup.\n"
                "• Public report submission is never autonomous. Findings and drafts always require "
                "your explicit owner approval before anything is submitted.",
                parent=self.root, default="no"):
            return
        self._start_campaign()

    def _start_campaign(self):
        import threading
        if self._campaign_running():
            return
        try:
            import workspace_ui
            # Writes pipeline.dispatch_enabled=true, calls campaign.set_dispatch(ws, True)
            # when available, and keeps state/scout_dispatch.enabled consistent.
            workspace_ui.save_rules(self.workspace, dispatch_enabled=True)
        except Exception as error:
            messagebox.showerror("Unable to start campaign",
                                 _error_text(error, "The campaign could not be started."),
                                 parent=self.root)
            return
        try:
            import workspace_ui
            workspace_ui.clear_campaign_stop(self.workspace)
        except Exception:
            pass
        stop_event = threading.Event()
        self.stop_event = stop_event
        self._stop_requested = False
        self._campaign_workspace = self.workspace
        self._worker_error = None
        thread = threading.Thread(target=self._campaign_worker, args=(stop_event, self.workspace),
                                  daemon=True, name="cybersnipe-campaign")
        self.campaign_thread = thread
        thread.start()
        self._set_note("Autonomous campaign started. Public submission still requires your approval.")
        self._fetch_status()
        self.draw()

    def _campaign_worker(self, stop_event, workspace=None):
        try:
            from bounty_hunter import campaign
            campaign.run_campaign(workspace or self.workspace, stop_event=stop_event)
        except Exception as error:
            self._worker_error = ("Campaign stopped with an error: "
                                  + _error_text(error, "unknown error") + ". Check Setup diagnostics.")

    def _stop_campaign(self):
        self._stop_requested = True
        if self.stop_event is not None:
            self.stop_event.set()
        workspace = getattr(self, "_campaign_workspace", None) or self.workspace
        try:
            import workspace_ui
            workspace_ui.request_campaign_stop(workspace)
        except Exception:
            pass
        try:
            import workspace_ui
            workspace_ui.save_rules(workspace, dispatch_enabled=False)
        except Exception:
            try:
                from bounty_hunter import campaign
                setter = getattr(campaign, "set_dispatch", None)
                if callable(setter):
                    setter(workspace, False)
            except Exception:
                pass
        self._set_note("Stop requested. The campaign stops after the current step.")
        self._fetch_status()
        self.draw()

    def _confirm_run_cycle(self):
        if not messagebox.askyesno(
                "Run one cycle",
                "Run one autonomous discovery/research cycle now?\n\n"
                "This may call your configured model providers and uses fail-closed scope checks. "
                "Public report submission is never autonomous and always requires owner approval.",
                parent=self.root, default="no"):
            return
        self._run_cycle()

    def _run_cycle(self):
        import threading
        if self._cycle_thread is not None and self._cycle_thread.is_alive():
            return
        try:
            import workspace_ui
            workspace_ui.clear_campaign_stop(self.workspace)
        except Exception:
            pass
        self._cycle_error = None
        self._cycle_workspace = self.workspace
        thread = threading.Thread(target=self._cycle_worker, args=(self.workspace,),
                                   daemon=True, name="cybersnipe-cycle")
        self._cycle_thread = thread
        thread.start()
        self._set_note("Running one campaign cycle in the background…")
        self.draw()

    def _cycle_worker(self, workspace=None):
        try:
            from bounty_hunter import campaign
            campaign.run_cycle(workspace or self.workspace)
        except Exception as error:
            self._cycle_error = ("Cycle stopped with an error: "
                                 + _error_text(error, "unknown error") + ". Check Setup diagnostics.")

    # ------------------------------------------------------------------
    # Autonomy page
    # ------------------------------------------------------------------

    def _card(self, parent, **kw):
        return tk.Frame(parent, bg=self.card, padx=18, pady=14, **kw)

    def _campaign_state(self, status, ready):
        import autonomy_view
        status = status if isinstance(status, dict) else {}
        if self._campaign_running() and not (
                isinstance(status.get("campaign"), dict) and status["campaign"].get("running")):
            status = dict(status)
            campaign = status.get("campaign") if isinstance(status.get("campaign"), dict) else {}
            status["campaign"] = {**campaign, "running": True}
        return autonomy_view.campaign_state(status, ready)

    def _page_autonomy(self, status):
        import autonomy_view
        status = status if isinstance(status, dict) else {}
        readiness = autonomy_view.readiness(status)
        ready = bool(readiness.get("ready"))
        running = self._campaign_running()
        cycling = self._cycle_thread is not None and self._cycle_thread.is_alive()

        banner = self._card(self.panel)
        banner.pack(fill="x", padx=22, pady=(0, 8))
        if ready:
            self.label(banner, "Ready to start autonomous reconnaissance", 14, self.green, "bold").pack(anchor="w")
            self.label(banner, "Providers, roles and configuration checks passed. Safe defaults remain off until you press Start.",
                       12, self.muted).pack(anchor="w", pady=(3, 0))
        else:
            self.label(banner, "Setup required before starting", 14, self.amber, "bold").pack(anchor="w")
            for line in readiness.get("blockers", []):
                self.label(banner, "• " + line, 12, self.fg, justify="left", wraplength=850).pack(anchor="w", pady=(2, 0))
            self.button(banner, "Open Setup", lambda: self._show_page("setup"), True)
        for line in readiness.get("notes", []):
            self.label(banner, line, 11, self.muted, justify="left", wraplength=850).pack(anchor="w", pady=(2, 0))

        hero = self._card(self.panel)
        hero.pack(fill="x", padx=22, pady=(0, 8))
        self.label(hero, "Autonomous reconnaissance", 24, weight="bold").pack(anchor="w")
        self.label(hero, "Discover → qualify → research → fix → report. Public submission always requires your approval.",
                   13, self.muted).pack(anchor="w", pady=(4, 10))
        buttons = tk.Frame(hero, bg=self.card)
        buttons.pack(fill="x")
        self.button(buttons, "Start autonomous campaign", self._confirm_start_campaign, True,
                    side="left", padx=(0, 8), enabled=ready and not running)
        self.button(buttons, "Stop campaign", self._stop_campaign, side="left", padx=(0, 8),
                    enabled=running)
        self.button(buttons, "Run one cycle" if not cycling else "Running cycle…",
                    self._confirm_run_cycle, side="left", padx=(0, 8),
                    enabled=ready and not running and not cycling)
        self.button(buttons, "Open Findings", lambda: self._show_page("findings"), side="left", padx=(0, 8))
        state = self._campaign_state(status, ready)
        state_color = self.green if state == "Running" else self.amber if state == "Blocked" else self.muted
        self.label(buttons, state, 13, state_color, "bold").pack(side="right")

        self._autonomy_metrics(status, ready)
        self._autonomy_activity(status)

    def _autonomy_metrics(self, status, ready):
        import autonomy_view
        status = status if isinstance(status, dict) else {}
        campaign = status.get("campaign") if isinstance(status.get("campaign"), dict) else {}
        counts = autonomy_view.task_counts(status)
        findings = status.get("findings") if isinstance(status.get("findings"), list) else []
        programs_total = status.get("programs_total", 0)
        cash_paying = status.get("programs_cash_paying", 0)
        cases_total = status.get("cases_total", 0)
        leads = status.get("leads_total")
        if leads is not None:
            cases_value = f"{cases_total} / {leads}"
        else:
            cases_value = str(cases_total)
        try:
            spend = float(status.get("daily_spend_usd", 0) or 0)
        except (TypeError, ValueError):
            spend = 0.0
        state = self._campaign_state(status, ready)
        state_color = self.green if state == "Running" else self.amber if state == "Blocked" else self.fg
        cards = [
            ("Campaign state", state, state_color, ""),
            ("Cycle", str(campaign.get("cycle", 0) or 0), self.fg, ""),
            ("Programs tracked", str(programs_total), self.fg, f"{cash_paying} cash-paying"),
            ("Cases / leads", cases_value, self.fg, ""),
            ("Tasks", f"{counts['queued']}q · {counts['running']}r · {counts['done']}d · {counts['blocked']}b",
             self.fg, f"{autonomy_view.tasks_total(status)} total"),
            ("Findings", str(len(findings)), self.fg, ""),
            ("Daily spend USD", f"${spend:.2f}", self.fg, ""),
        ]
        grid = tk.Frame(self.panel, bg=self.page)
        grid.pack(fill="x", padx=22, pady=(0, 8))
        for index, (name, value, color, detail) in enumerate(cards):
            row, col = divmod(index, 4)
            grid.columnconfigure(col, weight=1, uniform="metric")
            cell = tk.Frame(grid, bg=self.card, padx=14, pady=10)
            cell.grid(row=row, column=col, sticky="ew", padx=(0 if col == 0 else 8, 0), pady=(0 if row == 0 else 8, 0))
            self.label(cell, name, 11, self.muted, "bold").pack(anchor="w")
            self.label(cell, value, 15, color, "bold").pack(anchor="w", pady=(3, 0))
            if detail:
                self.label(cell, detail, 10, self.muted).pack(anchor="w")

    def _autonomy_activity(self, status):
        import autonomy_view
        status = status if isinstance(status, dict) else {}
        bottom = tk.Frame(self.panel, bg=self.page)
        bottom.pack(fill="both", expand=True, padx=22, pady=(0, 6))
        side = tk.Frame(bottom, bg=self.page)
        side.pack(side="right", fill="y", padx=(8, 0))
        log_card = self._card(bottom)
        log_card.pack(side="left", fill="both", expand=True)
        self.label(log_card, "Live activity", 15, weight="bold").pack(anchor="w")
        self.label(log_card, "Campaign log tail (read-only, auto-scroll)", 11, self.muted).pack(anchor="w", pady=(1, 6))
        log_wrap = tk.Frame(log_card, bg=self.card)
        log_wrap.pack(fill="both", expand=True)
        log = tk.Text(log_wrap, height=10, bg=self.soft, fg=self.fg, insertbackground=self.fg,
                      borderwidth=0, highlightthickness=0, wrap="word", font=(self.mono, -11),
                      padx=8, pady=6)
        bar = tk.Scrollbar(log_wrap, command=log.yview)
        log.configure(yscrollcommand=bar.set)
        bar.pack(side="right", fill="y")
        log.pack(fill="both", expand=True)
        tail = status.get("log_tail") if isinstance(status.get("log_tail"), list) else []
        lines = [str(line) for line in tail[-200:]]
        if not lines:
            lines = ["No activity yet. Start the autonomous campaign or run one cycle."]
        log.insert("1.0", "\n".join(lines))
        log.configure(state="disabled")
        log.see("end")

        tasks_card = self._card(side)
        tasks_card.pack(fill="x", pady=(0, 8))
        self.label(tasks_card, "Recent tasks", 15, weight="bold").pack(anchor="w", pady=(0, 6))
        tasks = status.get("recent_tasks") if isinstance(status.get("recent_tasks"), list) else []
        if not tasks:
            self.label(tasks_card, "No tasks yet.", 12, self.muted).pack(anchor="w")
        else:
            rows = []
            for task in tasks[:6]:
                item = autonomy_view.task_row(task)
                line = f"{item['role'][:16]:16}  {item['status'][:10]:10}  {item['case'][:18]:18}"
                if item["error"]:
                    line += f"  {item['error'][:48]}"
                rows.append(line)
            tasks_text = tk.Text(tasks_card, height=7, width=56, bg=self.soft, fg=self.fg,
                                 borderwidth=0, highlightthickness=0, wrap="none",
                                 font=(self.mono, -10), padx=6, pady=5)
            tasks_text.insert("1.0", "\n".join(rows))
            tasks_text.configure(state="disabled")
            tasks_text.pack(fill="x")
        findings_card = self._card(side)
        findings_card.pack(fill="both", expand=True)
        self.label(findings_card, "Latest findings", 15, weight="bold").pack(anchor="w", pady=(0, 6))
        findings = status.get("findings") if isinstance(status.get("findings"), list) else []
        if not findings:
            self.label(findings_card, "No findings yet. Start the campaign to populate this list.", 12, self.muted,
                       justify="left", wraplength=360).pack(anchor="w")
        else:
            for finding in findings[:5]:
                self.label(findings_card, autonomy_view.finding_title(finding), 12, self.fg,
                           justify="left", wraplength=360).pack(anchor="w", pady=(0, 3))
        self.button(findings_card, "Open Findings", lambda: self._show_page("findings"), side="top", padx=(0, 0))

    # ------------------------------------------------------------------
    # Findings page
    # ------------------------------------------------------------------

    def _page_findings(self, status):
        import autonomy_view
        status = status if isinstance(status, dict) else {}
        findings = [item for item in (status.get("findings") if isinstance(status.get("findings"), list) else [])
                    if isinstance(item, dict)]
        body = tk.Frame(self.panel, bg=self.page)
        body.pack(fill="both", expand=True, padx=22, pady=(0, 8))
        banner = self._card(body)
        banner.pack(fill="x", pady=(0, 8))
        banner_row = tk.Frame(banner, bg=self.card)
        banner_row.pack(fill="x")
        self.button(banner_row, "Refresh", self.refresh, side="right", padx=(8, 0))
        self.label(banner_row, "Owner approval required before any public submission — CyberSnipe never submits autonomously.",
                   12, self.amber, "bold", justify="left", wraplength=820).pack(side="left", fill="x", expand=True)
        if not findings:
            empty = self._card(body)
            empty.pack(fill="both", expand=True)
            self.label(empty, "No findings yet", 20, weight="bold").pack(anchor="w", pady=(20, 6))
            self.label(empty, "Start the autonomous campaign or run one cycle from Autonomy to discover, "
                       "qualify and research leads. New findings appear here with report and review status.",
                       13, self.muted, justify="left", wraplength=700).pack(anchor="w")
            self.button(empty, "Open Autonomy", lambda: self._show_page("autonomy"), True, side="left", padx=(0, 0))
            return
        columns = tk.Frame(body, bg=self.page)
        columns.pack(fill="both", expand=True)
        left = self._card(columns)
        left.pack(side="left", fill="y", padx=(0, 8))
        self.label(left, f"Findings  /  {len(findings)}", 14, self.muted, "bold").pack(anchor="w", pady=(0, 8))
        list_wrap = tk.Frame(left, bg=self.card)
        list_wrap.pack(fill="both", expand=True)
        listing = tk.Listbox(list_wrap, width=48, height=18, selectbackground=self.soft, selectforeground=self.blue,
                             exportselection=False, fg=self.fg, bg=self.card, activestyle="none",
                             font=(self.family, -12), borderwidth=0, highlightthickness=0)
        scroll = tk.Scrollbar(list_wrap, command=listing.yview)
        listing.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        listing.pack(fill="both", expand=True)
        selected_index = 0
        for index, finding in enumerate(findings):
            listing.insert("end", " " + autonomy_view.finding_title(finding))
            key = str(finding.get("finding_id") or finding.get("case_id") or index)
            if self.selected_finding is not None and str(self.selected_finding) == key:
                selected_index = index
        listing.selection_set(selected_index)
        listing.activate(selected_index)
        listing.see(selected_index)
        current = findings[selected_index]
        self.selected_finding = str(current.get("finding_id") or current.get("case_id") or selected_index)

        def choose(_event=None):
            picked = listing.curselection()
            if not picked:
                return
            item = findings[picked[0]]
            key = str(item.get("finding_id") or item.get("case_id") or picked[0])
            if key != self.selected_finding:
                self.selected_finding = key
                self.draw()

        listing.bind("<<ListboxSelect>>", choose)
        right = self._card(columns)
        right.pack(side="left", fill="both", expand=True)
        self.label(right, autonomy_view.safe_field(current.get("title") or "Untitled finding", 200),
                   19, weight="bold", justify="left", wraplength=480).pack(anchor="w")
        self.label(right, "Owner approval required before any public submission — CyberSnipe never submits autonomously.",
                   12, self.amber, "bold", justify="left", wraplength=480).pack(anchor="w", pady=(8, 10))
        fields = [
            ("Finding ID", current.get("finding_id")),
            ("Case ID", current.get("case_id")),
            ("Severity", current.get("severity")),
            ("Asset", current.get("asset")),
        ]
        for name, value in fields:
            row = tk.Frame(right, bg=self.card)
            row.pack(fill="x", pady=2)
            self.label(row, name, 11, self.muted, "bold").pack(side="left")
            self.label(row, autonomy_view.safe_field(value, 200) or "—", 12, self.fg).pack(side="left", padx=(10, 0))
        tk.Frame(right, height=1, bg=self.edge).pack(fill="x", pady=10)
        for name, value in autonomy_view.finding_chips(current):
            row = tk.Frame(right, bg=self.card)
            row.pack(fill="x", pady=3)
            self.label(row, name, 12, self.muted).pack(side="left")
            color = self.green if value in ("yes", "pass", "approved", "ready") else self.fg
            self.label(row, value, 12, color, "bold").pack(side="right")

    # ------------------------------------------------------------------
    # Setup page
    # ------------------------------------------------------------------

    def _scrollable_page(self):
        outer = tk.Frame(self.panel, bg=self.page)
        outer.pack(fill="both", expand=True, padx=22, pady=(0, 8))
        canvas = tk.Canvas(outer, bg=self.page, highlightthickness=0)
        scroll = tk.Scrollbar(outer, command=canvas.yview)
        canvas.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)
        inner = tk.Frame(canvas, bg=self.page)
        window = canvas.create_window((0, 0), window=inner, anchor="nw")

        def configure_inner(_event=None):
            canvas.configure(scrollregion=canvas.bbox("all"))

        def configure_canvas(event):
            canvas.itemconfigure(window, width=event.width)

        def wheel(event):
            if getattr(event, "num", None) == 4:
                canvas.yview_scroll(-3, "units")
            elif getattr(event, "num", None) == 5:
                canvas.yview_scroll(3, "units")
            else:
                delta = getattr(event, "delta", 0)
                canvas.yview_scroll(-1 if delta > 0 else 1, "units")

        inner.bind("<Configure>", configure_inner)
        canvas.bind("<Configure>", configure_canvas)
        inner.bind("<Enter>", lambda _: (canvas.bind_all("<MouseWheel>", wheel),
                                         canvas.bind_all("<Button-4>", wheel),
                                         canvas.bind_all("<Button-5>", wheel)))
        inner.bind("<Leave>", lambda _: (canvas.unbind_all("<MouseWheel>"),
                                         canvas.unbind_all("<Button-4>"),
                                         canvas.unbind_all("<Button-5>")))
        return inner

    def _field_label(self, parent, text):
        return self.label(parent, text, 11, self.muted, "bold")

    def _entry(self, parent, value="", width=24, show=None):
        entry = tk.Entry(parent, width=width, bg=self.soft, fg=self.fg, insertbackground=self.fg,
                         relief="flat", highlightthickness=1, highlightbackground=self.edge,
                         highlightcolor=self.blue, font=(self.family, -12))
        if value:
            entry.insert(0, str(value))
        if show:
            entry.configure(show=show)
        return entry

    def _checkbox(self, parent, text, variable, wraplength=760):
        return tk.Checkbutton(parent, text=text, variable=variable, bg=parent.cget("background"), fg=self.fg,
                              activebackground=parent.cget("background"), activeforeground=self.fg,
                              selectcolor=self.card, highlightthickness=0, font=(self.family, -12),
                              anchor="w", justify="left", wraplength=wraplength)

    def _page_setup(self, status):
        try:
            import workspace_ui
        except Exception as error:
            workspace_ui = None
            import_error = _error_text(error, "workspace configuration helper unavailable")
        else:
            import_error = None
        inner = self._scrollable_page()
        if workspace_ui is None:
            editor = {"providers": [], "roles": {}, "diagnostics": [], "failures": 1, "warnings": 0,
                      "missing_env": [],
                      "error": "Unable to read workspace configuration: " + import_error}
        else:
            try:
                editor = workspace_ui.build_provider_editor_state(self.workspace)
                if not isinstance(editor, dict):
                    editor = {"providers": [], "roles": {}, "diagnostics": [], "failures": 1, "warnings": 0,
                              "missing_env": [], "error": "Unable to read workspace configuration"}
            except Exception as error:
                editor = {"providers": [], "roles": {}, "diagnostics": [], "failures": 1, "warnings": 0,
                          "missing_env": [],
                          "error": "Unable to read workspace configuration: "
                                   + _error_text(error, "unknown error")}
        providers = editor.get("providers") if isinstance(editor.get("providers"), list) else []
        roles = editor.get("roles") if isinstance(editor.get("roles"), dict) else {}
        provider_names = []
        for item in providers:
            if isinstance(item, dict) and item.get("name"):
                name = str(item.get("name"))
                if name not in provider_names:
                    provider_names.append(name)
        standard_roles = tuple(getattr(workspace_ui, "STANDARD_ROLES", ())) if workspace_ui is not None else ()
        known_lanes = tuple(getattr(workspace_ui, "KNOWN_LANES", ())) if workspace_ui is not None else ()
        known_platforms = tuple(getattr(workspace_ui, "KNOWN_PLATFORMS", ())) if workspace_ui is not None else ()
        env_suggestions = _known_api_key_envs(workspace_ui, providers)

        # 1. Workspace
        card = self._card(inner)
        card.pack(fill="x", pady=(0, 8))
        self.label(card, "Workspace", 16, weight="bold").pack(anchor="w")
        self.label(card, str(self.workspace), 12, self.fg).pack(anchor="w", pady=(3, 8))
        row = tk.Frame(card, bg=self.card)
        row.pack(fill="x")
        self.button(row, "Change folder", self._choose_folder, side="left", padx=(0, 8))
        self.button(row, "Create / Initialize workspace", self._initialize_current, side="left", padx=(0, 8))
        self.button(row, "Open setup guide", self.guide, side="left", padx=(0, 8))
        self.button(row, "Maintenance page", self.browser, side="left", padx=(0, 8))
        self.label(card, "Existing config files are never overwritten. Workspace preference is stored in ~/.cybersnipe/workspace.json.",
                   11, self.muted).pack(anchor="w", pady=(8, 0))

        # 2. Providers & API keys
        card = self._card(inner)
        card.pack(fill="x", pady=(0, 8))
        header = tk.Frame(card, bg=self.card)
        header.pack(fill="x")
        self.label(header, "Providers & API keys", 16, weight="bold").pack(side="left")
        self.button(header, "Add provider", self._add_provider_dialog)
        self.label(card, "API keys entered here are stored only in this workspace's private .env file (mode 0600) "
                   "and are never written to YAML or shown again.", 11, self.muted, justify="left", wraplength=900).pack(anchor="w", pady=(2, 8))
        self._setup_provider_widgets = {}
        if not providers:
            self.label(card, "No providers configured yet. Use Add provider or initialize a workspace.",
                       12, self.muted).pack(anchor="w")
        for provider in providers:
            if not isinstance(provider, dict):
                continue
            name = str(provider.get("name") or "")
            if not name:
                continue
            box = tk.Frame(card, bg=self.chip, padx=10, pady=8)
            box.pack(fill="x", pady=(0, 6))
            top = tk.Frame(box, bg=self.chip)
            top.pack(fill="x")
            self.label(top, name, 13, weight="bold").pack(side="left")
            if provider.get("local"):
                status_text, status_color = "Local · no key needed", self.muted
            elif provider.get("configured"):
                status_text, status_color = "Configured ✓", self.green
            elif "referenced" in provider and not provider.get("referenced"):
                status_text, status_color = "Optional · unused by roles", self.muted
            else:
                status_text, status_color = "Missing key", self.amber
            self.label(top, status_text, 11, status_color, "bold").pack(side="right")
            grid = tk.Frame(box, bg=self.chip)
            grid.pack(fill="x", pady=(6, 0))
            local_var = tk.BooleanVar(value=bool(provider.get("local")))
            env_var = tk.StringVar(value=str(provider.get("api_key_env") or ""))
            base_entry = self._entry(grid, provider.get("base_url") or "", width=24)
            type_entry = self._entry(grid, provider.get("type") or "", width=11)
            family_entry = self._entry(grid, provider.get("family") or "", width=11)
            env_entry = ttk.Combobox(grid, textvariable=env_var, values=env_suggestions,
                                     state="normal", width=16, font=(self.family, -12))
            key_entry = self._entry(grid, "", width=16, show="*")
            self._field_label(grid, "Base URL").grid(row=0, column=0, sticky="w", padx=(0, 8))
            self._field_label(grid, "Type").grid(row=0, column=1, sticky="w", padx=(0, 8))
            self._field_label(grid, "Family").grid(row=0, column=2, sticky="w", padx=(0, 8))
            self._field_label(grid, "API key env var").grid(row=0, column=3, sticky="w", padx=(0, 8))
            self._field_label(grid, "API key (saved to private .env)").grid(row=0, column=4, sticky="w")
            base_entry.grid(row=1, column=0, sticky="ew", padx=(0, 8), pady=(2, 6))
            type_entry.grid(row=1, column=1, sticky="ew", padx=(0, 8), pady=(2, 6))
            family_entry.grid(row=1, column=2, sticky="ew", padx=(0, 8), pady=(2, 6))
            env_entry.grid(row=1, column=3, sticky="ew", padx=(0, 8), pady=(2, 6))
            key_entry.grid(row=1, column=4, sticky="ew", pady=(2, 6))
            local_check = self._checkbox(box, "Local provider (no API key required)", local_var, wraplength=400)
            local_check.pack(anchor="w")
            self._setup_provider_widgets[name] = {
                "base_url": base_entry, "type": type_entry, "family": family_entry,
                "api_key_env": env_entry, "local": local_var, "api_key": key_entry,
            }
        if providers:
            self.button(card, "Save providers", self._save_providers, True, side="left", padx=(0, 0))

        # 3. Roles & models
        card = self._card(inner)
        card.pack(fill="x", pady=(0, 8))
        self.label(card, "Roles & models", 16, weight="bold").pack(anchor="w")
        self.label(card, "Choose a provider and model for each role. second_opinion candidates are preserved "
                   "unless you set a provider/model here.", 11, self.muted, justify="left", wraplength=900).pack(anchor="w", pady=(2, 8))
        self._setup_role_widgets = {}
        ordered = [name for name in standard_roles if name in roles]
        ordered += [name for name in roles if name not in ordered]
        if not ordered:
            self.label(card, "No roles configured yet. Initialize a workspace to load example roles.", 12, self.muted).pack(anchor="w")
        for role_name in ordered:
            role = roles.get(role_name) if isinstance(roles.get(role_name), dict) else {}
            box = tk.Frame(card, bg=self.chip, padx=10, pady=8)
            box.pack(fill="x", pady=(0, 6))
            row = tk.Frame(box, bg=self.chip)
            row.pack(fill="x")
            self.label(row, role_name, 13, weight="bold").pack(side="left")
            if role_name == "second_opinion":
                candidates = role.get("candidates") if isinstance(role.get("candidates"), list) else []
                summary = ", ".join(
                    f"{c.get('provider', '?')}/{c.get('model', '?')}" for c in candidates if isinstance(c, dict)
                )
                if summary:
                    self.label(box, "Candidates: " + summary, 11, self.muted).pack(anchor="w", pady=(2, 0))
            grid = tk.Frame(box, bg=self.chip)
            grid.pack(fill="x", pady=(4, 0))
            current_provider = str(role.get("provider") or "")
            provider_var = tk.StringVar(value=current_provider)
            choices = [""] + list(provider_names)
            if current_provider and current_provider not in choices:
                choices.append(current_provider)
            combo = ttk.Combobox(grid, textvariable=provider_var, values=choices,
                                 state="readonly", width=24, font=(self.family, -12))
            model_entry = self._entry(grid, role.get("model") or "", width=30)
            self._field_label(grid, "Provider").grid(row=0, column=0, sticky="w", padx=(0, 10))
            self._field_label(grid, "Model").grid(row=0, column=1, sticky="w")
            combo.grid(row=1, column=0, sticky="ew", padx=(0, 10), pady=(2, 0))
            model_entry.grid(row=1, column=1, sticky="ew", pady=(2, 0))
            self._setup_role_widgets[role_name] = {"provider": provider_var, "model": model_entry}
        if ordered:
            self.button(card, "Save roles", self._save_roles, True, side="left", padx=(0, 0))

        # 4. Rules & platforms
        card = self._card(inner)
        card.pack(fill="x", pady=(0, 8))
        self.label(card, "Rules & platforms", 16, weight="bold").pack(anchor="w")
        pipeline_doc = {}
        platforms_doc = {}
        if workspace_ui is not None:
            try:
                pipeline_doc = workspace_ui.read_pipeline(self.workspace)
            except Exception:
                pipeline_doc = {}
            try:
                platforms_doc = workspace_ui.read_platforms(self.workspace)
            except Exception:
                platforms_doc = {}
        if not isinstance(pipeline_doc, dict):
            pipeline_doc = {}
        if not isinstance(platforms_doc, dict):
            platforms_doc = {}
        pipe = pipeline_doc.get("pipeline") if isinstance(pipeline_doc.get("pipeline"), dict) else {}
        discovery = pipeline_doc.get("discovery") if isinstance(pipeline_doc.get("discovery"), dict) else {}
        concurrency = pipeline_doc.get("concurrency") if isinstance(pipeline_doc.get("concurrency"), dict) else {}
        lanes_cfg = discovery.get("lanes") if isinstance(discovery.get("lanes"), dict) else {}
        self._setup_rule_widgets = {}
        dispatch_var = tk.BooleanVar(value=bool(pipe.get("dispatch_enabled", False)))
        active_var = tk.BooleanVar(value=bool(pipe.get("allow_active_testing_default", False)))
        paused_var = tk.BooleanVar(value=bool(pipe.get("cron_paused", True)))
        self._checkbox(card, "Live dispatch gate — off by default; Start campaign enables this explicitly",
                       dispatch_var).pack(anchor="w")
        self._checkbox(card, "Allow active testing by default (off; only enable with fresh scope and grants)",
                       active_var).pack(anchor="w")
        self.label(card, "Warning: active testing is off by default. Only enable it with fresh scope and explicit "
                   "grants; public report submission still requires your approval.", 11, self.amber,
                   justify="left", wraplength=900).pack(anchor="w", pady=(1, 4))
        self._checkbox(card, "Pause scheduled cron jobs (safe default)", paused_var).pack(anchor="w")
        numbers = tk.Frame(card, bg=self.card)
        numbers.pack(fill="x", pady=(8, 4))
        scope_value = pipe.get("max_scope_age_hours", 24)
        workers_value = concurrency.get("max_concurrent_workers", 4)
        leads_value = discovery.get("max_leads_per_cycle", 5)
        scope_entry = self._entry(numbers, str(24 if scope_value is None else scope_value), width=8)
        workers_entry = self._entry(numbers, str(4 if workers_value is None else workers_value), width=8)
        leads_entry = self._entry(numbers, str(5 if leads_value is None else leads_value), width=8)
        for col, (caption, widget) in enumerate((
                ("Max scope age (hours, <=24)", scope_entry),
                ("Max concurrent workers", workers_entry),
                ("Max leads per cycle", leads_entry))):
            self._field_label(numbers, caption).grid(row=0, column=col, sticky="w", padx=(0, 14))
            widget.grid(row=1, column=col, sticky="w", padx=(0, 14), pady=(2, 0))
        self._setup_rule_widgets = {
            "dispatch": dispatch_var, "active_testing": active_var, "cron_paused": paused_var,
            "scope": scope_entry, "workers": workers_entry, "leads": leads_entry,
        }
        self.label(card, "Discovery lanes", 12, self.muted, "bold").pack(anchor="w", pady=(8, 2))
        lane_wrap = tk.Frame(card, bg=self.card)
        lane_wrap.pack(fill="x")
        self._setup_lane_vars = {}
        for lane in known_lanes:
            lane_name = str(lane)
            lane_var = tk.BooleanVar(value=bool(lanes_cfg.get(lane_name, lane_name != "js_mining")))
            self._setup_lane_vars[lane_name] = lane_var
            self._checkbox(lane_wrap, lane_name, lane_var, wraplength=220).pack(side="left", padx=(0, 10))
        self.label(card, "Platforms", 12, self.muted, "bold").pack(anchor="w", pady=(8, 2))
        platform_wrap = tk.Frame(card, bg=self.card)
        platform_wrap.pack(fill="x")
        self._setup_platform_vars = {}
        platform_cfg = platforms_doc.get("platforms") if isinstance(platforms_doc.get("platforms"), dict) else {}
        platform_lookup = {str(name): entry for name, entry in platform_cfg.items()}
        platform_names = []
        for name in known_platforms:
            text = str(name)
            if text not in platform_names:
                platform_names.append(text)
        for name in platform_lookup:
            if name not in platform_names:
                platform_names.append(name)
        for platform in platform_names:
            entry = platform_lookup.get(platform)
            entry = entry if isinstance(entry, dict) else {}
            platform_var = tk.BooleanVar(value=bool(entry.get("enabled", True)))
            self._setup_platform_vars[platform] = platform_var
            self._checkbox(platform_wrap, platform, platform_var, wraplength=180).pack(side="left", padx=(0, 8))
        self.button(card, "Save rules", self._save_rules, True, side="left", padx=(0, 0))

        # 5. Diagnostics
        card = self._card(inner)
        card.pack(fill="x", pady=(0, 8))
        self.label(card, "Configuration diagnostics", 16, weight="bold").pack(anchor="w")
        failures = editor.get("failures", 0)
        warnings = editor.get("warnings", 0)
        self.label(card, f"{failures} failure(s) · {warnings} warning(s)", 12, self.muted).pack(anchor="w", pady=(2, 6))
        if editor.get("error"):
            self.label(card, "Workspace: " + str(editor.get("error")), 12, self.red,
                       justify="left", wraplength=900).pack(anchor="w", pady=1)
        diagnostics_rows = editor.get("diagnostics") if isinstance(editor.get("diagnostics"), list) else []
        if not diagnostics_rows:
            self.label(card, "No diagnostics reported.", 12, self.muted).pack(anchor="w")
        for item in diagnostics_rows:
            if not isinstance(item, dict):
                continue
            level = str(item.get("level") or "warn")
            color = self.red if level == "fail" else self.amber if level == "warn" else self.green
            message = f"[{level.upper()}] {item.get('file', 'config')}: {item.get('message', '')}"
            self.label(card, message, 12, color, justify="left", wraplength=900).pack(anchor="w", pady=1)
        missing_env = editor.get("missing_env") if isinstance(editor.get("missing_env"), list) else []
        if missing_env:
            self.label(card, "Missing environment variable names (values are never shown): " + ", ".join(str(x) for x in missing_env),
                       12, self.amber, justify="left", wraplength=900).pack(anchor="w", pady=(8, 0))
        else:
            self.label(card, "All referenced environment variable names are set or not required.",
                       12, self.muted).pack(anchor="w", pady=(8, 0))

    def _save_providers(self):
        try:
            import workspace_ui
        except Exception as error:
            messagebox.showerror("Unable to save providers",
                                 _error_text(error, "workspace configuration helper unavailable"),
                                 parent=self.root)
            return
        providers_patch = {}
        secrets_patch = {}
        for name, widgets in self._setup_provider_widgets.items():
            try:
                local = bool(widgets["local"].get())
                env_name = widgets["api_key_env"].get().strip()
                key_value = widgets["api_key"].get()
                base_url = widgets["base_url"].get().strip()
                provider_type = widgets["type"].get().strip()
                family = widgets["family"].get().strip()
            except Exception as error:
                messagebox.showerror("Unable to save providers",
                                     f"Could not read settings for {name}: "
                                     + _error_text(error, "widget unavailable"),
                                     parent=self.root)
                return
            if key_value and not env_name:
                messagebox.showerror("API key env var required",
                                     f"Enter the environment variable name for the {name} API key "
                                     "(for example DEEPSEEK_API_KEY).",
                                     parent=self.root)
                return
            providers_patch[name] = {
                "base_url": base_url,
                "type": provider_type,
                "family": family,
                "api_key_env": env_name,
                "local": local,
            }
            if key_value and env_name:
                secrets_patch[env_name] = key_value
        try:
            workspace_ui.save_provider_settings(self.workspace, providers_patch, {}, secrets_patch)
        except ValueError as error:
            messagebox.showerror("Unable to save providers", str(error), parent=self.root)
            return
        except OSError as error:
            detail = _error_text(error, "")
            message = "Workspace files could not be written." + (f" {detail}" if detail else "")
            messagebox.showerror("Unable to save providers", message, parent=self.root)
            return
        except Exception as error:
            messagebox.showerror("Unable to save providers",
                                 _error_text(error, "Unable to save providers."),
                                 parent=self.root)
            return
        self._set_note("Provider settings saved. API keys are stored only in the private workspace .env.")
        self._fetch_status()
        self.draw()

    def _save_roles(self):
        try:
            import workspace_ui
        except Exception as error:
            messagebox.showerror("Unable to save roles",
                                 _error_text(error, "workspace configuration helper unavailable"),
                                 parent=self.root)
            return
        roles_patch = {}
        for name, widgets in self._setup_role_widgets.items():
            try:
                provider = widgets["provider"].get().strip()
                model = widgets["model"].get().strip()
            except Exception as error:
                messagebox.showerror("Unable to save roles",
                                     f"Could not read settings for {name}: "
                                     + _error_text(error, "widget unavailable"),
                                     parent=self.root)
                return
            patch = {}
            if provider:
                patch["provider"] = provider
            if model:
                patch["model"] = model
            if patch:
                roles_patch[name] = patch
        try:
            workspace_ui.save_provider_settings(self.workspace, {}, roles_patch, {})
        except ValueError as error:
            messagebox.showerror("Unable to save roles", str(error), parent=self.root)
            return
        except OSError as error:
            detail = _error_text(error, "")
            message = "Workspace files could not be written." + (f" {detail}" if detail else "")
            messagebox.showerror("Unable to save roles", message, parent=self.root)
            return
        except Exception as error:
            messagebox.showerror("Unable to save roles",
                                 _error_text(error, "Unable to save roles."),
                                 parent=self.root)
            return
        self._set_note("Role assignments saved.")
        self._fetch_status()
        self.draw()

    def _add_provider_dialog(self):
        import re
        try:
            import workspace_ui
        except Exception as error:
            messagebox.showerror("Unable to add provider",
                                 _error_text(error, "workspace configuration helper unavailable"),
                                 parent=self.root)
            return
        existing_providers = []
        try:
            editor = workspace_ui.build_provider_editor_state(self.workspace)
            if isinstance(editor, dict) and isinstance(editor.get("providers"), list):
                existing_providers = editor.get("providers")
        except Exception:
            existing_providers = []
        presets = _provider_presets(workspace_ui)
        preset_labels = [str(item.get("label") or "") for item in presets]
        preset_labels = [label for label in preset_labels if label]
        env_suggestions = _known_api_key_envs(workspace_ui, existing_providers)

        dialog = tk.Toplevel(self.root, bg=self.card, padx=20, pady=16)
        dialog.title("Add provider")
        dialog.transient(self.root)
        self.label(dialog, "Add a model provider", 16, weight="bold").pack(anchor="w")
        self.label(dialog, "API keys entered here are saved only to the private workspace .env, never to YAML.",
                   11, self.muted).pack(anchor="w", pady=(2, 8))

        self._field_label(dialog, "Provider preset").pack(anchor="w", pady=(0, 1))
        preset_var = tk.StringVar(value=preset_labels[0] if preset_labels else "")
        preset_combo = ttk.Combobox(dialog, textvariable=preset_var, values=preset_labels,
                                    state="readonly", width=44, font=(self.family, -12))
        preset_combo.pack(fill="x")
        desc_label = self.label(dialog, "", 11, self.muted, justify="left", wraplength=520)
        desc_label.pack(anchor="w", pady=(2, 4))

        fields = {}
        self._field_label(dialog, "Provider name").pack(anchor="w", pady=(6, 1))
        name_entry = self._entry(dialog, "", width=46)
        name_entry.pack(fill="x")
        fields["name"] = name_entry

        self._field_label(dialog, "Type").pack(anchor="w", pady=(6, 1))
        type_var = tk.StringVar(value="openai_compat")
        type_combo = ttk.Combobox(dialog, textvariable=type_var, values=list(_PROVIDER_TYPES),
                                  state="normal", width=44, font=(self.family, -12))
        type_combo.pack(fill="x")
        fields["type"] = type_combo

        self._field_label(dialog, "Base URL").pack(anchor="w", pady=(6, 1))
        base_entry = self._entry(dialog, "", width=46)
        base_entry.pack(fill="x")
        fields["base_url"] = base_entry

        self._field_label(dialog, "Family").pack(anchor="w", pady=(6, 1))
        family_entry = self._entry(dialog, "", width=46)
        family_entry.pack(fill="x")
        fields["family"] = family_entry

        self._field_label(dialog, "API key env var").pack(anchor="w", pady=(6, 1))
        env_var = tk.StringVar(value="")
        env_combo = ttk.Combobox(dialog, textvariable=env_var, values=env_suggestions,
                                 state="normal", width=44, font=(self.family, -12))
        env_combo.pack(fill="x")
        fields["api_key_env"] = env_combo

        local_var = tk.BooleanVar(value=False)
        self._checkbox(dialog, "Local provider (no API key required)", local_var).pack(anchor="w", pady=(8, 0))
        self._field_label(dialog, "API key (optional; stored only in private .env)").pack(anchor="w", pady=(6, 1))
        key_entry = self._entry(dialog, "", width=46, show="*")
        key_entry.pack(fill="x")

        def set_entry(entry, value):
            entry.delete(0, "end")
            entry.insert(0, str(value or ""))

        def apply_preset(_event=None):
            label = preset_var.get()
            preset = next((item for item in presets if str(item.get("label") or "") == label),
                          presets[0] if presets else {})
            if not preset:
                return
            set_entry(fields["name"], preset.get("name") or "")
            type_var.set(str(preset.get("type") or "openai_compat"))
            set_entry(fields["base_url"], preset.get("base_url") or "")
            set_entry(fields["family"], preset.get("family") or "")
            env_var.set(str(preset.get("api_key_env") or ""))
            local_var.set(bool(preset.get("local", False)))
            desc_label.configure(text=str(preset.get("description") or ""))

        preset_combo.bind("<<ComboboxSelected>>", apply_preset)
        apply_preset()

        def apply():
            name = fields["name"].get().strip()
            if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}", name):
                messagebox.showerror("Check provider name",
                                     "Use letters, digits, underscore, dot or hyphen; start with a letter or underscore.",
                                     parent=dialog)
                return
            base_url = fields["base_url"].get().strip()
            if not base_url:
                messagebox.showerror("Base URL required",
                                     "Enter the provider Base URL (for example https://api.openai.com/v1).",
                                     parent=dialog)
                return
            patch = {
                "type": fields["type"].get().strip(),
                "base_url": base_url,
                "family": fields["family"].get().strip(),
                "api_key_env": fields["api_key_env"].get().strip(),
                "local": bool(local_var.get()),
            }
            secrets = {}
            key_value = key_entry.get()
            if key_value and not patch["api_key_env"]:
                messagebox.showerror("API key env var required",
                                     f"Enter the environment variable name for the {name} API key "
                                     "(for example DEEPSEEK_API_KEY).",
                                     parent=dialog)
                return
            if key_value:
                secrets[patch["api_key_env"]] = key_value
            try:
                workspace_ui.save_provider_settings(self.workspace, {name: patch}, {}, secrets)
            except ValueError as error:
                messagebox.showerror("Unable to add provider", str(error), parent=dialog)
                return
            except OSError as error:
                detail = _error_text(error, "")
                message = "Workspace files could not be written." + (f" {detail}" if detail else "")
                messagebox.showerror("Unable to add provider", message, parent=dialog)
                return
            except Exception as error:
                messagebox.showerror("Unable to add provider",
                                     _error_text(error, "Unable to add provider."),
                                     parent=dialog)
                return
            dialog.destroy()
            self._set_note("Provider added. Review roles and diagnostics.")
            self._fetch_status()
            self.draw()

        buttons = tk.Frame(dialog, bg=self.card)
        buttons.pack(fill="x", pady=(12, 0))
        self.button(buttons, "Add provider", apply, True)
        self.button(buttons, "Cancel", dialog.destroy)
        dialog.bind("<Escape>", lambda _: dialog.destroy())
        dialog.update_idletasks()
        try:
            dialog.grab_set()
        except Exception:
            pass
        fields["name"].focus_set()

    def _save_rules(self):
        import math
        try:
            import workspace_ui
        except Exception as error:
            messagebox.showerror("Unable to save rules",
                                 _error_text(error, "workspace configuration helper unavailable"),
                                 parent=self.root)
            return
        try:
            pipeline_doc = workspace_ui.read_pipeline(self.workspace)
        except Exception:
            pipeline_doc = {}
        if not isinstance(pipeline_doc, dict):
            pipeline_doc = {}
        old_pipe = pipeline_doc.get("pipeline") if isinstance(pipeline_doc.get("pipeline"), dict) else {}
        old_dispatch = old_pipe.get("dispatch_enabled") is True
        old_active = old_pipe.get("allow_active_testing_default") is True
        widgets = self._setup_rule_widgets
        if not widgets:
            return
        try:
            dispatch = bool(widgets["dispatch"].get())
            active = bool(widgets["active_testing"].get())
            cron_paused = bool(widgets["cron_paused"].get())
            scope_text = widgets["scope"].get().strip()
            workers_text = widgets["workers"].get().strip()
            leads_text = widgets["leads"].get().strip()
        except Exception as error:
            messagebox.showerror("Check rules",
                                 "Could not read rule settings: " + _error_text(error, "widget unavailable"),
                                 parent=self.root)
            return
        try:
            scope = float(scope_text)
            workers = int(workers_text)
            leads = int(leads_text)
        except (ValueError, TypeError):
            messagebox.showerror("Check rules",
                                 "Enter numeric values: scope hours (<=24), workers (>=1), leads (>=0).",
                                 parent=self.root)
            return
        if not math.isfinite(scope) or not 0 < scope <= 24 or workers < 1 or leads < 0:
            messagebox.showerror("Check rules",
                                 "Enter numeric values: scope hours (<=24), workers (>=1), leads (>=0).",
                                 parent=self.root)
            return

        def reset_toggles():
            try:
                widgets["dispatch"].set(old_dispatch)
                widgets["active_testing"].set(old_active)
            except Exception:
                pass

        if dispatch and not old_dispatch:
            if not messagebox.askyesno(
                    "Enable live dispatch gate?",
                    "Enable live dispatch in config/pipeline.yaml and state/scout_dispatch.enabled?\n\n"
                    "This allows the campaign to act within fail-closed scope. Public report submission "
                    "is never autonomous and still requires your approval.",
                    parent=self.root, default="no"):
                reset_toggles()
                return
        if active and not old_active:
            if not messagebox.askyesno(
                    "Enable active testing?",
                    "Allow active testing by default?\n\n"
                    "This is off by default. Only enable with fresh scope and grants. "
                    "Public report submission still requires your approval.",
                    parent=self.root, default="no"):
                reset_toggles()
                return
        try:
            lanes = {name: bool(var.get()) for name, var in self._setup_lane_vars.items()}
            platforms = [name for name, var in self._setup_platform_vars.items() if bool(var.get())]
        except Exception as error:
            messagebox.showerror("Check rules",
                                 "Could not read lane or platform settings: "
                                 + _error_text(error, "widget unavailable"),
                                 parent=self.root)
            return
        try:
            workspace_ui.save_rules(
                self.workspace,
                dispatch_enabled=dispatch,
                allow_active_testing_default=active,
                cron_paused=cron_paused,
                max_scope_age_hours=scope,
                max_concurrent_workers=workers,
                discovery_lanes=lanes,
                max_leads_per_cycle=leads,
                enabled_platforms=platforms,
            )
        except ValueError as error:
            messagebox.showerror("Unable to save rules", str(error), parent=self.root)
            return
        except OSError as error:
            detail = _error_text(error, "")
            message = "Workspace files could not be written." + (f" {detail}" if detail else "")
            messagebox.showerror("Unable to save rules", message, parent=self.root)
            return
        except Exception as error:
            messagebox.showerror("Unable to save rules",
                                 _error_text(error, "Unable to save rules."),
                                 parent=self.root)
            return
        self._set_note("Rules saved. Safe defaults stay off unless you explicitly enable them.")
        self._fetch_status()
        self.draw()

    # ------------------------------------------------------------------
    # Health page
    # ------------------------------------------------------------------

    def _page_health(self, status):
        try:
            import workspace_ui
        except Exception:
            workspace_ui = None
        status = status if isinstance(status, dict) else {}
        report = status.get("diagnostics") if isinstance(status.get("diagnostics"), dict) else None
        report_config = report.get("configuration") if report and isinstance(report.get("configuration"), dict) else {}
        report_database = report.get("database") if report and isinstance(report.get("database"), dict) else {}
        config = status.get("config") if isinstance(status.get("config"), dict) else {}
        failures = config.get("failures", report_config.get("failures", 0))
        warnings = config.get("warnings", report_config.get("warnings", 0))
        database = status.get("database") if isinstance(status.get("database"), dict) else {}
        db_state = database.get("state") or report_database.get("state") or "unknown"
        healthy = status.get("healthy")
        if healthy is None and report is not None:
            healthy = report.get("healthy")
        if healthy is None:
            healthy = not bool(failures) and status.get("ready") is not False
        controls = status.get("controls") if isinstance(status.get("controls"), dict) else {}
        providers = status.get("providers") if isinstance(status.get("providers"), list) else []
        if any(isinstance(p, dict) and "referenced" in p for p in providers):
            providers = [p for p in providers if isinstance(p, dict) and p.get("referenced")]
        try:
            spend = float(status.get("daily_spend_usd", 0) or 0)
        except (TypeError, ValueError):
            spend = 0.0
        inner = self._scrollable_page()
        grid = tk.Frame(inner, bg=self.page)
        grid.pack(fill="x", pady=(0, 8))
        cards = [
            ("Workspace health", "Healthy" if healthy else "Needs attention", self.green if healthy else self.amber),
            ("Config failures / warnings", f"{failures} / {warnings}", self.red if failures else self.fg),
            ("Database state", str(db_state), self.fg),
            ("Dispatch gate / marker", f"{status.get('dispatch_gate', 'Unknown')} / {status.get('dispatch_marker', 'Unknown')}", self.fg),
            ("Controls", f"dispatch {controls.get('dispatch', 'Unknown')} · schedule {controls.get('scheduled', 'Unknown')} · testing {controls.get('testing', 'Unknown')}", self.fg),
            ("Providers configured", str(sum(1 for p in providers if isinstance(p, dict) and (p.get("configured") or p.get("local")))) + f" / {len(providers)}", self.fg),
            ("Daily spend USD", f"${spend:.2f}", self.fg),
            ("Campaign", "Running" if (isinstance(status.get("campaign"), dict) and status["campaign"].get("running")) else "Stopped", self.green if (isinstance(status.get("campaign"), dict) and status["campaign"].get("running")) else self.fg),
        ]
        for index, (name, value, color) in enumerate(cards):
            row, col = divmod(index, 4)
            grid.columnconfigure(col, weight=1, uniform="health")
            cell = tk.Frame(grid, bg=self.card, padx=14, pady=11)
            cell.grid(row=row, column=col, sticky="ew", padx=(0 if col == 0 else 8, 0), pady=(0 if row == 0 else 8, 0))
            self.label(cell, name, 11, self.muted, "bold").pack(anchor="w")
            self.label(cell, value, 13, color, "bold", justify="left", wraplength=210).pack(anchor="w", pady=(4, 0))
        actions = self._card(inner)
        actions.pack(fill="x", pady=(0, 8))
        self.label(actions, "Local maintenance and reports", 15, weight="bold").pack(anchor="w")
        self.label(actions, "The Maintenance page opens a local loopback dashboard for health checks and reports. "
                   "It is not browser automation.", 12, self.muted, justify="left", wraplength=880).pack(anchor="w", pady=(2, 8))
        row = tk.Frame(actions, bg=self.card)
        row.pack(fill="x")
        self.button(row, "Maintenance page", self.browser, True, side="left", padx=(0, 8))
        self.button(row, "Export session JSON", self.save, side="left", padx=(0, 8))
        self.button(row, "Licenses", self.notices, side="left", padx=(0, 8))
        self.button(row, "Setup guide", self.guide, side="left", padx=(0, 8))
        diag_card = self._card(inner)
        diag_card.pack(fill="x", pady=(0, 8))
        self.label(diag_card, "Diagnostics snapshot", 15, weight="bold").pack(anchor="w", pady=(0, 6))
        diagnostics_rows = []
        if isinstance(config.get("diagnostics"), list):
            diagnostics_rows = config["diagnostics"]
        elif workspace_ui is not None:
            try:
                editor = workspace_ui.build_provider_editor_state(self.workspace)
                if isinstance(editor, dict) and isinstance(editor.get("diagnostics"), list):
                    diagnostics_rows = editor["diagnostics"]
            except Exception:
                diagnostics_rows = []
        if not diagnostics_rows:
            self.label(diag_card, "No diagnostics reported.", 12, self.muted).pack(anchor="w")
        for item in diagnostics_rows:
            if not isinstance(item, dict):
                continue
            level = str(item.get("level") or "warn")
            color = self.red if level == "fail" else self.amber if level == "warn" else self.green
            message = f"[{level.upper()}] {item.get('file', 'config')}: {item.get('message', '')}"
            self.label(diag_card, message, 12, color, justify="left", wraplength=900).pack(anchor="w", pady=1)
        missing_env = status.get("missing_env") if isinstance(status.get("missing_env"), list) else []
        if missing_env:
            self.label(diag_card, "Missing environment variable names: " + ", ".join(str(x) for x in missing_env),
                       12, self.amber, justify="left", wraplength=900).pack(anchor="w", pady=(8, 0))
        if status.get("error"):
            self.label(diag_card, "Status: " + str(status.get("error")), 12, self.amber,
                       justify="left", wraplength=900).pack(anchor="w", pady=(8, 0))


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
        try:
            from bounty_hunter.cli import main as cli_main
        except Exception as error:
            print("CyberSnipe CLI unavailable: " + _error_text(error, "unknown error"), file=sys.stderr)
            raise SystemExit(1) from None
        raise SystemExit(cli_main(args))
    _load_tk()
    if sys.platform == "win32":
        import ctypes
        ctypes.windll.user32.SetProcessDPIAware()
    root = tk.Tk(className="CyberSnipe")
    if args == ["--self-test"]:
        workspace = ROOT / "demo"
        workspace.mkdir(mode=0o700, exist_ok=True)
        app = Desktop(root, workspace, mode="demo")
    else:
        try:
            import workspace_ui
            workspace = workspace_ui.load_workspace_preference() or workspace_ui.default_workspace()
        except Exception:
            workspace = Path.home() / "bounty-workspace"
        app = Desktop(root, workspace, mode="live")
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
        app._on_destroy()
        if app.campaign_thread is not None and app.campaign_thread.is_alive():
            if app.stop_event is not None:
                app.stop_event.set()
            app.campaign_thread.join(timeout=1.0)
        try:
            app.cases.close()
        except Exception:
            pass
        app.stop_server()


if __name__ == "__main__":
    main()
