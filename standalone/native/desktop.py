"""A local-only desktop session for the standalone private beta."""

from datetime import datetime, timezone
from functools import cached_property
import json
import os
from pathlib import Path
import re
import sys
import time

_DESKTOP_START = time.perf_counter()

tk = font = messagebox = ttk = None

ROOT = Path(__file__).resolve().parent
sys.path[:0] = [str(ROOT / "vendor"), str(ROOT / "src"), str(ROOT)]


PLATFORM_HELP = {
    "HackerOne": "https://docs.hackerone.com/",
    "Bugcrowd": "https://docs.bugcrowd.com/",
    "Intigriti": "https://kb.intigriti.com/",
    "YesWeHack": "https://helpcenter.yeswehack.io/",
}


def model_label(provider, model):
    """Format a display name without altering the stored model identifier."""
    provider = str(provider or "").strip()
    model = str(model or "").strip()
    if not provider or not model or model.casefold().startswith(provider.casefold() + "/"):
        return model
    return f"{provider}/{model}"


GUIDE = (
    ("Basics", "Your workspace", (
        ("Choose a private folder", "Keep your workspace on this computer, away from shared or synced folders."),
        ("Create or reopen", "Select Create workspace to add missing files. Use Choose folder to reopen an existing workspace."),
        ("Check the location", "Check the folder name beside CyberSnipe. Opening it starts no jobs."),
    )),
    ("Privacy", "Keep sensitive data local", (
        ("API keys", "Keep .env private. Exclude it from screenshots, exports and shared folders."),
        ("Evidence", "Use sanitized examples in Cases. Exported reports and projects are plain text. Check their contents before sharing."),
        ("Decisions", "Any public submission requires independent review and your explicit approval."),
    )),
    ("Tools", "Find your way around", (
        ("Health", "View diagnostics for the selected workspace. The Maintenance page opens locally in your browser."),
        ("Cases", "Choose Guide for an offline example. Save your changes before closing."),
        ("Shortcuts", "Use Commands for search, privacy and display settings. Tab moves, Enter selects and Escape closes this guide."),
    )),
)


def guide_text():
    return "\n\n".join(title + "\n" + "\n".join(f"{heading} — {body}" for heading, body in sections)
                         for _, title, sections in GUIDE)


def _load_tk():
    global tk, font, messagebox, ttk
    if tk is None:
        import tkinter as tk_module
        from tkinter import font, messagebox, ttk

        tk = tk_module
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
        "description": "Any OpenAI-compatible /v1 endpoint; set Base URL and name. API key and env var are optional.",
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
    if not presets:
        presets = [dict(item) for item in _FALLBACK_PROVIDER_PRESETS]
    # Name templates intentionally carry no endpoint, credential or protocol.
    names = ("Anthropic", "Google Gemini", "Mistral", "Groq", "Cohere", "xAI",
             "DeepSeek", "OpenRouter", "OpenKodo", "Nexus Pro")
    existing = {str(item["label"]).casefold() for item in presets}
    templates = [{"label": name + " (name only)", "name": name.lower().replace(" ", "_"),
                  "description": "Name only. No account or connection settings are supplied."}
                 for name in names if name.casefold() not in existing]
    return [{"label": "Custom", "description": "Blank settings. No provider is selected."},
            *presets, *templates]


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


def _default_api_key_env(workspace_ui=None, provider_name=""):
    getter = getattr(workspace_ui, "default_api_key_env", None)
    if callable(getter):
        try:
            value = str(getter(provider_name) or "").strip()
        except Exception:
            value = ""
        if value:
            return value
    name = str(provider_name or "").strip()
    base = re.sub(r"[^A-Za-z0-9_]+", "_", name).strip("_").upper()
    if not base or not base[0].isalpha():
        base = "PROVIDER_" + base
    suffix = "_API_KEY"
    candidate = base if base.endswith(suffix) else base[: 64 - len(suffix)].rstrip("_") + suffix
    return candidate if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", candidate) else "PROVIDER_API_KEY"


def _version():
    try:
        try:
            from workspace_care import __version__
        except ImportError:
            from bounty_hunter import __version__
        return str(__version__)
    except Exception:
        return "beta"


def _build_id():
    """Fingerprint the desktop source, independent of Git and the user's workspace."""
    import hashlib
    digest = hashlib.sha256()
    try:
        for file in ("desktop.py", "surface.py", "case_dialogs.py", "case_view.py", "casebook.py",
                     "desktop_controls.py", "performance.py"):
            digest.update((ROOT / file).read_bytes())
    except OSError:
        return "unavailable"
    return digest.hexdigest()[:12]


def support_report(status, light):
    """Only fixed metadata and bounded counts may cross the diagnostic export boundary."""
    from tkinter import TkVersion

    status = status if isinstance(status, dict) else {}
    config = status.get("config")
    diagnostics = status.get("diagnostics")
    fallback = diagnostics.get("configuration") if isinstance(diagnostics, dict) else None

    def count(key):
        value = config.get(key) if isinstance(config, dict) else None
        if value is None and isinstance(fallback, dict):
            value = fallback.get(key)
        return value if type(value) is int and 0 <= value < 1_000_000 else None

    return {
        "format": "cybersnipe-diagnostics-1",
        "version": _version(),
        "desktop_build": _build_id(),
        "os": {"win32": "Windows", "darwin": "macOS", "linux": "Linux"}.get(sys.platform, "Other"),
        "runtime_bits": 64 if sys.maxsize > 2**32 else 32,
        "python": ".".join(map(str, sys.version_info[:3])),
        "tk": str(TkVersion),
        "theme": "light" if light else "dark",
        "configuration_failures": count("failures"),
        "configuration_warnings": count("warnings"),
    }


def file_error(error):
    """Explain recovery without exposing a path, file contents or a raw exception."""
    import errno
    if isinstance(error, FileExistsError):
        return "That name is already in use. Choose a new file name to keep the original."
    if isinstance(error, PermissionError):
        return "Access denied. Check folder permissions or choose another location."
    if isinstance(error, FileNotFoundError):
        return "The file or folder is no longer available. Check its location and try again."
    if isinstance(error, OSError):
        if error.errno == errno.ENOSPC:
            return "There is not enough free space. Free some space or choose another drive."
        if error.errno == errno.EROFS:
            return "This location is read-only. Choose a writable folder."
    return "The file operation failed. Check the folder and available space, then try again."


def desktop_error(root, error):
    import sqlite3
    if isinstance(error, sqlite3.DatabaseError):
        detail = "The local database could not be read or updated. Keep your files and check a backup before retrying."
    elif isinstance(error, OSError):
        detail = file_error(error)
    else:
        detail = "Check your last change before retrying. If this happens again, use About & Feedback."
    messagebox.showerror("CyberSnipe could not finish this action", detail, parent=root)


def _sanitize_error_text(value, limit=300):
    import workspace_ui
    return workspace_ui.sanitize_error_text(value, fallback="", limit=limit)


def _error_text(error, fallback="unexpected error", limit=300):
    if isinstance(error, OSError):
        return file_error(error)
    if isinstance(error, BaseException):
        name = type(error).__name__
        message = _sanitize_error_text(str(error), limit=limit)
        if message:
            return _sanitize_error_text(f"{name}: {message}", limit=limit)
        return _sanitize_error_text(fallback or "Unexpected error", limit=limit)
    text = _sanitize_error_text(error, limit=limit)
    if not text:
        text = _sanitize_error_text(fallback, limit=limit)
    return text


def _display_text(value, limit=240):
    """Sanitize status-provided text for display, falling back to safe truncation."""
    text = ""
    try:
        text = _sanitize_error_text(value, limit=limit)
    except Exception:
        text = ""
    if not text:
        try:
            import autonomy_view
            text = autonomy_view.safe_field(value, limit)
        except Exception:
            text = str(value or "").replace("\r", " ").replace("\n", " ").strip()[:limit]
    return text


def _result_failure(result, default="reported an error"):
    if not isinstance(result, dict):
        return default
    error = result.get("error")
    if not error:
        errors = result.get("errors")
        if isinstance(errors, (list, tuple)):
            error = next((item for item in errors if str(item or "").strip()), None)
    last = result.get("last_cycle")
    if not error and isinstance(last, dict):
        error = last.get("error")
        if not error:
            last_errors = last.get("errors")
            if isinstance(last_errors, (list, tuple)):
                error = next((item for item in last_errors if str(item or "").strip()), None)
    if error:
        text = _error_text(error, "")
        if text:
            return text
    status = str(result.get("status") or "").strip()
    if status:
        return f"result status was {status}"
    return default


def _result_failed(result):
    if not isinstance(result, dict):
        return False
    if result.get("ok") is not True:
        return True
    status = str(result.get("status") or "").strip().casefold()
    return status in ("blocked", "error", "failed", "failure")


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
    from bounty_hunter.local_cases import private_write
    from workspace_care import __version__
    content = dict(product="CyberSnipe", version=__version__, mode="local session", runs=runs)
    private_write(path, json.dumps(content, indent=2))


def split_diagnostics(rows, status):
    """Group related integration messages for display only. Preserve the full report and counts."""
    visible, notes = [], []
    missing_files = 0
    sample_keys = False
    no_models = False
    for row in rows:
        if not isinstance(row, dict):
            continue
        section, level = row.get("file"), row.get("level")
        message = str(row.get("message", ""))
        if (section == "pipeline" and level == "warn" and message.startswith("job ")
                and ": prompt file not found: " in message):
            missing_files += 1
        elif (section == "routing" and level == "warn" and status.get("sample_routing")
              and message.startswith("provider ") and " expects env var " in message):
            sample_keys = True
        elif (section == "routing" and status.get("providers") == []
              and ((level == "warn" and message == "no providers configured")
                   or (level == "fail" and message == "second_opinion has 0 distinct model families ([]), needs >= 2"))):
            no_models = True
        else:
            visible.append(row)
    if missing_files:
        subject = "One job file is" if missing_files == 1 else f"{missing_files} job files are"
        notes.append(f"{subject} missing from the workspace. See Integration details for paths.")
    if no_models or (isinstance(status, dict) and status.get("providers") == []):
        notes.append("No provider selected. Model review is unavailable. Offline cases need no model.")
    if sample_keys:
        notes.append("Sample assignments reference unset keys. Use Clear sample providers in Setup to remove the examples.")
    return visible, notes


class Desktop:
    file_error = staticmethod(file_error)

    def __init__(self, root, workspace, mode=None):
        _load_tk()
        import desktop_controls
        import surface
        from performance import Performance
        self.surface = surface
        self.performance = Performance(root, _DESKTOP_START)
        display = desktop_controls.preferences() if mode != "demo" else {}
        self.check_shutdown = display.get("check_shutdown", False)
        if self.check_shutdown:
            self.performance.session.start()
        self.scale = display.get("scale", 100)
        self.contrast = display.get("contrast", False)
        self.reduce_motion = display.get("reduce_motion", False)
        self.motion = not self.reduce_motion and surface.motion_enabled()
        self.scroll = surface.Scroll(root, self.motion)
        self._draft = surface.FormDraft()
        self.style = ttk.Style(root)
        if "clam" in self.style.theme_names():
            self.style.theme_use("clam")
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
        self.light = display.get("light", False)
        self.family = surface.typography(root, self.px(14))
        root.title("CyberSnipe")
        root.iconname("CyberSnipe")
        root.tk.call("tk", "appname", "CyberSnipe")
        width = min(1152, root.winfo_screenwidth() - 32)
        height = min(790, root.winfo_screenheight() - 84)
        self.initial_width = width
        root.geometry(f"{width}x{height}")
        root.minsize(min(width, 960), min(height, 630))
        self.icon = self._image("icon.png")
        try:
            self.logo = self.icon.subsample(2)
        except Exception:
            self.logo = self.icon
        try:
            surface.window_icon(root, self.icon)
        except tk.TclError:
            pass
        self.panel = tk.Frame(root)
        self.panel.pack(fill="both", expand=True)
        desktop_controls.install(self)
        self.page_name = "autonomy"
        self._drawn_page = None
        self._header = self._toolbar = self._footer = self._header_key = None
        self._offsets = {}
        self._empty_views = {}
        self._health_canvas = None
        self._theme_light = None
        self._scroll_offset = 0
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
        self._poll_id = self._navigation_id = None
        self._snapshot_requested = False
        self._revision = 0
        self.destroyed = False
        self._note_text = ""
        self._onboarding_error = ""
        self._last_status_sig = None
        self._last_snapshot_duration = 0.0
        self._next_refresh_delay = 1500
        self._autonomy_widgets = None
        self._autonomy_structure_key = None
        self._setup_provider_widgets = {}
        self._setup_role_widgets = {}
        self._setup_rule_widgets = {}
        self._setup_lane_vars = {}
        self._setup_platform_vars = {}
        # Go-live readiness is read-only until the explicit acknowledged enable.
        self._readiness_active_testing = True
        self._go_live_opt_in_active = True
        self._go_live_opt_in_cron = True
        self._go_live_acknowledged = False
        self._go_live_result = None
        self._go_live_widgets = {}
        self.note = None
        root.protocol("WM_DELETE_WINDOW", self.close)
        # A toplevel binding also receives every child destruction during navigation.
        self.panel.bind("<Destroy>", lambda _: self._on_destroy(), add="+")
        self.draw()
        self.performance.ready(history=self.mode == "live")
        if sys.platform == "linux" and os.getenv("DBUS_SESSION_BUS_ADDRESS"):
            from bounty_hunter import desktop_accessibility
            self.accessibility = desktop_accessibility.install(self)
        if self.mode == "live":
            if self._drawn_page != "welcome":
                self._queue_snapshot(delay=self.surface.FRAME_MS)
            self._schedule_refresh()

    @cached_property
    def mono(self):
        try:
            return font.nametofont("TkFixedFont", root=self.root).actual("family")
        except tk.TclError:
            return self.family

    @cached_property
    def cases(self):
        from case_view import Cases
        return Cases(self)

    @cached_property
    def scene(self):
        return self._image("scene.png")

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
        if self.destroyed:
            return
        self.destroyed = True
        if hasattr(self, "performance"):
            self.performance.close()
        self._draft.detach()
        self._draft.edits.clear()
        for callback in (self._auto_refresh_id, self._poll_id, self._navigation_id):
            if callback is not None:
                try:
                    self.root.after_cancel(callback)
                except tk.TclError:
                    pass
        self._auto_refresh_id = self._poll_id = self._navigation_id = None

    def close(self):
        if not self._can_leave_workspace():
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

    def px(self, size):
        return round(size * getattr(self, "scale", 100) / 100)

    def commands(self):
        from desktop_controls import palette
        palette(self)

    def _apply_theme(self):
        if self._theme_light != self.light:
            self.surface.theme(self)
            self._theme_light = self.light

    def card_frame(self, parent, **kw):
        return self.surface.card(parent, self.card, **kw)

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
            if getattr(self, "_drawn_page", None) == "health":
                # A manual refresh must not block Tk on a disk read.
                self._queue_snapshot(delay=0)
                return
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
        from tkinter import filedialog

        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        dest = filedialog.asksaveasfilename(title="Save session report", defaultextension=".json",
                initialdir=Path.home(), initialfile=f"CyberSnipe-{stamp}.json", filetypes=[("JSON report", "*.json")])
        if not dest:
            return
        try:
            export(Path(dest), self.runs)
        except OSError as error:
            messagebox.showerror("Unable to export", file_error(error), parent=self.root)
            return
        self._set_note("Report saved on this computer.")

    def browser(self):
        import threading
        import webbrowser
        from tkinter import simpledialog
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
        previous = self.root.focus_get()
        window = tk.Toplevel(self.root)
        window.transient(self.root)
        window.title(title)
        window.geometry(f"{min(710, window.winfo_screenwidth()-48)}x{min(510, window.winfo_screenheight()-110)}")
        text = tk.Text(window, wrap="word", padx=18, pady=14, width=1, height=1,
                       bg=self.card, fg=self.fg, borderwidth=0, font=(self.family, -self.px(13)))
        bar = ttk.Scrollbar(window, command=text.yview)
        text.configure(yscrollcommand=bar.set)
        bar.pack(side="right", fill="y")
        text.pack(fill="both", expand=True)
        text.accessible_name = title
        text.insert("end", content)
        text.configure(state="disabled")

        def close(_=None):
            # After destruction, Tk can lose the focused window altogether.
            if (window.focus_get() is text and previous and previous.winfo_exists()
                    and previous.winfo_viewable()):
                previous.focus_set()
            window.destroy()

        window.bind("<Escape>", close)
        window.protocol("WM_DELETE_WINDOW", close)
        text.focus_set()

    def statements(self):
        from bounty_hunter.statement_view import StatementView
        StatementView(self)

    def spend_details(self):
        report = (self.status or {}).get("spend_report")
        if not report:
            from bounty_hunter.core.spend import daily_report
            report = daily_report(self.workspace)
        self._plain_window("CyberSnipe  ·  Daily spend", report["text"])

    def notices(self):
        content = "".join(
            path.stem + "\n\n" + path.read_text(encoding="utf-8", errors="replace") + "\n\n"
            for path in sorted((ROOT / "notices").glob("*.txt"))
        )
        self._plain_window("CyberSnipe  ·  Licenses", content)

    def quick_start(self):
        from case_dialogs import guide
        guide(self.cases)

    def support_report(self):
        return support_report(self.status, self.light)

    def about(self, *, diagnostics=False, history=False):
        from case_dialogs import about
        about(self, self.support_report(), show_diagnostics=diagnostics, show_history=history)

    def guide(self):
        self.surface.help_window(self, GUIDE)

    def label(self, parent, text, size=13, color=None, weight="normal", **kw):
        size = self.px(max(12, size))
        return tk.Label(parent, text=text, font=(self.family, -size, weight), fg=color or self.fg,
                        bg=parent.cget("background"), borderwidth=0, padx=0, pady=0, **kw)

    def button(self, parent, title, action, primary=False, *, side="right", padx=(8, 0),
               fill=None, enabled=True):
        btn = self.surface.Pill(self, parent, title, action, primary, enabled)
        if side is not None:
            btn.pack(side=side, padx=padx, fill=fill)
        return btn

    # ------------------------------------------------------------------
    # Demo / offline session mode (kept for packaged smoke compatibility)
    # ------------------------------------------------------------------

    def navigate(self, view):
        self.performance.navigating()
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
                         anchor="w", fill="#c9d8ef", font=(self.family, -self.px(14)))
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
            card = self.card_frame(body, padx=22, pady=22)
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
        started = time.perf_counter()
        if self.mode == "demo":
            self._draw_demo()
        else:
            self._draw_live()
        if hasattr(self, "performance"):
            self.performance.rendered(started)

    def _draw_demo(self):
        for child in self.panel.winfo_children():
            child.destroy()
        self._apply_theme()
        self.panel.configure(bg=self.page)
        top = tk.Frame(self.panel, bg=self.page)
        top.pack(fill="x", padx=22, pady=12)
        self.surface.brand(self, top)
        self.button(top, self.command_label, self.commands)
        self.button(top, "About & Feedback", self.about)
        self.button(top, "Dark mode" if self.light else "Light mode", self.switch)
        if self.view == "home":
            self.button(top, "Licenses", self.notices)
            self.home()
            return
        self.button(top, "Home", lambda: self.navigate("home"))
        if self.view == "cases":
            actions = tk.Frame(self.panel, bg=self.page)
            actions.pack(fill="x", padx=22, pady=(0, 8))
            self.button(actions, "Guide", self.quick_start)
            self.cases.draw(actions)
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
        self.label(footer, "v" + _version(), 12, self.muted).pack(side="right")
        self.note.configure(wraplength=560, justify="left")
        self.note.pack(side="left")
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
            cell = self.card_frame(row, padx=16, pady=13)
            cell.grid(row=0, column=i, sticky="ew", padx=(10 if i else 0, 0))
            self.label(cell, name, 13, self.muted).pack(anchor="w")
            self.label(cell, value, 20, weight="bold").pack(anchor="w", pady=(5, 0))

    def settings(self, body):
        card = self.card_frame(body, padx=18, pady=14)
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
        card = self.card_frame(body, padx=18, pady=14)
        card.pack(fill="both", expand=True)
        self.label(card, "Recent checks", 16, weight="bold").pack(anchor="w")
        self.label(card, "Latest 100 in this session  ·  Local time", 12, self.muted).pack(anchor="w", pady=(3, 9))
        rows = tk.Listbox(card, height=1, bg=self.card, borderwidth=0, highlightthickness=0,
                          selectbackground=self.soft, selectforeground=self.fg, activestyle="none",
                          fg=self.fg, font=(self.family, -self.px(14)), exportselection=False)
        bar = ttk.Scrollbar(card, command=rows.yview)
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

    _READINESS_ACTIVE_TESTING_DEFAULT = True

    @staticmethod
    def _read_go_live(workspace, active_testing=False):
        """Return read-only, fail-closed live readiness for the workspace."""
        try:
            from bounty_hunter.autonomy import live_ops
            guide = live_ops.readiness_guide(workspace, active_testing=bool(active_testing))
            if isinstance(guide, dict):
                return guide
            message = "Readiness guide returned no data."
        except Exception as error:
            try:
                message = _error_text(error, "Readiness checks unavailable.")
            except Exception:
                message = "Readiness checks unavailable."
        return {
            "ready": False,
            "status": "blocked",
            "read_only": True,
            "network_io": False,
            "error": message,
        }

    @staticmethod
    def _attach_go_live_readiness(status, workspace, active_testing=False):
        """Attach a fresh readiness guide without mutating the input mapping."""
        if not isinstance(status, dict):
            return status
        result = dict(status)
        result["go_live"] = Desktop._read_go_live(workspace, active_testing=bool(active_testing))
        return result

    @staticmethod
    def _read_status(workspace):
        try:
            import workspace_ui
            status = workspace_ui.workspace_status(workspace)
            if (isinstance(status, dict) and status.get("providers") and not status.get("ready")
                    and "sample_routing" not in status):
                status = dict(status, sample_routing=workspace_ui.uses_example_routing(workspace))
        except Exception as error:
            status = {"workspace": str(workspace), "ready": False,
                      "error": "workspace status unavailable: " + _error_text(error, "status check failed")}
        if not isinstance(status, dict) or not status:
            status = {"workspace": str(workspace), "ready": False,
                      "error": "workspace status unavailable: no status returned"}
        else:
            status = dict(status)
            status.setdefault("workspace", str(workspace))
        from bounty_hunter.core.spend import daily_report
        status["spend_report"] = daily_report(workspace)
        return Desktop._attach_go_live_readiness(
            status,
            workspace,
            active_testing=Desktop._READINESS_ACTIVE_TESTING_DEFAULT,
        )

    def _fetch_status(self):
        # Explicit reads after a user action supersede any in-flight snapshot.
        self._revision += 1
        self._snapshot_requested = False
        status = self._read_status(self.workspace)
        active_testing = bool(getattr(
            self, "_readiness_active_testing", Desktop._READINESS_ACTIVE_TESTING_DEFAULT
        ))
        if (isinstance(status, dict) and "go_live" in status
                and active_testing != Desktop._READINESS_ACTIVE_TESTING_DEFAULT):
            status = self._attach_go_live_readiness(
                status, self.workspace, active_testing=active_testing
            )
        self.status = status
        return self.status

    def _queue_snapshot(self, delay=50):
        """Let Tk finish the first paint and coalesce rapid tab switches."""
        if self._navigation_id is not None:
            self.root.after_cancel(self._navigation_id)
        revision = self._revision

        def begin():
            self._navigation_id = None
            if revision == self._revision and self.page_name in ("autonomy", "findings", "health", "go-live"):
                self._request_snapshot()

        self._navigation_id = self.root.after(delay, begin)

    def _request_snapshot(self):
        """One outstanding read at most. Only the Tk thread handles UI state."""
        if self.destroyed:
            return
        if self._poll_id is not None:
            self._snapshot_requested = True
            return
        self._snapshot_requested = False
        import queue
        import threading
        revision, workspace, page = self._revision, self.workspace, self.page_name
        active_testing = bool(getattr(
            self, "_readiness_active_testing", Desktop._READINESS_ACTIVE_TESTING_DEFAULT
        ))
        results = queue.SimpleQueue()
        started_at = time.monotonic()
        self._snapshot_started_at = started_at
        polls = 0

        def read():
            result = Desktop._read_status(workspace)
            if (isinstance(result, dict) and "go_live" in result
                    and active_testing != Desktop._READINESS_ACTIVE_TESTING_DEFAULT):
                result = Desktop._attach_go_live_readiness(
                    result, workspace, active_testing=active_testing
                )
            results.put(result)

        def collect():
            nonlocal polls
            self._poll_id = None
            if self.destroyed:
                return
            if results.empty() or self.scroll.job is not None:
                polls += 1
                delay = min(500, 32 * (2 ** min(polls - 1, 4)))
                if self.scroll.job is not None:
                    delay = max(delay, 96)
                self._poll_id = self.root.after(delay, collect)
                return
            if revision != self._revision or workspace != self.workspace or page != self.page_name:
                self._last_snapshot_duration = time.monotonic() - started_at
                if self._snapshot_requested and self.page_name in ("autonomy", "findings", "health", "go-live"):
                    self._request_snapshot()
                return
            if self._modal_open():
                self._poll_id = self.root.after(250, collect)
                return
            result = results.get_nowait()
            self._last_snapshot_duration = time.monotonic() - started_at
            self._snapshot_requested = False
            self.status = result
            if self._status_signature() != self._last_status_sig:
                if not self._update_autonomy_in_place():
                    self.draw()

        threading.Thread(target=read, name="desktop-status", daemon=True).start()
        self._poll_id = self.root.after(16, collect)

    def _status_signature(self):
        status = self.status if isinstance(self.status, dict) else {}
        campaign = status.get("campaign") if isinstance(status.get("campaign"), dict) else {}
        config = status.get("config") if isinstance(status.get("config"), dict) else {}
        controls = status.get("controls") if isinstance(status.get("controls"), dict) else {}
        tasks_by_status = status.get("tasks_by_status")
        if tasks_by_status is None:
            tasks_by_status = campaign.get("tasks_by_status")
        recent_tasks = status.get("recent_tasks")
        if recent_tasks is None:
            recent_tasks = campaign.get("recent_tasks")
        last_cycle = campaign.get("last_cycle")
        if not isinstance(last_cycle, dict):
            last_cycle = status.get("last_cycle")
        stable = {
            "workspace": status.get("workspace"),
            "initialized": status.get("initialized"),
            "ready": status.get("ready"),
            "error": status.get("error"),
            "fallback": status.get("fallback"),
            "healthy": status.get("healthy"),
            "config": {"failures": config.get("failures"), "warnings": config.get("warnings")},
            "sample_routing": status.get("sample_routing"),
            "diagnostics": status.get("diagnostics") if isinstance(status.get("diagnostics"), list)
                           else config.get("diagnostics"),
            "controls": controls,
            "dispatch_gate": status.get("dispatch_gate"),
            "dispatch_marker": status.get("dispatch_marker"),
            "providers": [
                (p.get("name"), p.get("configured"), p.get("local"), p.get("referenced"), p.get("api_key_env"))
                for p in (status.get("providers") if isinstance(status.get("providers"), list) else [])
                if isinstance(p, dict)
            ],
            "roles": status.get("roles"),
            "missing_env": status.get("missing_env"),
            "tasks_by_status": tasks_by_status,
            "tasks_total": status.get("tasks_total"),
            "cases_total": status.get("cases_total"),
            "leads_total": status.get("leads_total"),
            "programs_total": status.get("programs_total"),
            "programs_cash_paying": status.get("programs_cash_paying"),
            "daily_spend_usd": (status.get("spend_report") or {}).get("label", status.get("daily_spend_usd")),
            "database_state": (status.get("database") or {}).get("state")
            if isinstance(status.get("database"), dict) else status.get("database"),
            "recent_tasks": recent_tasks,
            "findings": status.get("findings"),
            "last_cycle": status.get("last_cycle") if isinstance(status.get("last_cycle"), dict) else None,
            "campaign": {
                "running": campaign.get("running"),
                "cycle": campaign.get("cycle"),
                "active_cycle": campaign.get("active_cycle"),
                "active_phase": campaign.get("active_phase"),
                "active_started_at": campaign.get("active_started_at"),
                "updated_at": campaign.get("updated_at"),
                "last_status": campaign.get("last_status"),
                "last_error": campaign.get("last_error"),
                "stop_requested": campaign.get("stop_requested"),
                "last_cycle": campaign.get("last_cycle") if isinstance(campaign.get("last_cycle"), dict) else None,
            },
            "log_tail": status.get("log_tail"),
        }
        if self.page_name == "findings":
            stable = {"findings": stable["findings"], "initialized": stable["initialized"]}
        elif self.page_name == "go-live":
            import autonomy_view
            stable = {
                "go_live": autonomy_view.go_live_signature(status),
                "initialized": stable["initialized"],
            }
        elif self.page_name == "health":
            # Changes to activity logs and task lists do not change the Health page.
            stable["campaign"] = {"running": campaign.get("running")}
            report = status.get("diagnostics")
            if isinstance(report, dict):
                for key in ("configuration", "database"):
                    if isinstance(report.get(key), dict):
                        stable["report_" + key] = {k: report[key].get(k) for k in ("failures", "warnings", "state")}
            stable["empty_providers"] = status.get("providers") == []
            for field in ("log_tail", "recent_tasks", "tasks_by_status", "findings", "roles",
                          "tasks_total", "cases_total", "leads_total", "programs_total",
                          "programs_cash_paying", "last_cycle"):
                stable.pop(field, None)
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
                from bounty_hunter import campaign
                reconcile = getattr(campaign, "reconcile_campaign_state", None)
                if callable(reconcile):
                    reconcile(workspace, force_pid=os.getpid())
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
            delay = max(250, int(getattr(self, "_next_refresh_delay", 1500) or 1500))
            self._auto_refresh_id = self.root.after(delay, self._auto_refresh)
        except Exception:
            self._auto_refresh_id = None

    def _modal_open(self):
        try:
            return getattr(self, "privacy_screen", None) is not None or self.root.grab_current() is not None
        except Exception:
            return False

    def _auto_refresh(self):
        self._auto_refresh_id = None
        if self.destroyed or self.mode != "live":
            return
        delay = 1500
        try:
            if not self.root.winfo_exists():
                return
        except Exception:
            return
        try:
            self._sync_threads()
            page = getattr(self, "page_name", "")
            if (page in ("setup", "cases") or self._modal_open()
                    or not self.root.winfo_viewable()):
                delay = 2500 if page in ("setup", "cases") else 3000
                return
            if self._drawn_page == "welcome":
                if self._initialized():
                    self.draw()
                    self._queue_snapshot()
                return
            if self._poll_id is not None:
                # An in-flight snapshot is slow; coalesce and back off instead of stacking.
                started = getattr(self, "_snapshot_started_at", None)
                elapsed = max(0.0, time.monotonic() - started) if isinstance(started, (int, float)) else 0.0
                delay = min(6000, max(1500, int(elapsed * 1000)))
            else:
                latency = getattr(self, "_last_snapshot_duration", 0.0) or 0.0
                base = 2500 if page == "go-live" else 1500
                delay = base if latency < 1.0 else min(6000, max(base, int(latency * 2000)))
                self._request_snapshot()
        except tk.TclError:
            return
        finally:
            self._next_refresh_delay = delay
            self._schedule_refresh()

    def _draw_live(self):
        canvas = self.scroll.canvas
        page = self.page_name if self._initialized() else "welcome"
        previous_page = self._drawn_page
        self.entering_page = page != previous_page
        header_key = self.workspace, self.light
        if self._header_key and self._header_key[0] != self.workspace:
            self._offsets.clear()
        elif canvas and previous_page:
            self._offsets[previous_page] = canvas.canvasy(0)
        self._scroll_offset = self._offsets.get(page, 0)
        self._drawn_page = page
        self._draft.detach()
        if header_key != self._header_key or page == "welcome":
            self._header = self._toolbar = self._footer = None
            self._empty_views.clear()
            self._health_canvas = None
        # Park only static landing views and read-only Health summaries. Never park
        # editors, findings, or diagnostic details. Validate Health before remapping.
        if self._health_canvas and page == "health":
            if not self.status or self._health_canvas.signature != self._status_signature():
                self._health_canvas = None
                self._empty_views.pop("health", None)
        if canvas and canvas is self._health_canvas:
            self.scroll.cancel()
            self.scroll.canvas = None
        if ((page == "cases" and self.cases.active is not None)
                or (page == "findings" and self.status.get("findings"))):
            self._empty_views.pop(page, None)
        for child in self.panel.winfo_children():
            if child in self._empty_views.values():
                child.pack_forget()
            elif child not in (self._header, self._toolbar, self._footer):
                child.destroy()
        self._autonomy_widgets = None
        self._autonomy_structure_key = None
        self._apply_theme()
        if self._header is None:
            self.panel.configure(bg=self.page)
            self.note = None
        if page == "welcome":
            self._draw_onboarding()
            self._last_status_sig = None
            return
        if self._header is None:
            self._header = self.surface.Navigation(self, _version())
            self._tabs = self._header.tabs
            self._header_key = header_key
            self._toolbar = self._live_toolbar()
            self._footer = self._live_footer()
        elif self.entering_page:
            self._header.select(page)
        if self.entering_page or not self._breadcrumb["text"]:
            label = {"go-live": "Go live"}.get(page, page.capitalize())
            self._breadcrumb.configure(text=label)
        self._unsaved.configure(text="Unsaved Setup edits" if self._draft.edits and page != "setup" else "")
        if page == "cases":
            self._footer.pack_forget()
            if page in self._empty_views:
                self._empty_views[page].pack(fill="both", expand=True)
                return
            body = tk.Frame(self.panel, bg=self.page)
            body.pack(fill="both", expand=True)
            if self.cases.active is None:
                self._empty_views[page] = body
            actions = tk.Frame(body, bg=self.page)
            actions.pack(fill="x", padx=22, pady=(0, 8))
            self.button(actions, "Guide", self.quick_start)
            self.cases.draw(actions)
            return
        if not self._footer.winfo_manager():
            self._footer.pack(side="bottom", fill="x", padx=22, pady=(6, 10))
        if page == "health":
            self._footer_links.pack_forget()
        elif not self._footer_links.winfo_manager():
            self._footer_links.pack(side="right", before=self.note)
        if not self.status and self.page_name != "setup":
            # Keep the placeholder light enough to paint before the first snapshot arrives.
            loading = tk.Frame(self.panel, bg=self.page)
            loading.pack(fill="x", padx=28, pady=24)
            self.label(loading, "Checking workspace…", 24, weight="bold").pack(anchor="w")
            self.label(loading, "You can open Setup or Cases while checks finish.", 14,
                       self.muted).pack(anchor="w", pady=(8, 0))
            self._last_status_sig = None
            return
        if self.page_name == "findings":
            self._page_findings(self.status)
        elif self.page_name == "setup":
            self._page_setup(self.status)
        elif self.page_name == "health":
            if self._health_canvas:
                self.scroll.canvas = self._health_canvas
                self._health_canvas.master.pack(fill="both", expand=True, padx=(22, 0), pady=(0, 8))
                self._scroll_offset = 0
                self._last_status_sig = self._health_canvas.signature
                return
            self._page_health(self.status)
        elif self.page_name == "go-live":
            self._page_go_live(self.status)
        else:
            self.page_name = "autonomy"
            self._page_autonomy(self.status)
        try:
            self._last_status_sig = self._status_signature()
        except Exception:
            self._last_status_sig = None

    def _live_toolbar(self):
        row = tk.Frame(self.panel, bg=self.page)
        row.pack(fill="x", padx=22, pady=(13, 13))
        self.button(row, "About & Feedback", self.about)
        self.button(row, "Refresh", self.refresh)
        self.button(row, "Dark mode" if self.light else "Light mode", self.switch)
        name = self.workspace.name or str(self.workspace)
        self.label(row, name if len(name) <= 22 else name[:20] + "…", 14, self.muted).pack(side="left")
        self.label(row, " / ", 14, self.muted).pack(side="left", padx=6)
        self._breadcrumb = self.label(row, "", 14, weight="bold")
        self._breadcrumb.pack(side="left")
        self._unsaved = self.label(row, "", 12, self.amber)
        self._unsaved.pack(side="right", padx=(0, 6))
        return row

    def _show_page(self, name):
        if self._drawn_page == name:
            return
        if hasattr(self, "performance"):
            self.performance.navigating()
        previous = getattr(self, "page_name", None)
        if name == "go-live" and previous != "go-live":
            self._go_live_acknowledged = False
            self._go_live_result = None
        elif previous == "go-live" and name != "go-live":
            self._go_live_widgets = {}
        self._revision += 1
        self.page_name = name
        if name in ("autonomy", "findings", "health"):
            self._sync_threads()
        if name == "autonomy" and self.status.get("ready"):
            # A previous snapshot must never enable start controls on re-entry.
            self.status = dict(self.status, ready=False) if self._campaign_running() else {}
        self.draw()
        if name in ("autonomy", "findings", "health", "go-live"):
            self._queue_snapshot()

    def _live_footer(self):
        footer = tk.Frame(self.panel, bg=self.page)
        self._footer_links = tk.Frame(footer, bg=self.page)
        self.button(self._footer_links, "Licenses", self.notices)
        self.button(self._footer_links, "Maintenance page", self.browser)
        self.note = self.label(footer, self._note_text or "Public submission always requires your approval.",
                               12, self.muted, wraplength=505, justify="left")
        self.note.pack(side="left")
        return footer

    def _draw_onboarding(self):
        self.surface.onboarding(self)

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
            if not self._can_leave_workspace():
                return
            self._draft.detach()
            self._draft.edits.clear()
            try:
                cases = self.__dict__.pop("cases", None)
                if cases is not None:
                    cases.close()
            except Exception:
                pass
            previous_page = getattr(self, "page_name", "autonomy")
            self.workspace = target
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
        self._revision += 1
        self.status = {}
        self.draw()
        if self._drawn_page != "welcome":
            self._queue_snapshot()

    def _choose_folder(self):
        from tkinter import filedialog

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
            payload = workspace_ui.initialize_desktop_workspace(self.workspace)
        except Exception as error:
            message = "Workspace setup failed: " + _error_text(error, "workspace creation failed")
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
        self._set_note("Workspace ready. Offline work needs no model or API key.")
        self._revision += 1
        self.status = {}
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
                "and active testing stays off unless you enable it on the Go live page or in Setup.\n"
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
            result = campaign.run_campaign(workspace or self.workspace, stop_event=stop_event)
            if _result_failed(result):
                self._worker_error = (
                    "Campaign stopped with an error: "
                    + _result_failure(result, "campaign reported a failure")
                )
        except Exception as error:
            self._worker_error = ("Campaign stopped with an error: "
                                  + _error_text(error, "campaign worker failed"))

    def _stop_campaign(self):
        import threading
        self._stop_requested = True
        if self.stop_event is not None:
            self.stop_event.set()
        workspace = getattr(self, "_campaign_workspace", None) or self.workspace
        try:
            import workspace_ui
            workspace_ui.request_campaign_stop(workspace)
        except Exception:
            pass
        thread = self.campaign_thread
        if thread is not None and thread is not threading.current_thread():
            try:
                thread.join(timeout=0.5)
            except Exception:
                pass
        try:
            from bounty_hunter import campaign
            reconcile = getattr(campaign, "reconcile_campaign_state", None)
            if callable(reconcile):
                if thread is None or not thread.is_alive():
                    reconcile(workspace, force_pid=os.getpid())
                else:
                    reconcile(workspace)
        except Exception:
            pass
        worker_error = getattr(self, "_worker_error", None)
        if thread is not None and not thread.is_alive():
            try:
                self._sync_threads()
            except Exception:
                pass
        self._fetch_status()
        if thread is not None and thread.is_alive():
            self._set_note("Stopping campaign now…")
        elif not worker_error:
            self._set_note("Campaign stopped. Dispatch settings and markers were kept.")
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
            result = campaign.run_cycle(workspace or self.workspace)
            if _result_failed(result):
                self._cycle_error = (
                    "Cycle stopped with an error: "
                    + _result_failure(result, "cycle reported a failure")
                )
        except Exception as error:
            self._cycle_error = ("Cycle stopped with an error: "
                                 + _error_text(error, "cycle worker failed"))

    # ------------------------------------------------------------------
    # Autonomy page
    # ------------------------------------------------------------------

    def _card(self, parent, **kw):
        return self.card_frame(parent, padx=18, pady=14, **kw)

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
        widgets = {"metrics": {}}
        self._autonomy_widgets = widgets
        self._autonomy_structure_key = self._autonomy_layout_key(status, readiness, ready)

        inner = self._scrollable_page()
        self.surface.landscape(self, inner, "CyberSnipe Campaign Creator",
                               "Public submission always requires your approval.").pack(fill="x", pady=(0, 14))
        card = self._card(inner)
        card.pack(fill="x", pady=(0, 14))
        banner = tk.Frame(card, bg=self.card)
        banner.pack(fill="x")
        widgets["banner"] = banner
        self._render_autonomy_banner(banner, readiness, ready)

        tk.Frame(card, height=1, bg=self.edge).pack(fill="x", pady=12)
        buttons = tk.Frame(card, bg=self.card)
        buttons.pack(fill="x")
        widgets["start"] = self.button(buttons, "Start autonomous campaign", self._confirm_start_campaign, True,
                                       side="left", padx=(0, 8), enabled=ready and not running)
        widgets["stop"] = self.button(buttons, "Stop campaign", self._stop_campaign, side="left", padx=(0, 8),
                                      enabled=running)
        widgets["run"] = self.button(buttons, "Run one cycle" if not cycling else "Running cycle…",
                                     self._confirm_run_cycle, side="left", padx=(0, 8),
                                     enabled=ready and not running and not cycling)
        self.button(buttons, "Open Findings", lambda: self._show_page("findings"), side="left", padx=(0, 8))
        state = self._campaign_state(status, ready)
        state_color = self.green if state == "Running" else self.amber if state == "Blocked" else self.muted
        widgets["state"] = self.label(buttons, state, 13, state_color, "bold")
        widgets["state"].pack(side="right")

        self._autonomy_metrics(inner, status, widgets)
        self._autonomy_progress(inner, status, ready=ready, widgets=widgets)
        self._autonomy_activity(inner, status, widgets)

    def _autonomy_layout_key(self, status, readiness, ready):
        return json.dumps({
            "ready": bool(ready),
            "readiness": readiness,
            "running": self._campaign_running(),
            "cycling": bool(self._cycle_thread is not None and self._cycle_thread.is_alive()),
            "leads": status.get("leads_total") if isinstance(status, dict) else None,
        }, sort_keys=True, default=str)

    def _render_autonomy_banner(self, banner, readiness, ready):
        for child in banner.winfo_children():
            child.destroy()
        message = tk.Frame(banner, bg=self.card)
        message.pack(side="left", fill="x", expand=True)
        if ready:
            self.label(message, "Ready to start a campaign", 16, self.green, "bold").pack(anchor="w")
            self.label(message, "Providers, roles and configuration checks passed. Safe defaults remain off until you press Start.",
                       12, self.muted).pack(anchor="w", pady=(3, 0))
        else:
            self.label(message, "Campaign requirements", 16, self.amber, "bold").pack(anchor="w")
            for line in readiness.get("blockers", []):
                self.label(message, "• " + line, 13, self.muted, justify="left", wraplength=620).pack(anchor="w", pady=(2, 0))
            self.button(banner, "Open Setup", lambda: self._show_page("setup"), True)
            self.label(message, "You can use Cases offline without any API keys.", 12,
                       self.muted).pack(anchor="w", pady=(5, 0))
        for line in readiness.get("notes", []):
            self.label(message, line, 11, self.muted, justify="left", wraplength=620).pack(anchor="w", pady=(2, 0))

    def _autonomy_metric_items(self, status):
        status = status if isinstance(status, dict) else {}
        campaign = status.get("campaign") if isinstance(status.get("campaign"), dict) else {}
        import autonomy_view
        running = self._campaign_running()
        active_cycle = autonomy_view.active_cycle(status)
        if running and active_cycle is not None:
            cycle_value = str(active_cycle)
        else:
            cycle_value = str(campaign.get("cycle", 0) or 0)
        findings = status.get("findings") if isinstance(status.get("findings"), list) else []
        programs_total = status.get("programs_total", 0)
        cash_paying = status.get("programs_cash_paying", 0)
        cases_total = status.get("cases_total", 0)
        leads = status.get("leads_total")
        if leads is not None:
            cases_value = f"{cases_total} / {leads}"
        else:
            cases_value = str(cases_total)
        from bounty_hunter.core.spend import card as spend_card
        return [
            ("Cycle", cycle_value, self.fg),
            ("Programs tracked", str(programs_total), self.fg),
            ("Cash-paying", str(cash_paying), self.fg),
            ("Cases / leads" if leads is not None else "Cases", cases_value, self.fg),
            ("Findings", str(len(findings)), self.fg),
            ("Daily spend (USD)", spend_card(status), self.fg),
        ]

    def _autonomy_metrics(self, parent, status, widgets=None):
        refs = {}
        self.surface.stats(self, parent, self._autonomy_metric_items(status), refs=refs)
        if isinstance(widgets, dict):
            widgets["metrics"] = refs

    def _update_autonomy_metrics(self, refs, status):
        if not isinstance(refs, dict):
            return False
        items = self._autonomy_metric_items(status)
        if set(refs) != {name for name, _, _ in items}:
            return False
        for name, value, color in items:
            widget = refs.get(name)
            if widget is None:
                return False
            try:
                if str(widget.cget("text")) != value:
                    widget.configure(text=value)
                if str(widget.cget("fg")) != color:
                    widget.configure(fg=color)
            except tk.TclError:
                return False
        return True

    def _autonomy_progress_content(self, status, ready=False):
        import autonomy_view
        status = status if isinstance(status, dict) else {}
        campaign = status.get("campaign") if isinstance(status.get("campaign"), dict) else {}
        running = self._campaign_running()
        active_cycle = autonomy_view.active_cycle(status)
        phase = autonomy_view.active_phase(status)
        last = autonomy_view.last_cycle(status)
        if running:
            cycle_value = active_cycle if active_cycle is not None else campaign.get("cycle", 0)
            phase_text = phase or "Starting cycle"
            headline = f"Cycle {cycle_value}  ·  {phase_text}"
            started = campaign.get("active_started_at") or campaign.get("updated_at") or status.get("updated_at")
            since = ("Active since " + _display_text(started, 40)) if started else ""
            empty = ""
        else:
            last_cycle_number = campaign.get("cycle", 0) or 0
            headline = f"Idle  ·  last completed cycle {last_cycle_number}"
            since = ""
            empty = "" if last else "No completed cycle yet. Start a campaign or run one cycle to see results."
        summary = autonomy_view.last_cycle_summary(status)
        if summary:
            prefix = "Previous cycle: " if running else "Last cycle: "
            summary_text = prefix + _display_text(summary, 360)
            counts = autonomy_view.last_cycle_counts(status)
            detail = (
                f"Programs synced {counts['programs_synced']}   ·   Diffs {counts['diffs_detected']}   ·   "
                f"Leads {counts['leads_generated']} generated / {counts['leads_qualified']} qualified / "
                f"{counts['leads_enqueued']} enqueued / {counts['leads_skipped']} skipped   ·   "
                f"Errors {counts['errors']}"
            )
            detail_text = _display_text(detail, 360)
        else:
            summary_text = detail_text = ""
        phase_missing = ("Active phase has not been reported by the campaign yet."
                         if running and not phase else "")
        reasons = tuple(
            "• " + _display_text(reason, 220) for reason in autonomy_view.rejected_reasons(status)[:4]
        )
        errors = tuple(
            "• " + _display_text(error, 240) for error in autonomy_view.cycle_errors(status)[:4]
        )
        notes = tuple(
            "• " + _display_text(note, 260)
            for note in autonomy_view.no_progress_reasons(status, ready=ready)[:5]
        )
        return {
            "running": bool(running),
            "headline": headline,
            "since": since,
            "summary": summary_text,
            "detail": detail_text,
            "empty": empty,
            "phase_missing": phase_missing,
            "reasons": reasons,
            "errors": errors,
            "notes": notes,
        }

    def _render_autonomy_progress(self, body, content):
        for child in body.winfo_children():
            child.destroy()
        running_label_color = self.green if content.get("running") else self.muted
        text = content["headline"]
        if content["empty"]:
            self.label(body, text, 14, running_label_color, "bold").pack(anchor="w")
            self.label(body, content["empty"], 12, self.muted).pack(anchor="w", pady=(4, 0))
        else:
            self.label(body, text, 14, running_label_color, "bold").pack(anchor="w")
        if content["since"]:
            self.label(body, content["since"], 11, self.muted).pack(anchor="w", pady=(2, 0))
        if content["summary"]:
            self.label(body, content["summary"], 12, self.fg,
                       justify="left", wraplength=820).pack(anchor="w", pady=(4, 0))
            self.label(body, content["detail"], 12, self.muted,
                       justify="left", wraplength=820).pack(anchor="w", pady=(2, 0))
        if content["phase_missing"]:
            self.label(body, content["phase_missing"], 12, self.muted).pack(anchor="w", pady=(2, 0))
        if content["reasons"]:
            self.label(body, "Rejected / skipped leads", 12, self.amber, "bold").pack(anchor="w", pady=(10, 0))
            for line in content["reasons"]:
                self.label(body, line, 12, self.muted,
                           justify="left", wraplength=820).pack(anchor="w", pady=(1, 0))
        if content["errors"]:
            self.label(body, "Cycle errors", 12, self.amber, "bold").pack(anchor="w", pady=(10, 0))
            for line in content["errors"]:
                self.label(body, line, 12, self.muted,
                           justify="left", wraplength=820).pack(anchor="w", pady=(1, 0))
        if content["notes"]:
            self.label(body, "Blocked / no progress", 12, self.amber, "bold").pack(anchor="w", pady=(10, 0))
            for line in content["notes"]:
                self.label(body, line, 12, self.muted,
                           justify="left", wraplength=820).pack(anchor="w", pady=(1, 0))

    def _autonomy_progress(self, parent, status, ready=False, widgets=None):
        card = self._card(parent)
        card.pack(fill="x", pady=(0, 14))
        self.surface.heading(self, card, "Campaign progress", "pulse")
        body = tk.Frame(card, bg=self.card)
        body.pack(fill="x")
        content = self._autonomy_progress_content(status, ready=ready)
        self._render_autonomy_progress(body, content)
        if isinstance(widgets, dict):
            widgets["progress_body"] = body
            widgets["progress_content"] = content

    def _autonomy_activity_findings(self, status):
        import autonomy_view
        findings = status.get("findings") if isinstance(status.get("findings"), list) else []
        return tuple(autonomy_view.finding_title(finding) for finding in findings[:5])

    def _autonomy_activity_rows(self, status):
        import autonomy_view
        campaign = status.get("campaign") if isinstance(status.get("campaign"), dict) else {}
        tasks = status.get("recent_tasks")
        if not isinstance(tasks, list):
            tasks = campaign.get("recent_tasks") if isinstance(campaign.get("recent_tasks"), list) else []
        rows = []
        for task in tasks[:6]:
            item = autonomy_view.task_row(task)
            line = f"{item['role'][:16]:16}  {item['status'][:10]:10}  {item['case'][:18]:18}"
            if item["error"]:
                line += f"\n    {_display_text(item['error'], 120)}"
            rows.append(line)
        return tuple(rows)

    def _autonomy_activity_lines(self, status):
        tail = status.get("log_tail") if isinstance(status.get("log_tail"), list) else []
        lines = [str(line) for line in tail[-200:]]
        if not lines:
            lines = ["No activity yet."]
        return tuple(lines)

    @staticmethod
    def _replace_text_widget(widget, text, *, follow_end=True):
        try:
            at_end = True
            top = 0.0
            if follow_end:
                try:
                    first, last = widget.yview()
                    at_end = float(last) >= 0.999
                    top = float(first)
                except Exception:
                    at_end = True
            widget.configure(state="normal")
            widget.delete("1.0", "end")
            widget.insert("1.0", text)
            widget.configure(state="disabled")
            if at_end:
                widget.see("end")
            elif top:
                widget.yview_moveto(top)
        except tk.TclError:
            pass

    def _render_findings_preview(self, body, titles):
        for child in body.winfo_children():
            child.destroy()
        if not titles:
            self.label(body, "No findings yet.", 14, self.muted,
                       justify="left", wraplength=360).pack(anchor="w")
            return
        for title in titles:
            self.label(body, title, 12, self.fg,
                       justify="left", wraplength=360).pack(anchor="w", pady=(0, 3))

    def _autonomy_activity(self, parent, status, widgets=None):
        import autonomy_view
        status = status if isinstance(status, dict) else {}
        bottom = tk.Frame(parent, bg=self.page)
        bottom.pack(fill="x", pady=(0, 8))
        bottom.columnconfigure(0, weight=3, uniform="activity")
        bottom.columnconfigure(1, weight=2, uniform="activity")
        side = tk.Frame(bottom, bg=self.page)
        side.grid(row=0, column=1, sticky="nsew", padx=(14, 0))
        log_card = self._card(bottom)
        log_card.grid(row=0, column=0, sticky="nsew")
        head = self.surface.heading(self, log_card, "Live activity", "pulse")
        self.label(head, "Read-only", 12, self.muted).pack(side="right")
        log_wrap = tk.Frame(log_card, bg=self.card)
        log_wrap.pack(fill="both", expand=True)
        log = tk.Text(log_wrap, height=9, width=1, bg=self.soft, fg=self.fg, insertbackground=self.fg,
                      borderwidth=0, highlightthickness=0, wrap="word", font=(self.mono, -self.px(13)),
                      padx=14, pady=12)
        bar = ttk.Scrollbar(log_wrap, command=log.yview)
        log.configure(yscrollcommand=bar.set)
        bar.pack(side="right", fill="y")
        log.pack(fill="both", expand=True)
        log_lines = self._autonomy_activity_lines(status)
        log.insert("1.0", "\n".join(log_lines))
        log.configure(state="disabled")
        log.see("end")

        tasks_card = self._card(side)
        tasks_card.pack(fill="x", pady=(0, 14))
        head = self.surface.heading(self, tasks_card, "Recent tasks", "list")
        total_label = self.label(head, f"{autonomy_view.tasks_total(status)} total", 13, self.muted)
        total_label.pack(side="right")
        counts = autonomy_view.task_counts(status)
        summary = autonomy_view.task_summary(status)
        color = self.amber if counts.get("failed") or counts.get("blocked") else self.muted
        summary_label = self.label(tasks_card, summary, 12, color, wraplength=267, justify="left")
        summary_label.pack(anchor="w")
        tasks_text = tk.Text(tasks_card, height=9, width=56, bg=self.soft, fg=self.fg,
                             borderwidth=0, highlightthickness=0, wrap="word",
                             font=(self.mono, -self.px(11)), padx=6, pady=5)
        rows = self._autonomy_activity_rows(status)
        tasks_text.insert("1.0", "\n".join(rows))
        tasks_text.configure(state="disabled")
        if rows:
            tasks_text.pack(fill="x")
        findings_card = self._card(side)
        findings_card.pack(fill="both", expand=True)
        self.surface.heading(self, findings_card, "Latest findings", "report")
        findings_body = tk.Frame(findings_card, bg=self.card)
        findings_body.pack(fill="both", expand=True)
        findings_titles = self._autonomy_activity_findings(status)
        self._render_findings_preview(findings_body, findings_titles)
        if isinstance(widgets, dict):
            widgets.update({
                "log": log,
                "log_content": log_lines,
                "tasks_total": total_label,
                "tasks_summary": summary_label,
                "tasks_text": tasks_text,
                "tasks_content": rows,
                "findings_body": findings_body,
                "findings_content": findings_titles,
            })

    def _update_autonomy_activity(self, widgets, status):
        import autonomy_view
        status = status if isinstance(status, dict) else {}
        log_lines = self._autonomy_activity_lines(status)
        if log_lines != widgets.get("log_content"):
            self._replace_text_widget(widgets["log"], "\n".join(log_lines))
            widgets["log_content"] = log_lines
        total_label = widgets.get("tasks_total")
        if total_label is not None:
            total_text = f"{autonomy_view.tasks_total(status)} total"
            if str(total_label.cget("text")) != total_text:
                total_label.configure(text=total_text)
        counts = autonomy_view.task_counts(status)
        summary = autonomy_view.task_summary(status)
        color = self.amber if counts.get("failed") or counts.get("blocked") else self.muted
        summary_label = widgets.get("tasks_summary")
        if summary_label is not None:
            if str(summary_label.cget("text")) != summary:
                summary_label.configure(text=summary)
            if str(summary_label.cget("fg")) != color:
                summary_label.configure(fg=color)
        rows = self._autonomy_activity_rows(status)
        tasks_text = widgets.get("tasks_text")
        if tasks_text is not None:
            if rows != widgets.get("tasks_content"):
                self._replace_text_widget(tasks_text, "\n".join(rows))
                widgets["tasks_content"] = rows
            mapped = bool(tasks_text.winfo_manager())
            if rows and not mapped:
                tasks_text.pack(fill="x")
            elif not rows and mapped:
                tasks_text.pack_forget()
        titles = self._autonomy_activity_findings(status)
        findings_body = widgets.get("findings_body")
        if findings_body is not None and titles != widgets.get("findings_content"):
            self._render_findings_preview(findings_body, titles)
            widgets["findings_content"] = titles

    def _update_autonomy_in_place(self):
        """Refresh only the dynamic Autonomy content, keeping layout and scroll state."""
        if getattr(self, "mode", None) != "live":
            return False
        if getattr(self, "page_name", None) != "autonomy" or getattr(self, "_drawn_page", None) != "autonomy":
            return False
        widgets = getattr(self, "_autonomy_widgets", None)
        status = self.status if isinstance(self.status, dict) else None
        if not isinstance(widgets, dict) or not widgets or status is None:
            return False
        canvas = getattr(getattr(self, "scroll", None), "canvas", None)
        top_y = None
        if canvas is not None:
            try:
                top_y = canvas.canvasy(0)
            except Exception:
                top_y = None
        try:
            if not widgets["progress_body"].winfo_exists():
                return False
            import autonomy_view
            readiness = autonomy_view.readiness(status)
            ready = bool(readiness.get("ready"))
            if self._autonomy_layout_key(status, readiness, ready) != getattr(self, "_autonomy_structure_key", None):
                return False
            if not self._update_autonomy_metrics(widgets.get("metrics"), status):
                return False
            content = self._autonomy_progress_content(status, ready=ready)
            if content != widgets.get("progress_content"):
                self._render_autonomy_progress(widgets["progress_body"], content)
                widgets["progress_content"] = content
            self._update_autonomy_activity(widgets, status)
            if canvas is not None and top_y:
                try:
                    canvas.update_idletasks()
                    region = str(canvas.cget("scrollregion")).split()
                    if len(region) == 4:
                        top, bottom = float(region[1]), float(region[3])
                        height = bottom - top
                        if height > 0:
                            canvas.yview_moveto(max(0.0, min(0.999, (float(top_y) - top) / height)))
                except Exception:
                    pass
        except tk.TclError:
            return False
        except Exception:
            return False
        try:
            self._last_status_sig = self._status_signature()
        except Exception:
            self._last_status_sig = None
        return True

    # ------------------------------------------------------------------
    # Findings page
    # ------------------------------------------------------------------

    def _page_findings(self, status):
        import autonomy_view
        status = status if isinstance(status, dict) else {}
        findings = [item for item in (status.get("findings") if isinstance(status.get("findings"), list) else [])
                    if isinstance(item, dict)]
        if not findings and "findings" in self._empty_views:
            self._empty_views["findings"].pack(fill="both", expand=True, padx=22, pady=(0, 8))
            return
        body = tk.Frame(self.panel, bg=self.page)
        body.pack(fill="both", expand=True, padx=22, pady=(0, 8))
        if not findings:
            self._empty_views["findings"] = body
            self.surface.landscape(self, body, "Findings", "Public submission always requires your approval.").pack(
                fill="x", pady=(0, 14))
            empty = self._card(body)
            empty.pack(fill="both", expand=True)
            center = tk.Frame(empty, bg=self.card)
            center.pack(expand=True)
            self.surface.heading(self, center, "No findings yet", "report")
            self.label(center, "New findings and review status will appear here.", 14, self.muted).pack(pady=(0, 16))
            self.button(center, "Open Autonomy", lambda: self._show_page("autonomy"), side="top", padx=0)
            return
        banner = self._card(body)
        banner.pack(fill="x", pady=(0, 8))
        banner_row = tk.Frame(banner, bg=self.card)
        banner_row.pack(fill="x")
        self.button(banner_row, "Refresh", self.refresh, side="right", padx=(8, 0))
        self.label(banner_row, "Owner approval required before any public submission — CyberSnipe never submits autonomously.",
                   12, self.amber, "bold", justify="left", wraplength=620).pack(side="left", fill="x", expand=True)
        columns = tk.Frame(body, bg=self.page)
        columns.pack(fill="both", expand=True)
        left = self._card(columns)
        left.pack(side="left", fill="y", padx=(0, 8))
        self.label(left, f"Findings  /  {len(findings)}", 14, self.muted, "bold").pack(anchor="w", pady=(0, 8))
        list_wrap = tk.Frame(left, bg=self.card)
        list_wrap.pack(fill="both", expand=True)
        listing = tk.Listbox(list_wrap, width=33, height=18, selectbackground=self.chip, selectforeground=self.blue,
                             exportselection=False, fg=self.fg, bg=self.card, activestyle="none",
                             font=(self.family, -self.px(13)), borderwidth=0, highlightthickness=1,
                             highlightbackground=self.card, highlightcolor=self.blue)
        scroll = ttk.Scrollbar(list_wrap, command=listing.yview)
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
                   19, weight="bold", justify="left", wraplength=415).pack(anchor="w")
        self.label(right, "Owner approval required before any public submission — CyberSnipe never submits autonomously.",
                   12, self.amber, "bold", justify="left", wraplength=415).pack(anchor="w", pady=(8, 10))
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
            self.label(row, autonomy_view.safe_field(value, 200) or "—", 12, self.fg,
                       wraplength=318, justify="left").pack(side="left", padx=(10, 0))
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
        outer.pack(fill="both", expand=True, padx=(22, 0), pady=(0, 8))
        canvas = tk.Canvas(outer, bg=self.page, highlightthickness=0)
        canvas.pack(fill="both", expand=True, padx=(0, 22))

        def scroll_to(*args):
            self.scroll.cancel()
            canvas.yview(*args)

        scroll = ttk.Scrollbar(outer, command=scroll_to)

        def update_scroll(first, last):
            # Keep the page aligned with the header even as its content grows.
            if float(first) <= 0 and float(last) >= 1:
                scroll.place_forget()
            else:
                if not scroll.winfo_manager():
                    scroll.place(relx=1, x=-4, relheight=1, anchor="ne")
                scroll.set(first, last)

        canvas.configure(yscrollcommand=update_scroll)
        inner = tk.Frame(canvas, bg=self.page)
        window = canvas.create_window((0, 0), window=inner, anchor="nw")

        content_size = None

        def configure_inner(event):
            # Scrolling also moves the embedded frame and emits Configure.
            nonlocal content_size
            if content_size == (event.width, event.height):
                return
            content_size = event.width, event.height
            canvas.configure(scrollregion=(0, 0, event.width, event.height))
            if self._scroll_offset and event.height > 1:
                canvas.yview_moveto(self._scroll_offset / event.height)
                self._scroll_offset = 0

        last_width = None

        def configure_canvas(event):
            nonlocal last_width
            if event.width != last_width:
                last_width = event.width
                canvas.itemconfigure(window, width=event.width)

        inner.bind("<Configure>", configure_inner)
        canvas.bind("<Configure>", configure_canvas)
        self.scroll.attach(canvas)
        return inner

    def _field_label(self, parent, text):
        return self.label(parent, text, 11, self.muted, "bold")

    def _entry(self, parent, value="", width=24, show=None):
        entry = tk.Entry(parent, width=width, bg=self.soft, fg=self.fg, insertbackground=self.fg,
                         relief="flat", highlightthickness=1, highlightbackground=self.edge,
                         highlightcolor=self.blue, font=(self.family, -self.px(12)))
        if value:
            entry.insert(0, str(value))
        if show:
            entry.configure(show=show)
        return entry

    def _checkbox(self, parent, text, variable, wraplength=760, command=None):
        options = {}
        if command is not None:
            options["command"] = command
        return tk.Checkbutton(parent, text=text, variable=variable, bg=parent.cget("background"), fg=self.fg,
                              activebackground=parent.cget("background"), activeforeground=self.fg,
                              selectcolor=self.card, highlightthickness=1, highlightcolor=self.accent,
                              highlightbackground=parent.cget("background"), font=(self.family, -self.px(12)),
                              anchor="w", justify="left", wraplength=wraplength, **options)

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
                editor = workspace_ui.build_provider_editor_state(self.workspace, for_form=True)
                if not isinstance(editor, dict):
                    editor = {"providers": [], "roles": {}, "diagnostics": [], "failures": 1, "warnings": 0,
                              "missing_env": [], "error": "Unable to read workspace configuration"}
            except Exception as error:
                editor = {"providers": [], "roles": {}, "diagnostics": [], "failures": 1, "warnings": 0,
                          "missing_env": [],
                          "error": "Unable to read workspace configuration: "
                                   + _error_text(error, "settings could not be read")}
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

        self.surface.landscape(self, inner, "Setup",
                               "Workspace settings and local preferences.").pack(fill="x", pady=(0, 14))
        # 1. Workspace
        card = self._card(inner)
        card.pack(fill="x", pady=(0, 14))
        workspace_header = self.surface.heading(self, card, "Workspace", "folder")
        self.label(card, str(self.workspace), 14, self.fg, wraplength=760, justify="left").pack(anchor="w", pady=(0, 10))
        row = tk.Frame(card, bg=self.card)
        row.pack(fill="x")
        self.button(row, "Change folder", self._choose_folder, side="left", padx=(0, 8))
        self.button(row, "Create / Initialize workspace", self._initialize_current, side="left", padx=(0, 8))
        self.label(card, "Existing configuration files are kept. Your folder choice is saved locally.",
                   11, self.muted).pack(anchor="w", pady=(8, 0))

        # 2. Providers & API keys
        card = self._card(inner)
        card.pack(fill="x", pady=(0, 14))
        header = self.surface.heading(self, card, "Providers & API keys", "key")
        self.button(header, "Add provider", self._add_provider_dialog, enabled=not editor.get("error"))
        self.label(card, "Offline work needs no keys. Cloud providers may require a key for assigned roles. "
                   "Saved keys stay in the workspace’s private .env file.", 13, self.muted,
                   justify="left", wraplength=760).pack(anchor="w", pady=(2, 8))
        sample_routing = (not editor.get("error") and providers and hasattr(workspace_ui, "uses_example_routing")
                          and workspace_ui.uses_example_routing(self.workspace))
        if sample_routing:
            sample = tk.Frame(card, bg=self.chip, padx=12, pady=8)
            sample.pack(fill="x", pady=(0, 8))
            self.button(sample, "Clear sample providers", self._clear_example_providers)
            self.label(sample, "This workspace uses the original sample assignments. "
                       "They are optional examples; clear them or replace them with your own providers.",
                       13, self.fg, justify="left", wraplength=490).pack(side="left")
        self._setup_provider_widgets = {}
        if editor.get("error"):
            providers, roles = [], {}
            self.label(card, "Settings could not be read. Check file permissions and format before editing.",
                       13, self.amber).pack(anchor="w")
        elif not providers:
            self.label(card, "No providers configured.",
                       13, self.muted).pack(anchor="w")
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
                status_text, status_color = ("No API key configured" if not provider.get("api_key_env")
                                             else "Configured ✓"), self.muted if not provider.get("api_key_env") else self.green
            elif sample_routing:
                status_text, status_color = "Sample · optional", self.muted
            elif "referenced" in provider and not provider.get("referenced"):
                status_text, status_color = "Optional · unused by roles", self.muted
            else:
                status_text, status_color = "Key needed for assigned roles", self.amber
            self.label(top, status_text, 11, status_color, "bold").pack(side="right")
            grid = tk.Frame(box, bg=self.chip)
            grid.pack(fill="x", pady=(6, 0))
            grid.columnconfigure((0, 3, 4), weight=1)
            local_var = tk.BooleanVar(value=bool(provider.get("local")))
            base_entry = self._entry(grid, provider.get("base_url") or "", width=24)
            type_entry = self._entry(grid, provider.get("type") or "", width=11)
            family_entry = self._entry(grid, provider.get("family") or "", width=11)
            env_entry = ttk.Combobox(grid, values=env_suggestions,
                                     state="normal", width=16, font=(self.family, -self.px(12)))
            env_entry.set(str(provider.get("api_key_env") or ""))
            key_entry = self._entry(grid, "", width=16, show="*")
            self._field_label(grid, "Base URL").grid(row=0, column=0, sticky="w", padx=(0, 8))
            self._field_label(grid, "Type").grid(row=0, column=1, sticky="w", padx=(0, 8))
            self._field_label(grid, "Family").grid(row=0, column=2, sticky="w", padx=(0, 8))
            self._field_label(grid, "Key variable (optional)").grid(row=0, column=3, sticky="w", padx=(0, 8))
            self._field_label(grid, "API key (optional, private .env)").grid(row=0, column=4, sticky="w")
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
        card.pack(fill="x", pady=(0, 14))
        self.surface.heading(self, card, "Roles & models", "layers")
        empty_roles = not providers and not any(
            isinstance(role, dict) and any(role.get(k) for k in ("provider", "model", "candidates"))
            for role in roles.values())
        if empty_roles:
            roles = {}
        elif roles:
            self.label(card, "Role assignments are saved here. Second opinion is optional; if configured, it requires at least two distinct non-reviewer model families.",
                       13, self.muted, justify="left", wraplength=760).pack(anchor="w", pady=(2, 8))
        self._setup_role_widgets = {}
        self._model_labels = {}
        ordered = [name for name in standard_roles if name in roles]
        ordered += [name for name in roles if name not in ordered]
        if not ordered:
            caption = "Role settings unavailable." if editor.get("error") else "No roles configured."
            if empty_roles and not editor.get("error"):
                caption = "No provider or model selected. Role settings are inactive."
            self.label(card, caption, 13, self.muted).pack(anchor="w")
        for role_name in ordered:
            role = roles.get(role_name) if isinstance(roles.get(role_name), dict) else {}
            box = tk.Frame(card, bg=self.chip, padx=10, pady=8)
            box.pack(fill="x", pady=(0, 6))
            row = tk.Frame(box, bg=self.chip)
            row.pack(fill="x")
            self.label(row, role_name, 13, weight="bold").pack(side="left")
            self._model_labels[role_name] = self.label(row, "", 12, self.blue, wraplength=510, justify="right")
            self._model_labels[role_name].pack(side="right")
            if role_name == "second_opinion":
                candidates = role.get("candidates") if isinstance(role.get("candidates"), list) else []
                summary = ", ".join(
                    model_label(c.get("provider"), c.get("model")) for c in candidates if isinstance(c, dict)
                )
                if summary:
                    self.label(box, "Candidates: " + summary, 11, self.muted,
                               wraplength=740, justify="left").pack(anchor="w", pady=(2, 0))
            grid = tk.Frame(box, bg=self.chip)
            grid.pack(fill="x", pady=(4, 0))
            grid.columnconfigure(1, weight=1)
            current_provider = str(role.get("provider") or "")
            provider_var = tk.StringVar(value=current_provider)
            choices = [""] + list(provider_names)
            if current_provider and current_provider not in choices:
                choices.append(current_provider)
            combo = ttk.Combobox(grid, textvariable=provider_var, values=choices,
                                 state="readonly", width=24, font=(self.family, -self.px(12)))
            model_entry = self._entry(grid, role.get("model") or "", width=30)
            self._field_label(grid, "Provider").grid(row=0, column=0, sticky="w", padx=(0, 10))
            self._field_label(grid, "Model").grid(row=0, column=1, sticky="w")
            combo.grid(row=1, column=0, sticky="ew", padx=(0, 10), pady=(2, 0))
            model_entry.grid(row=1, column=1, sticky="ew", pady=(2, 0))
            widgets = {"provider": provider_var, "model": model_entry}
            if role_name == "second_opinion":
                candidates = role.get("candidates") if isinstance(role.get("candidates"), list) else []
                candidate_text = ", ".join(
                    model_label(c.get("provider"), c.get("model"))
                    for c in candidates if isinstance(c, dict) and c.get("provider")
                )
                self._field_label(
                    grid,
                    "Second-opinion candidates (optional; provider/model, comma-separated; if set, two distinct families required)",
                ).grid(row=2, column=0, columnspan=2, sticky="w", pady=(8, 0))
                candidate_entry = self._entry(grid, candidate_text, width=64)
                candidate_entry.grid(row=3, column=0, columnspan=2, sticky="ew", pady=(2, 0))
                widgets["candidates"] = candidate_entry
            self._setup_role_widgets[role_name] = widgets
        if ordered:
            self.button(card, "Save roles", self._save_roles, True, side="left", padx=(0, 0))

        # 4. Rules & platforms
        card = self._card(inner)
        card.pack(fill="x", pady=(0, 14))
        self.surface.heading(self, card, "Rules & platforms", "shield")
        try:
            pipeline_doc = workspace_ui.read_pipeline(self.workspace)
            platforms_doc = workspace_ui.read_platforms(self.workspace)
            if not isinstance(pipeline_doc, dict) or not isinstance(platforms_doc, dict):
                raise ValueError("Invalid settings format")
        except Exception:
            self.label(card, "Some settings could not be read. Saving this section is disabled to protect "
                       "your files. Check permissions or restore a known-good copy, then refresh.",
                       14, self.amber, wraplength=800, justify="left").pack(anchor="w")
            self._setup_rule_widgets = {}
            self._setup_lane_vars = {}
            self._setup_platform_vars = {}
            self._watch_setup(workspace_header)
            return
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
                   justify="left", wraplength=760).pack(anchor="w", pady=(1, 4))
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
        self.label(card, "Platform credentials are separate from model keys. For account help, "
                   "open a platform’s support site in your browser.", 12, self.muted,
                   wraplength=760, justify="left").pack(anchor="w")
        help_row = tk.Frame(card, bg=self.card)
        help_row.pack(fill="x", pady=(4, 6))
        for name in PLATFORM_HELP:
            self.button(help_row, name, lambda name=name: self._platform_help(name),
                        side="left", padx=(0, 6))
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

        card = self._card(inner)
        card.pack(fill="x", pady=(0, 14))
        header = self.surface.heading(self, card, "Configuration checks", "pulse")
        self.button(header, "Review in Health", lambda: self._show_page("health"))
        self.label(card, "Health checks saved settings. Offline cases need no provider, API key or job files.",
                   13, self.muted, justify="left", wraplength=820).pack(anchor="w", pady=(4, 0))

        self._watch_setup(workspace_header)

    def _clear_example_providers(self):
        if self._draft.edits:
            messagebox.showinfo("Unsaved changes", "Save or discard your Setup edits first.", parent=self.root)
            return
        if self._campaign_running() or (self._cycle_thread and self._cycle_thread.is_alive()):
            messagebox.showinfo("Workspace busy", "Wait until work stops before clearing samples.", parent=self.root)
            return
        if not messagebox.askyesno("Clear sample providers?",
                "Remove all sample providers and model assignments from this workspace? "
                "Stored keys, budgets and rules will be kept.", default="no", parent=self.root):
            return
        import workspace_ui
        try:
            workspace_ui.clear_example_routing(self.workspace)
        except (OSError, ValueError):
            messagebox.showerror("Settings kept", "The sample file changed or could not be updated. "
                                 "Refresh Setup to review it.", parent=self.root)
            return
        self._set_note("Sample providers removed. Stored keys were kept.")
        self.refresh()

    def _platform_help(self, name):
        import webbrowser
        url = PLATFORM_HELP[name]
        try:
            if webbrowser.open_new_tab(url):
                return
        except (OSError, webbrowser.Error):
            pass
        messagebox.showinfo(name + " support", "Open this address in your browser.\n\n" + url, parent=self.root)

    def _watch_setup(self, header):
        draft = self._draft
        indicator = self.label(header, "Unsaved changes", 13, self.amber, "bold")
        reset = self.button(header, "Discard edits", self._discard_setup, side=None)

        def preview(name):
            provider, model = (draft.bindings[("roles", name, field)][0].get()
                               for field in ("provider", "model"))
            self._model_labels[name].configure(text=model_label(provider, model))

        def update(role=None):
            if role is not None:
                preview(role)
            if draft.edits:
                if not reset.winfo_manager():
                    reset.pack(side="right")
                    indicator.pack(side="right", padx=12)
            else:
                reset.pack_forget()
                indicator.pack_forget()

        for section, groups in (("providers", self._setup_provider_widgets),
                                ("roles", self._setup_role_widgets),
                                ("rules", {"fields": self._setup_rule_widgets,
                                           "lanes": self._setup_lane_vars, "platforms": self._setup_platform_vars})):
            for name, fields in groups.items():
                changed = (lambda role=name: update(role)) if section == "roles" else update
                for field, widget in fields.items():
                    draft.attach((section, name, field), widget, changed)
                if section == "roles":
                    preview(name)
        update()

    def _discard_setup(self):
        if self._draft.edits and messagebox.askyesno(
                "Discard Setup edits?", "Discard unsaved changes in all Setup sections?",
                default="no", parent=self.root):
            self._draft.edits.clear()
            self.draw()

    def _can_leave_workspace(self):
        pending = []
        if self._draft.edits:
            pending.append("Setup edits")
        cases = self.__dict__.get("cases")
        if cases and (cases.unsaved or cases.project_dirty):
            pending.append("cases or comparison history")
        return not pending or messagebox.askyesno(
            "Discard changes?", "You have unsaved " + " and ".join(pending) +
            ". Discard these changes and continue?", default="no", parent=self.root)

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
                env_name = _default_api_key_env(workspace_ui, name)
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
        self._draft.saved("providers")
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
            patch = {"provider": provider, "model": model}
            if "candidates" in widgets:
                import re
                raw_candidates = widgets["candidates"].get().strip()
                candidates = []
                if raw_candidates:
                    for chunk in re.split(r"[,\n]+", raw_candidates):
                        chunk = chunk.strip()
                        if not chunk:
                            continue
                        if "/" not in chunk:
                            messagebox.showerror(
                                "Check second-opinion candidates",
                                "Enter candidates as provider/model, separated by commas.",
                                parent=self.root,
                            )
                            return
                        candidate_provider, candidate_model = chunk.split("/", 1)
                        candidate_provider = candidate_provider.strip()
                        candidate_model = candidate_model.strip()
                        if not candidate_provider:
                            messagebox.showerror(
                                "Check second-opinion candidates",
                                "Each candidate needs a provider name before the slash.",
                                parent=self.root,
                            )
                            return
                        candidate = {"provider": candidate_provider}
                        if candidate_model:
                            candidate["model"] = candidate_model
                        candidates.append(candidate)
                patch["candidates"] = candidates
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
        self._draft.saved("roles")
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
            editor = workspace_ui.build_provider_editor_state(self.workspace, for_form=True)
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
                                    state="readonly", width=44, font=(self.family, -self.px(12)))
        preset_combo.pack(fill="x")
        desc_label = self.label(dialog, "", 11, self.muted, justify="left", wraplength=520)
        desc_label.pack(anchor="w", pady=(2, 4))

        fields = {}
        self._field_label(dialog, "Provider name").pack(anchor="w", pady=(6, 1))
        name_entry = self._entry(dialog, "", width=46)
        name_entry.pack(fill="x")
        fields["name"] = name_entry

        self._field_label(dialog, "Type").pack(anchor="w", pady=(6, 1))
        type_var = tk.StringVar(value="")
        type_combo = ttk.Combobox(dialog, textvariable=type_var, values=list(_PROVIDER_TYPES),
                                  state="normal", width=44, font=(self.family, -self.px(12)))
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

        self._field_label(dialog, "API key env var (optional)").pack(anchor="w", pady=(6, 1))
        env_var = tk.StringVar(value="")
        env_combo = ttk.Combobox(dialog, textvariable=env_var, values=env_suggestions,
                                 state="normal", width=44, font=(self.family, -self.px(12)))
        env_combo.pack(fill="x")
        fields["api_key_env"] = env_combo

        local_var = tk.BooleanVar(value=False)
        self._checkbox(dialog, "Local provider (no API key required)", local_var).pack(anchor="w", pady=(8, 0))
        self._label_note = self.label(
            dialog,
            "If you enter a key without an env var name, Setup derives one from the provider name.",
            11, self.muted, justify="left", wraplength=520,
        )
        self._label_note.pack(anchor="w", pady=(2, 0))
        self._field_label(dialog, "API key (optional, stored in private .env)").pack(anchor="w", pady=(6, 1))
        key_entry = self._entry(dialog, "", width=46, show="*")
        key_entry.pack(fill="x")

        def set_entry(entry, value):
            entry.delete(0, "end")
            entry.insert(0, str(value or ""))

        def apply_preset(_event=None):
            label = preset_var.get()
            preset = next((item for item in presets if item.get("label") == label), {})
            key_entry.delete(0, "end")
            set_entry(fields["name"], preset.get("name") or "")
            type_var.set(str(preset.get("type") or ""))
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
                                     "Enter the base URL for your provider.",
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
                patch["api_key_env"] = _default_api_key_env(workspace_ui, name)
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
            self._set_note("Provider added.")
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
            result = workspace_ui.save_rules(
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
            if not isinstance(result, dict) or result.get("ok") is not True:
                detail = result.get("error") if isinstance(result, dict) else None
                raise ValueError(_error_text(detail, "Rules could not be saved."))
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
        self._draft.saved("rules")
        self._set_note("Rules saved. Safe defaults stay off unless you explicitly enable them.")
        self._fetch_status()
        self.draw()

    # ------------------------------------------------------------------
    # Go-live readiness page
    # ------------------------------------------------------------------

    @staticmethod
    def _go_live_fallback_overview(message):
        return {
            "available": False,
            "ready": False,
            "status": "blocked",
            "status_label": "Checking",
            "headline": "Readiness checks unavailable",
            "active_testing_evaluated": False,
            "active_testing_requires_grant": False,
            "dispatch_enabled": False,
            "active_testing_enabled": False,
            "cron_paused": True,
            "continuous_scheduling": False,
            "blocker_count": 0,
            "warning_count": 0,
            "blockers": [],
            "warnings": [],
            "checks": [],
            "steps": [],
            "paths": [],
            "owner_approval_reminder": "Confirm written authorization and owner approval for every live target.",
            "acknowledgement_required": True,
            "persistent_approval_present": False,
            "persistent_approval_valid": False,
            "can_create_persistent_approval": False,
            "one_click_setup_available": False,
            "read_only": True,
            "network_io": False,
            "error": message,
        }

    def _go_live_sync_attrs_from_vars(self):
        widgets = getattr(self, "_go_live_widgets", None)
        if not isinstance(widgets, dict):
            return
        for attr, key in (
            ("_readiness_active_testing", "active_eval"),
            ("_go_live_opt_in_active", "opt_in_active"),
            ("_go_live_opt_in_cron", "opt_in_cron"),
            ("_go_live_acknowledged", "acknowledged"),
        ):
            variable = widgets.get(key)
            if variable is None:
                continue
            try:
                setattr(self, attr, bool(variable.get()))
            except Exception:
                pass

    def _go_live_can_enable(self, overview=None):
        if overview is None:
            widgets = getattr(self, "_go_live_widgets", None) or {}
            overview = widgets.get("overview") if isinstance(widgets, dict) else None
        if not isinstance(overview, dict):
            return False
        if not bool(getattr(self, "_go_live_acknowledged", False)):
            return False
        if not overview.get("available"):
            return False
        opt_active = bool(getattr(self, "_go_live_opt_in_active", False))
        if opt_active and not bool(overview.get("active_testing_evaluated")):
            return False
        if overview.get("ready"):
            return True
        return bool(
            opt_active
            and overview.get("can_create_persistent_approval")
            and not overview.get("persistent_approval_present")
        )

    def _go_live_hint(self, overview, can_enable):
        if can_enable:
            if (isinstance(overview, dict) and not overview.get("ready")
                    and overview.get("can_create_persistent_approval")):
                return (
                    "One-click setup: Enable live hunting will create a persistent "
                    "BLANKET_APPROVAL.json approval with safe defaults (GET/HEAD, 0.2 RPS, "
                    "no expiry, revocable immediately) and then enable live hunting."
                )
            return "Ready to enable with the selected options."
        if not isinstance(overview, dict) or not overview.get("available"):
            return "Readiness checks must report before live hunting can be enabled."
        if (bool(getattr(self, "_go_live_opt_in_active", False))
                and not overview.get("active_testing_evaluated")):
            return "Re-check readiness with active testing selected before enabling."
        if not overview.get("ready"):
            if overview.get("can_create_persistent_approval"):
                return "Confirm written authorization and owner approval to use one-click setup."
            if overview.get("persistent_approval_present") and not overview.get("persistent_approval_valid"):
                return "Persistent approval is invalid or revoked; fix or remove it before enabling."
            return "Resolve every blocker before enabling live hunting."
        if not bool(getattr(self, "_go_live_acknowledged", False)):
            return "Confirm written authorization and owner approval to enable."
        return "Not ready to enable."

    def _go_live_render_actions(self):
        widgets = getattr(self, "_go_live_widgets", None)
        if not isinstance(widgets, dict):
            return
        row = widgets.get("actions_row")
        if row is None:
            return
        try:
            if not row.winfo_exists():
                return
        except Exception:
            return
        for child in row.winfo_children():
            child.destroy()
        overview = widgets.get("overview") or {}
        enabled = self._go_live_can_enable(overview)
        self.button(row, "Enable live hunting", self._go_live_enable, True,
                    side="left", padx=(0, 8), enabled=enabled)
        self.button(row, "Disable live hunting", self._go_live_disable,
                    side="left", padx=(0, 8))
        hint = widgets.get("hint")
        if hint is not None:
            try:
                hint.configure(text=self._go_live_hint(overview, enabled))
            except tk.TclError:
                pass

    def _go_live_option_changed(self, name):
        self._go_live_sync_attrs_from_vars()
        if name == "active_eval":
            self._go_live_refresh_status()
            return
        self._go_live_render_actions()

    def _go_live_refresh_status(self):
        try:
            self._sync_threads()
        except Exception:
            pass
        try:
            self._fetch_status()
        except Exception as error:
            self._set_note(_error_text(error, "Readiness refresh failed."))
        self.draw()

    def _go_live_enable(self):
        self._go_live_sync_attrs_from_vars()
        if not bool(getattr(self, "_go_live_acknowledged", False)):
            self._go_live_result = {
                "ok": False,
                "enabled": False,
                "error": "Explicit acknowledgement required: confirm written authorization and owner approval first.",
            }
            self._set_note("Confirm written authorization and owner approval before enabling live hunting.")
            self.draw()
            return False
        if bool(getattr(self, "_go_live_opt_in_active", False)):
            widgets = getattr(self, "_go_live_widgets", None) or {}
            overview = widgets.get("overview") if isinstance(widgets, dict) else None
            if (isinstance(overview, dict) and overview.get("available")
                    and not overview.get("active_testing_evaluated")):
                self._go_live_result = {
                    "ok": False,
                    "enabled": False,
                    "error": "Re-check readiness with active testing selected before enabling.",
                }
                self._set_note("Re-check readiness with active testing selected before enabling.")
                self.draw()
                return False
        try:
            from bounty_hunter.autonomy import live_ops
            result = live_ops.enable_live_hunting(
                self.workspace,
                acknowledge_authorized_scope=True,
                enable_dispatch=True,
                allow_active_testing=bool(getattr(self, "_go_live_opt_in_active", False)),
                unpause_cron=bool(getattr(self, "_go_live_opt_in_cron", False)),
                create_persistent_approval=bool(
                    getattr(self, "_go_live_opt_in_active", False)
                ),
            )
        except Exception as error:
            result = {"ok": False, "enabled": False,
                      "error": _error_text(error, "Live hunting could not be enabled.")}
        if not isinstance(result, dict):
            result = {"ok": False, "enabled": False,
                      "error": "Live hunting enable returned no result."}
        self._go_live_result = result
        if result.get("ok") is True:
            self._go_live_acknowledged = False
            if result.get("persistent_approval_created"):
                self._set_note(
                    "Live hunting enabled; persistent blanket approval created and revocable immediately."
                )
            else:
                self._set_note("Live hunting enabled with your explicit acknowledgement.")
        else:
            self._set_note(_error_text(result.get("error"), "Live hunting could not be enabled."))
        self._go_live_refresh_status()
        return result.get("ok") is True

    def _go_live_disable(self):
        try:
            from bounty_hunter.autonomy import live_ops
            result = live_ops.disable_live_hunting(self.workspace)
        except Exception as error:
            result = {"ok": False, "enabled": False,
                      "error": _error_text(error, "Live hunting could not be disabled.")}
        if not isinstance(result, dict):
            result = {"ok": False, "enabled": False,
                      "error": "Live hunting disable returned no result."}
        self._go_live_result = result
        self._go_live_acknowledged = False
        if result.get("ok") is True:
            self._set_note("Live hunting disabled. Dispatch and active testing are off and cron is paused.")
        else:
            self._set_note(_error_text(result.get("error"), "Live hunting could not be disabled."))
        self._go_live_refresh_status()
        return result.get("ok") is True

    def _page_go_live(self, status):
        status = status if isinstance(status, dict) else {}
        try:
            import autonomy_view
            overview = autonomy_view.go_live_overview(status)
            scope_lines = autonomy_view.go_live_scope_explainer()
            result_summary = None
            if isinstance(getattr(self, "_go_live_result", None), dict):
                result_summary = autonomy_view.go_live_result_summary(self._go_live_result)
        except Exception as error:
            overview = self._go_live_fallback_overview(
                _error_text(error, "Readiness checks unavailable."))
            scope_lines = [
                "Authorized target/scope means written permission from the program or owner "
                "for one exact program and its listed assets."
            ]
            result_summary = None
        widgets = {"overview": overview}
        self._go_live_widgets = widgets
        ready = bool(overview.get("ready"))
        available = bool(overview.get("available"))
        status_color = self.green if ready else self.amber if available else self.muted
        inner = self._scrollable_page()
        self.surface.landscape(
            self, inner, "Go-live readiness",
            "Authorized scope, explicit opt-in and safe defaults.",
        ).pack(fill="x", pady=(0, 14))
        self.surface.stats(self, inner, [
            ("Readiness", str(overview.get("status_label") or "Checking"), status_color),
            ("Active testing", "Checked" if overview.get("active_testing_evaluated") else "Not requested",
             self.fg),
            ("Dispatch", "Enabled" if overview.get("dispatch_enabled") else "Off",
             self.green if overview.get("dispatch_enabled") else self.muted),
            ("Schedules", "On" if overview.get("continuous_scheduling") else "Paused",
             self.green if overview.get("continuous_scheduling") else self.muted),
        ])

        state_card = self._card(inner)
        state_card.pack(fill="x", pady=(0, 14))
        self.surface.heading(self, state_card, "Live readiness", "shield")
        self.label(state_card, str(overview.get("headline") or "Readiness checks unavailable"),
                   17, status_color, "bold", justify="left", wraplength=760).pack(anchor="w")
        if overview.get("error"):
            self.label(state_card, str(overview.get("error")), 13, self.amber,
                       justify="left", wraplength=760).pack(anchor="w", pady=(6, 0))
        blockers = [str(item) for item in (overview.get("blockers") or []) if str(item)]
        if blockers:
            self.label(state_card, f"Blockers  /  {overview.get('blocker_count', len(blockers))}",
                       13, self.red, "bold").pack(anchor="w", pady=(12, 2))
            for line in blockers:
                self.label(state_card, "• " + line, 13, self.fg,
                           justify="left", wraplength=760).pack(anchor="w", pady=(1, 0))
        warnings = [str(item) for item in (overview.get("warnings") or []) if str(item)]
        if warnings:
            self.label(state_card, f"Warnings  /  {overview.get('warning_count', len(warnings))}",
                       13, self.amber, "bold").pack(anchor="w", pady=(12, 2))
            for line in warnings:
                self.label(state_card, "• " + line, 13, self.muted,
                           justify="left", wraplength=760).pack(anchor="w", pady=(1, 0))
        self.label(state_card, str(overview.get("owner_approval_reminder") or ""),
                   13, self.amber, "bold", justify="left", wraplength=760).pack(anchor="w", pady=(12, 0))
        self.label(state_card,
                   "Opening this page is read-only. Pressing Enable live hunting after your explicit "
                   "acknowledgement can create the persistent blanket approval and update config "
                   "and dispatch markers; it never creates scopes or proxies.",
                   12, self.muted, justify="left", wraplength=760).pack(anchor="w", pady=(8, 0))

        scope_card = self._card(inner)
        scope_card.pack(fill="x", pady=(0, 14))
        self.surface.heading(self, scope_card, "What authorized target / scope means", "key")
        for line in scope_lines:
            self.label(scope_card, "• " + str(line), 13, self.fg,
                       justify="left", wraplength=760).pack(anchor="w", pady=(2, 0))

        checks_card = self._card(inner)
        checks_card.pack(fill="x", pady=(0, 14))
        self.surface.heading(self, checks_card, "Readiness checks", "list")
        checks = overview.get("checks") or []
        if not checks:
            self.label(checks_card, "No readiness checks reported yet.", 13, self.muted,
                       justify="left", wraplength=760).pack(anchor="w")
        for row in checks:
            if not isinstance(row, dict):
                continue
            ok = bool(row.get("ok"))
            severity = str(row.get("severity") or "").lower()
            color = self.green if ok else (self.amber if severity in ("warning", "warn", "info") else self.red)
            tag = "OK" if ok else ("WARN" if severity in ("warning", "warn", "info") else "BLOCKED")
            line = tk.Frame(checks_card, bg=self.card)
            line.pack(fill="x", pady=(6, 0))
            self.label(line, tag, 11, color, "bold").pack(side="left", anchor="n", padx=(0, 10))
            body = tk.Frame(line, bg=self.card)
            body.pack(side="left", fill="x", expand=True)
            self.label(body, str(row.get("label") or row.get("name") or "Check"), 13,
                       self.fg, "bold", justify="left", wraplength=680).pack(anchor="w")
            if row.get("detail"):
                self.label(body, str(row.get("detail")), 12, self.muted,
                           justify="left", wraplength=680).pack(anchor="w", pady=(1, 0))
            if row.get("remediation"):
                self.label(body, "Fix: " + str(row.get("remediation")), 12, self.amber,
                           justify="left", wraplength=680).pack(anchor="w", pady=(1, 0))
        steps = [str(item) for item in (overview.get("steps") or []) if str(item)]
        if steps:
            self.label(checks_card, "Next steps", 13, self.fg, "bold").pack(anchor="w", pady=(14, 2))
            for index, step in enumerate(steps, 1):
                self.label(checks_card, f"{index}. {step}", 12, self.muted,
                           justify="left", wraplength=760).pack(anchor="w", pady=(1, 0))
        paths = overview.get("paths") or []
        if paths:
            self.label(checks_card, "Inspected paths", 13, self.fg, "bold").pack(anchor="w", pady=(14, 2))
            for label_text, value in paths:
                row = tk.Frame(checks_card, bg=self.card)
                row.pack(fill="x", pady=1)
                self.label(row, str(label_text), 12, self.muted, "bold").pack(side="left", anchor="n")
                self.label(row, str(value), 12, self.fg, justify="left", wraplength=620).pack(
                    side="left", anchor="n", padx=(10, 0))

        opt_card = self._card(inner)
        opt_card.pack(fill="x", pady=(0, 8))
        self.surface.heading(self, opt_card, "Live hunting opt-in", "sliders")
        self.label(opt_card,
                   "Safe workspace defaults stay off until you explicitly acknowledge authorization and "
                   "press Enable. If active testing has no grant yet, Enable can create the persistent "
                   "BLANKET_APPROVAL.json approval automatically with safe defaults (GET/HEAD, 0.2 RPS, "
                   "no expiry) and then update pipeline config and the dispatch marker through the "
                   "audited helper. It never creates scopes or proxies, and never approves public report "
                   "submission. Revoke persistent approval immediately by deleting BLANKET_APPROVAL.json "
                   "or setting owner_approved: false / revoked: true / revoked_at.",
                   13, self.muted, justify="left", wraplength=760).pack(anchor="w", pady=(0, 8))
        if result_summary:
            self.label(opt_card, str(result_summary.get("message") or ""), 13,
                       self.green if result_summary.get("ok") else self.red, "bold",
                       justify="left", wraplength=760).pack(anchor="w", pady=(0, 8))
        active_eval_var = tk.BooleanVar(master=self.root, value=bool(getattr(
            self, "_readiness_active_testing", Desktop._READINESS_ACTIVE_TESTING_DEFAULT)))
        opt_active_var = tk.BooleanVar(master=self.root, value=bool(getattr(
            self, "_go_live_opt_in_active", True)))
        opt_cron_var = tk.BooleanVar(master=self.root, value=bool(getattr(
            self, "_go_live_opt_in_cron", True)))
        acknowledged_var = tk.BooleanVar(master=self.root, value=bool(getattr(
            self, "_go_live_acknowledged", False)))
        widgets.update({
            "active_eval": active_eval_var,
            "opt_in_active": opt_active_var,
            "opt_in_cron": opt_cron_var,
            "acknowledged": acknowledged_var,
        })
        self._checkbox(
            opt_card,
            "Evaluate readiness for active online testing (requires a matching owner-approved grant or persistent BLANKET_APPROVAL.json)",
            active_eval_var, wraplength=740,
            command=lambda: self._go_live_option_changed("active_eval"),
        ).pack(anchor="w", pady=(2, 0))
        self._checkbox(
            opt_card,
            "Turn on active online testing by default when enabled (one-click setup creates persistent BLANKET_APPROVAL.json if no grant exists)",
            opt_active_var, wraplength=740,
            command=lambda: self._go_live_option_changed("opt_in_active"),
        ).pack(anchor="w", pady=(6, 0))
        self._checkbox(
            opt_card,
            "Turn on continuous scheduling when enabled (unpause cron while dispatch is on)",
            opt_cron_var, wraplength=740,
            command=lambda: self._go_live_option_changed("opt_in_cron"),
        ).pack(anchor="w", pady=(2, 0))
        self._checkbox(
            opt_card,
            "I confirm I have written authorization and owner approval for every live target in the scope file.",
            acknowledged_var, wraplength=740,
            command=lambda: self._go_live_option_changed("acknowledged"),
        ).pack(anchor="w", pady=(6, 8))
        actions_row = tk.Frame(opt_card, bg=self.card)
        actions_row.pack(fill="x")
        widgets["actions_row"] = actions_row
        hint = self.label(opt_card, "", 12, self.muted, justify="left", wraplength=760)
        hint.pack(anchor="w", pady=(8, 0))
        widgets["hint"] = hint
        self.label(opt_card,
                   "After enabling, open Autonomy to start a campaign or run one cycle. Start still requires "
                   "configured providers and passes the same fail-closed checks. CLI equivalents: "
                   "bounty-hunter live-guide, go-live, live-status and live-off.",
                   12, self.muted, justify="left", wraplength=760).pack(anchor="w", pady=(6, 0))
        self._go_live_render_actions()

    # ------------------------------------------------------------------
    # Health page
    # ------------------------------------------------------------------

    def _page_health(self, status):
        status = status if isinstance(status, dict) else {}
        report = status.get("diagnostics") if isinstance(status.get("diagnostics"), dict) else None
        report_config = report.get("configuration") if report and isinstance(report.get("configuration"), dict) else {}
        report_database = report.get("database") if report and isinstance(report.get("database"), dict) else {}
        config = status.get("config") if isinstance(status.get("config"), dict) else {}
        failures = config.get("failures", report_config.get("failures", 0))
        warnings = config.get("warnings", report_config.get("warnings", 0))
        diagnostics_rows = status.get("diagnostics")
        if not isinstance(diagnostics_rows, list):
            diagnostics_rows = config.get("diagnostics")
        if not isinstance(diagnostics_rows, list):
            diagnostics_rows = []
        visible, integration = split_diagnostics(diagnostics_rows, status)
        only_integrations = (bool(integration) and not visible and not status.get("error")
                             and failures == sum(d.get("level") == "fail" for d in diagnostics_rows if isinstance(d, dict))
                             and warnings == sum(d.get("level") == "warn" for d in diagnostics_rows if isinstance(d, dict)))
        database = status.get("database") if isinstance(status.get("database"), dict) else {}
        db_state = database.get("state") or report_database.get("state") or "unknown"
        healthy = status.get("healthy")
        healthy = (status.get("ready") is True and healthy is not False
                   and not failures and not status.get("error"))
        controls = status.get("controls") if isinstance(status.get("controls"), dict) else {}
        providers = status.get("providers") if isinstance(status.get("providers"), list) else []
        if any(isinstance(p, dict) and "referenced" in p for p in providers):
            providers = [p for p in providers if isinstance(p, dict) and p.get("referenced")]
        from bounty_hunter.core.spend import card as spend_card
        inner = self._scrollable_page()
        self.surface.landscape(self, inner, "Workspace health",
                               "Local diagnostics, system status and reports.").pack(fill="x", pady=(0, 14))
        configured = sum(1 for provider in providers if isinstance(provider, dict)
                         and (provider.get("configured") or provider.get("local")))
        self.surface.stats(self, inner, [
            ("Integrations", "Ready" if healthy else "Not ready", self.green if healthy else self.muted),
            ("Database", str(db_state), self.fg),
            ("Providers configured", f"{configured} / {len(providers)}", self.fg),
            ("Daily spend (USD)", spend_card(status), self.fg),
        ])
        panels = tk.Frame(inner, bg=self.page)
        panels.pack(fill="x", pady=(0, 14))
        panels.columnconfigure((0, 1), weight=1, uniform="health")
        system = self._card(panels)
        system.grid(row=0, column=0, sticky="nsew", padx=(0, 7))
        self.surface.heading(self, system, "System status", "shield")
        running = isinstance(status.get("campaign"), dict) and status["campaign"].get("running")
        for label, value in (
            ("Campaign", "Running" if running else "Stopped"),
            ("Dispatch gate", status.get("dispatch_gate", "Unknown")),
            ("Dispatch marker", status.get("dispatch_marker", "Unknown")),
            ("Dispatch", controls.get("dispatch", "Unknown")),
            ("Schedule", controls.get("scheduled", "Unknown")),
            ("Testing", controls.get("testing", "Unknown")),
        ):
            line = tk.Frame(system, bg=self.card)
            line.pack(fill="x", pady=4)
            self.label(line, label, 14, self.muted).pack(side="left")
            self.label(line, str(value), 14, weight="bold", wraplength=235, justify="right").pack(side="right")
        actions = self._card(inner)
        actions.pack(fill="x", pady=(0, 10))
        self.surface.heading(self, actions, "Local maintenance", "report")
        self.label(actions, "Open the local dashboard in your browser or save a report on this computer.",
                   14, self.muted).pack(anchor="w", pady=(0, 12))
        row = tk.Frame(actions, bg=self.card)
        row.pack(fill="x")
        self.button(row, "Maintenance page", self.browser, True, side="left", padx=(0, 8))
        self.button(row, "View diagnostics", lambda: self.about(diagnostics=True), side="left", padx=(0, 8))
        self.button(row, "Daily spend", self.spend_details, side="left", padx=(0, 8))
        self.button(row, "Statements", self.statements, side="left", padx=(0, 8))
        self.button(row, "Licenses", self.notices, side="left", padx=(0, 8))
        diag_card = self._card(panels)
        diag_card.grid(row=0, column=1, sticky="nsew", padx=(7, 0))
        self.surface.heading(self, diag_card, "Configuration checks", "pulse")
        self.label(diag_card, "These checks include optional integrations. Cases run offline without keys or job files.",
                   13, self.muted, justify="left", wraplength=355).pack(anchor="w", pady=(0, 8))
        if not only_integrations:
            counts = tk.Frame(diag_card, bg=self.card)
            counts.pack(fill="x", pady=(4, 12))
            for column, (name, value, color) in enumerate((
                    ("Failures", failures, self.red), ("Warnings", warnings, self.amber))):
                counts.columnconfigure(column, weight=1, uniform="diag")
                tile = self.surface.card(counts, self.soft, radius=13, padx=14, pady=12)
                tile.grid(row=0, column=column, sticky="ew", padx=(10 if column else 0, 0))
                self.label(tile, name, 13, self.muted).pack(anchor="w")
                self.label(tile, str(value), 22, color if value else self.fg, "bold").pack(anchor="w")
        if not diagnostics_rows and not status.get("error"):
            caption = "No diagnostic details available." if failures or warnings else "No diagnostics reported."
            self.label(diag_card, caption, 14, self.muted).pack(anchor="w")
        for item in visible:
            level = str(item.get("level") or "warn")
            color = self.red if level == "fail" else self.amber if level == "warn" else self.green
            message = f"[{level.upper()}] {item.get('file', 'config')}: {item.get('message', '')}"
            self.label(diag_card, message, 12, color, justify="left", wraplength=355).pack(anchor="w", pady=1)
        for description in integration:
            self.label(diag_card, description, 13, self.muted, justify="left",
                       wraplength=355).pack(anchor="w", pady=(4, 0))
        missing_env = status.get("missing_env")
        if integration or (isinstance(missing_env, list) and missing_env):
            def show_details():
                lines = [f"Failures {failures}   ·   Warnings {warnings}", ""]
                lines.extend(f"[{str(row.get('level', '')).upper()}] {row.get('file', 'config')}: {row.get('message', '')}"
                             for row in diagnostics_rows if isinstance(row, dict))
                if isinstance(missing_env, list) and missing_env:
                    lines.extend(["", "Unset integration variables", *map(str, missing_env)])
                messagebox.showinfo("Integration details", "\n".join(lines), parent=self.root)
            self.button(diag_card, "Integration details", show_details, side=None).pack(anchor="w", pady=(8, 0))
        if not (status.get("error") or diagnostics_rows or integration or missing_env):
            signature = self._status_signature()
            if signature is not None:
                self._health_canvas = inner.master
                self._health_canvas.signature = signature
                self._empty_views["health"] = inner.master.master
        if status.get("error"):
            self.label(diag_card, "Status unavailable. Check workspace access and refresh.", 13, self.amber,
                       justify="left", wraplength=355).pack(anchor="w", pady=(8, 0))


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
            print("CyberSnipe CLI unavailable: " + _error_text(error, "CLI import failed"), file=sys.stderr)
            raise SystemExit(1) from None
        raise SystemExit(cli_main(args))
    import surface
    surface.identify()
    _load_tk()
    if sys.platform == "win32":
        import ctypes
        ctypes.windll.user32.SetProcessDPIAware()
    root = tk.Tk(baseName="cybersnipe", className="CyberSnipe")
    if args != ["--self-test"]:
        root.report_callback_exception = lambda _kind, error, _trace: desktop_error(root, error)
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
            if "cases" in app.__dict__:
                app.cases.close()
        except Exception:
            pass
        app.stop_server()


if __name__ == "__main__":
    main()
