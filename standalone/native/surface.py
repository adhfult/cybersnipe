"""Desktop presentation primitives. No UI dependencies outside Tk and the standard library."""

from functools import lru_cache
import math
import os
import sys
import time
import tkinter as tk
from tkinter import font, ttk

APP_ID = "io.github.adhfult.cybersnipe.beta"


def identify():
    """Set shell identity before Tk creates the first native window."""
    if sys.platform == "win32":
        import ctypes
        try:
            set_id = ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID
            set_id.argtypes = [ctypes.c_wchar_p]
            set_id.restype = ctypes.c_long
            if set_id(APP_ID) != 0:
                return False
        except (OSError, AttributeError):
            return False
    return True


def window_icon(root, icon):
    root.iconphoto(True, icon)
    if sys.platform != "win32":
        return

    # Tk's default icon belongs to the window class. The Windows shell can
    # query the top-level HWND directly, which exists only after mapping.
    def mapped(event):
        if event.widget is root:
            root.unbind("<Map>", binding)
            root.iconphoto(False, icon.subsample(4), icon.subsample(2), icon)

    binding = root.bind("<Map>", mapped, add="+")


def motion_enabled():
    if os.environ.get("CYBERSNIPE_REDUCED_MOTION") == "1":
        return False
    if sys.platform == "win32":
        import ctypes
        enabled = ctypes.c_int()
        # SPI_GETCLIENTAREAANIMATION follows Windows accessibility preferences.
        if ctypes.windll.user32.SystemParametersInfoW(0x1042, 0, ctypes.byref(enabled), 0):
            return bool(enabled.value)
    return True


def typography(root):
    available = {name.casefold(): name for name in font.families(root)}
    options = ("Segoe UI Variable Text", "Segoe UI", "Geist", "Inter", "SF Pro Text", "Helvetica Neue", "DejaVu Sans")
    family = next((available[name.casefold()] for name in options if name.casefold() in available),
                  font.nametofont("TkDefaultFont").actual("family"))
    for name in ("TkDefaultFont", "TkTextFont", "TkMenuFont"):
        font.nametofont(name).configure(family=family, size=-14)
    return family


def theme(ui):
    if ui.light:
        ui.page, ui.card, ui.soft, ui.edge = "#edf0fa", "#ffffff", "#eef0fa", "#dce0f4"
        ui.fg, ui.muted, ui.green, ui.blue = "#1c2035", "#555e78", "#00755b", "#5641cc"
        ui.amber, ui.red, ui.chip = "#8a4a00", "#b12949", "#e9e5ff"
        ui.accent, ui.active_text, ui.hover = "#6147db", "#ffffff", "#5136cb"
    else:
        ui.page, ui.card, ui.soft, ui.edge = "#10121e", "#1c2032", "#2b3047", "#3c435f"
        ui.fg, ui.muted, ui.green, ui.blue = "#f6f5ff", "#b5bcd4", "#68e7c4", "#b3a6ff"
        ui.amber, ui.red, ui.chip = "#ffcb8b", "#ff99aa", "#343053"
        ui.accent, ui.active_text, ui.hover = "#ad9aff", "#191534", "#c5b8ff"
    style = ui.style
    style.configure("TCombobox", padding=5, arrowsize=12, foreground=ui.fg, arrowcolor=ui.muted,
                    background=ui.soft, bordercolor=ui.edge, lightcolor=ui.soft, darkcolor=ui.soft)
    style.map("TCombobox", fieldbackground=[("readonly", ui.soft)], foreground=[("readonly", ui.fg)],
              selectbackground=[("readonly", ui.soft)], selectforeground=[("readonly", ui.fg)])
    style.configure("Vertical.TScrollbar", troughcolor=ui.card, background=ui.edge,
                    bordercolor=ui.card, lightcolor=ui.edge, darkcolor=ui.edge, arrowcolor=ui.muted,
                    arrowsize=11, width=11)
    style.map("Vertical.TScrollbar", background=[("active", ui.muted)])


@lru_cache(maxsize=256)
def rgb(color):
    return bytes.fromhex(color[1:])


def mix(a, b, weight):
    return bytes(round(x + weight * (y - x)) for x, y in zip(a, b))


def ppm(master, width, height, pixels):
    return tk.PhotoImage(master=master, data=f"P6\n{width} {height}\n255\n".encode() + pixels, format="PPM")


@lru_cache(maxsize=32)
def _mask(radius):
    return tuple(tuple(min(1, max(0, radius + .5 - math.hypot(radius - x - .5, radius - y - .5)))
                       for x in range(radius)) for y in range(radius))


@lru_cache(maxsize=64)
def _corner_pixels(outer, inner, radius, side):
    mask = _mask(radius)
    rows = mask[::-1] if side & 2 else mask
    return b"".join(mix(rgb(outer), rgb(inner), a) for row in rows
                    for a in (row[::-1] if side & 1 else row))


def _photo(master, factory, *args):
    """Share common sizes and colors only within the owning Tk interpreter."""
    root = master._root()
    if not hasattr(root, "_surface_photo"):
        @lru_cache(maxsize=128)
        def render(draw, *params):
            return draw(root, *params)
        root._surface_photo = render
    return root._surface_photo(factory, *args)


def _corner(root, outer, inner, radius, side):
    return ppm(root, radius, radius, _corner_pixels(outer, inner, radius, side))


def corners(frame, outer, radius=16):
    inner = frame.cget("background")
    for side, anchor in enumerate(("nw", "ne", "sw", "se")):
        photo = _photo(frame, _corner, outer, inner, radius, side)
        corner = tk.Label(frame, image=photo, bd=0, padx=0, pady=0, highlightthickness=0)
        corner.image = photo
        corner.place(relx=side & 1, rely=side >> 1, anchor=anchor, bordermode="outside")


def card(parent, color, radius=17, **kw):
    frame = tk.Frame(parent, bg=color, **kw)
    corners(frame, parent.cget("background"), radius)
    return frame


@lru_cache(maxsize=128)
def _pill_edges(height, outer, fill, inset):
    """Buttons of different widths share the same antialiased ends."""
    out, inside = rgb(outer), rgb(fill)
    rows = []
    for weights in _mask(height // 2 - inset):
        edge = [mix(out, inside, a) if 0 < a < 1 else inside if a else out for a in weights]
        rows.append((out * inset + b"".join(edge), b"".join(reversed(edge)) + out * inset))
    return rows


def _pill(master, width, height, outer, fill, inset):
    middle = rgb(fill) * (width - height)
    top = [rgb(outer) * width] * inset
    top.extend(left + middle + right for left, right in _pill_edges(height, outer, fill, inset))
    return ppm(master, width, height, b"".join(top + top[::-1]))


class Pill(tk.Label):
    """A fixed hit target with interruptible hover, press and focus feedback."""

    def __init__(self, ui, parent, title, action, primary=False, enabled=True, compact=False):
        if not hasattr(ui, "button_font"):
            ui.button_font = font.Font(root=ui.root, family=ui.family, size=-13, weight="bold")
        self.face = ui.button_font
        self.outer = parent.cget("background")
        self.neutral = ui.card if self.outer == ui.soft or (ui.light and self.outer == ui.page) else ui.soft
        self.base = ui.accent if primary and enabled else self.neutral
        self.hover = ui.hover if primary else ui.edge
        self.motion = ui.motion
        self.height = 34 if compact else 38
        self.value = self.velocity = self.target = 0.0
        self.job = None
        self.pressed = False
        self.action = action
        self.pad = 26 if compact else 32
        width = max(self.height, self.face.measure(title) + self.pad)
        self.photo = _photo(parent, _pill, width, self.height, self.outer, self.base, 1)
        super().__init__(parent, text=title, image=self.photo, compound="center", width=width,
                         height=self.height, font=self.face, bg=self.outer, padx=0, pady=0, bd=0,
                         fg=(ui.active_text if primary else ui.fg) if enabled else ui.muted,
                         takefocus=enabled, highlightthickness=0, cursor="hand2" if enabled else "")
        self.bind("<Configure>", lambda event: self.paint(event.width))
        if enabled:
            self.bind("<Enter>", lambda _: self.aim(1))
            self.bind("<Leave>", lambda _: self.aim(0))
            self.bind("<FocusIn>", lambda _: self.aim(1))
            self.bind("<FocusOut>", lambda _: self.aim(0))
            self.bind("<ButtonPress-1>", self.press)
            self.bind("<ButtonRelease-1>", self.release)
            for key in ("<Return>", "<space>"):
                self.bind(key, lambda _: action())
            self.bind("<Destroy>", self.cleanup)

    def select(self, ui, active):
        """Switch a navigation tab in place, keeping focus and hover feedback."""
        self.base = ui.accent if active else self.neutral
        self.hover = ui.hover if active else ui.edge
        self.configure(fg=ui.active_text if active else ui.fg)
        self.paint()

    def configure(self, cnf=None, **kw):
        if "text" in kw:
            kw["width"] = max(self.height, self.face.measure(kw["text"]) + self.pad)
        return super().configure(cnf, **kw)

    def cleanup(self, _):
        if self.job is not None:
            self.after_cancel(self.job)
            self.job = None

    def press(self, _):
        self.pressed = True
        self.paint()

    def release(self, event):
        pressed, self.pressed = self.pressed, False
        self.paint()
        if pressed and 0 <= event.x < self.winfo_width() and 0 <= event.y < self.winfo_height():
            self.action()

    def paint(self, width=None):
        width = max(self.height, width if width is not None else self.winfo_width())
        fill = mix(rgb(self.base), rgb(self.hover), min(1, max(0, self.value)))
        inset = 3 if self.pressed else 0 if self.value > .5 else 1
        photo = _photo(self, _pill, width, self.height, self.outer, "#" + fill.hex(), inset)
        if photo is not self.photo:
            self.photo = photo
            super().configure(image=photo)

    def aim(self, target):
        self.target = target
        if not self.motion:
            self.value = target
            self.paint()
        elif self.job is None and self.value != target:
            self.last = time.monotonic()
            self.job = self.after(12, self.tick)

    def tick(self):
        # Critically damped response. An interrupted tween retains its current velocity.
        now = time.monotonic()
        dt, self.last = now - self.last, now
        distance = self.value - self.target
        decay = math.exp(-38 * dt)
        speed = self.velocity + 38 * distance
        self.value = self.target + (distance + speed * dt) * decay
        self.velocity = (self.velocity - 38 * speed * dt) * decay
        if abs(self.value - self.target) < .006 and abs(self.velocity) < .3:
            self.value, self.velocity, self.job = self.target, 0, None
        else:
            self.job = self.after(15, self.tick)
        self.paint()


class FormDraft:
    """Keep only unsaved edits while a settings form is rebuilt in this window."""

    def __init__(self):
        self.edits = {}
        self.bindings = {}
        self.baselines = {}

    def attach(self, key, field, changed):
        if isinstance(field, tk.Variable):
            variable = field
        else:
            variable = tk.StringVar(master=field, value=field.get())
            field.configure(textvariable=variable)
        self.baselines[key] = variable.get()
        if key in self.edits:
            variable.set(self.edits[key])

        def track(*_):
            value = variable.get()
            if value == self.baselines.get(key):
                self.edits.pop(key, None)
            else:
                self.edits[key] = value
            changed()

        self.bindings[key] = (variable, variable.trace_add("write", track))

    def detach(self):
        for variable, token in self.bindings.values():
            variable.trace_remove("write", token)
        self.bindings.clear()
        self.baselines.clear()

    def saved(self, section):
        for key, (variable, _token) in self.bindings.items():
            if key[0] == section:
                self.baselines[key] = variable.get()
                self.edits.pop(key, None)


class Scroll:
    """Accumulate wheel distance on this window only, leaving nested editors alone."""

    def __init__(self, win, motion):
        self.canvas = self.job = None
        self.motion = motion
        for key in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
            win.bind(key, self.wheel, add="+")

    def attach(self, canvas):
        self.cancel()
        self.canvas = canvas
        canvas.configure(yscrollincrement=1)
        canvas.bind("<Destroy>", self.detach, add="+")

    def detach(self, event):
        if event.widget is self.canvas:
            self.cancel()
            self.canvas = None

    def cancel(self):
        if self.job is not None:
            self.canvas.after_cancel(self.job)
            self.job = None
        self.remaining = 0

    def wheel(self, event):
        widget = event.widget
        if isinstance(widget, tk.Text) and widget["state"] == "disabled" and widget.yview() == (0.0, 1.0):
            widget = widget.master
        while widget is not self.canvas:
            if widget is None or isinstance(widget, (tk.Text, tk.Listbox, ttk.Combobox)):
                return
            widget = getattr(widget, "master", None)
        if self.canvas is None:
            return
        if event.num in (4, 5):
            pixels = -48 if event.num == 4 else 48
        else:
            pixels = -event.delta * (8 if sys.platform == "darwin" else .4)
        if not self.motion:
            self.canvas.yview_scroll(round(pixels), "units")
            return
        if self.remaining * pixels < 0:
            self.cancel()
        self.remaining += pixels
        if self.job is None:
            self.last = time.monotonic() - .015
            self.tick()

    def tick(self):
        # Keep the same easing duration even if the window misses a frame.
        now = time.monotonic()
        delta = round(self.remaining * (1 - math.exp(-30 * (now - self.last))))
        self.last = now
        if not delta:
            delta = round(self.remaining)
        self.canvas.yview_scroll(delta, "units")
        self.remaining -= delta
        self.job = self.canvas.after(15, self.tick) if abs(self.remaining) >= .5 else None


def brand(ui, parent):
    ui.label(parent, "", image=ui.logo).pack(side="left")
    ui.label(parent, "CyberSnipe", 20, weight="bold").pack(side="left", padx=(10, 9))
    badge = card(parent, ui.chip, radius=10, padx=10, pady=4)
    badge.pack(side="left")
    ui.label(badge, "Beta", 12, ui.blue, "bold").pack()


def landscape(ui, parent, title, caption, *, height=118, width=1):
    """Keep the landscape at its original scale and extend the solid sky to the left."""
    sky = tk.Canvas(parent, width=width, height=height, highlightthickness=0, bd=0, bg="#101935")
    scene = sky.create_image(0, 0, anchor="se", image=ui.scene)
    sky.create_text(28, height // 2 - 16, anchor="w", text=title,
                    font=(ui.family, -28, "bold"), fill="#fafaff")
    sky.create_text(29, height // 2 + 21, anchor="w", text=caption,
                    font=(ui.family, -15), fill="#d6dbf7")
    outer = parent.cget("background")
    # Only mask the outside of each arc. The image shows through on the inside.
    corners = []
    for dx in (1, -1):
        for dy in (1, -1):
            arc = [(dx * 18 * (1 - math.cos(t / 10)),
                    dy * 18 * (1 - math.sin(t / 10))) for t in range(17)]
            item = sky.create_polygon([(0, 0), *arc], fill=outer, outline=outer)
            corners.append((item, dx, dy))

    # Animate the scenery only on navigation. Status refreshes stay still.
    drift = 18 if ui.motion and getattr(ui, "entering_page", False) else 0
    start = time.monotonic()
    job = None

    def settle():
        nonlocal drift, job
        remaining = max(0, 1 - (time.monotonic() - start) / .32)
        drift = round(18 * remaining ** 3)
        position(sky.winfo_width(), sky.winfo_height())
        job = sky.after(16, settle) if drift else None

    def position(w, h):
        sky.coords(scene, w + drift, h + max(0, 140 - h))

    def resize(event):
        position(event.width, event.height)
        for item, dx, dy in corners:
            x, y = sky.coords(item)[:2]
            sky.move(item, (event.width if dx < 0 else 0) - x, (event.height if dy < 0 else 0) - y)

    sky.bind("<Configure>", resize)
    if drift:
        job = sky.after(16, settle)
        sky.bind("<Destroy>", lambda _: sky.after_cancel(job) if job else None)
    return sky


# Each path is drawn inside the same 32-pixel tile.
_ICONS = {
    "folder": [(7, 11, 7, 9, 14, 9, 16, 11, 25, 11, 25, 23, 7, 23, 7, 11), (7, 14, 25, 14)],
    "layers": [(6, 12, 16, 7, 26, 12, 16, 17, 6, 12), (7, 16, 16, 21, 25, 16), (7, 20, 16, 25, 25, 20)],
    "pulse": [(5, 17, 10, 17, 14, 7, 18, 25, 22, 14, 24, 17, 27, 17)],
    "shield": [(16, 6, 24, 9, 24, 16, 22, 21, 16, 26, 10, 21, 8, 16, 8, 9, 16, 6)],
    "list": [(8, 10, 9, 10), (8, 16, 9, 16), (8, 22, 9, 22),
             (14, 10, 24, 10), (14, 16, 24, 16), (14, 22, 21, 22)],
    "report": [(9, 7, 19, 7, 24, 12, 24, 25, 9, 25, 9, 7), (19, 7, 19, 12, 24, 12),
               (13, 16, 20, 16), (13, 20, 18, 20)],
    "key": [(15, 17, 7, 25, 7, 20), (11, 21, 14, 24)],
}


def heading(ui, parent, title, symbol):
    row = tk.Frame(parent, bg=ui.card)
    row.pack(fill="x", pady=(0, 8))
    ink = ui.blue
    tile = card(row, ui.chip, radius=10, padx=5, pady=5)
    tile.pack(side="left", padx=(0, 10))
    icon = tk.Canvas(tile, width=22, height=22, bg=tile["bg"], highlightthickness=0)
    icon.pack()
    for points in _ICONS[symbol]:
        icon.create_line(*(n - 5 for n in points), fill=ink, width=2, capstyle="round", joinstyle="round")
    if symbol == "key":
        icon.create_oval(9, 2, 20, 13, width=2, outline=ink)
    ui.label(row, title, 17, weight="bold").pack(side="left")
    return row


def stats(ui, parent, items, refs=None):
    """Render a row of metric cards, optionally recording value labels for in-place updates."""
    grid = tk.Frame(parent, bg=ui.page)
    grid.pack(fill="x", pady=(0, 14))
    for index, (name, value, color) in enumerate(items):
        grid.columnconfigure(index, weight=1, uniform="stat")
        cell = ui.card_frame(grid, padx=17, pady=13)
        cell.grid(row=0, column=index, sticky="nsew", padx=(12 if index else 0, 0))
        ui.label(cell, name, 13, ui.muted).pack(anchor="w")
        value_label = ui.label(cell, value, 21, color, "bold", wraplength=170, justify="left")
        value_label.pack(anchor="w", pady=(4, 0))
        if isinstance(refs, dict):
            refs[name] = value_label


def onboarding(ui):
    top = tk.Frame(ui.panel, bg=ui.page)
    top.pack(fill="x", padx=30, pady=(22, 0))
    brand(ui, top)
    ui.button(top, "About & Feedback", ui.about)
    ui.button(top, "Setup guide", ui.guide)
    ui.button(top, "Dark mode" if ui.light else "Light mode", ui.switch)
    center = tk.Frame(ui.panel, bg=ui.page)
    center.pack(expand=True, fill="both", padx=36, pady=(14, 34))
    center.columnconfigure(0, weight=1)
    center.rowconfigure(0, weight=1)
    sheet = card(center, ui.card, radius=26, padx=16, pady=16)
    sheet.grid(row=0, column=0)
    landscape(ui, sheet, "Welcome to CyberSnipe", "Choose a home for your workspace.",
              width=748, height=148).pack()
    content = tk.Frame(sheet, bg=ui.card)
    content.pack(fill="x", padx=17, pady=(22, 14))
    ui.label(content, "Workspace folder", 18, weight="bold").pack(anchor="w")
    ui.label(content, "Keep settings and evidence together in a private folder on this computer.",
             14, ui.muted).pack(anchor="w", pady=(5, 15))
    row = card(content, ui.soft, 16, padx=14, pady=12)
    row.pack(fill="x")
    ui.button(row, "Choose folder", ui._choose_folder)
    icon = tk.Canvas(row, bg=ui.soft, width=34, height=36, highlightthickness=0)
    icon.pack(side="left", padx=(0, 12))
    icon.create_polygon(3, 8, 13, 8, 16, 11, 29, 11, 29, 27, 3, 27,
                        fill=ui.chip, outline=ui.blue, width=2, joinstyle="round")
    icon.create_line(3, 15, 29, 15, fill=ui.blue, width=2)
    path = str(ui.workspace)
    box = tk.Frame(row, bg=ui.soft)
    box.pack(fill="x", expand=True)
    title = ui.workspace.name or path
    ui.label(box, title if len(title) <= 38 else title[:36] + "…", 14, weight="bold").pack(anchor="w")
    ui.label(box, path if len(path) <= 59 else "…" + path[-57:], 13, ui.muted).pack(anchor="w", pady=(3, 0))
    if ui._onboarding_error:
        ui.label(content, ui._onboarding_error, 13, ui.red, wraplength=685, justify="left").pack(anchor="w", pady=(10, 0))
    actions = tk.Frame(content, bg=ui.card)
    actions.pack(fill="x", pady=(22, 0))
    ui.button(actions, "Create workspace", ui._initialize_current, True)
    ui.label(actions, "Existing files are kept. Nothing starts automatically.", 13, ui.muted,
             wraplength=410, justify="left").pack(side="left")


def help_window(ui, topics):
    from case_dialogs import Sheet
    sheet = Sheet(ui, "CyberSnipe  ·  Setup guide", height=421)

    def show(index):
        sheet.clear()
        for i, (name, _, _) in enumerate(topics):
            ui.button(sheet.nav, name, lambda i=i: show(i), primary=i == index,
                      side="left", padx=(0, 5))
        _, title, sections = topics[index]
        sheet.text(title, title=True)
        for heading, copy in sections:
            sheet.text(heading, accent=True)
            sheet.text(copy)
        if index + 1 < len(topics):
            sheet.action("Next", lambda: show(index + 1), True)
        sheet.action("Done", sheet.win.destroy, index == len(topics) - 1)
        ui.label(sheet.footer, f"{index+1} of {len(topics)}", 13, ui.muted).pack(side="left", padx=10)

    show(0)
