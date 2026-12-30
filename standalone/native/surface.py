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


def corners(frame, outer, radius=16):
    """Soften a padded panel without putting its contents in a second layout manager."""
    inner = rgb(frame.cget("background"))
    mask = _mask(radius)
    for side, anchor in enumerate(("nw", "ne", "sw", "se")):
        rows = mask[::-1] if side & 2 else mask
        pixels = b"".join(mix(rgb(outer), inner, a) for row in rows
                          for a in (row[::-1] if side & 1 else row))
        photo = ppm(frame, radius, radius, pixels)
        corner = tk.Label(frame, image=photo, bd=0, padx=0, pady=0, highlightthickness=0)
        corner.image = photo
        corner.place(relx=side & 1, rely=side >> 1, anchor=anchor, bordermode="outside")


def card(parent, color, radius=17, **kw):
    frame = tk.Frame(parent, bg=color, **kw)
    corners(frame, parent.cget("background"), radius)
    return frame


def _pill(master, width, height, outer, fill, inset):
    radius = (height - 2 * inset) // 2
    out, inside = rgb(outer), rgb(fill)
    middle = inside * (width - height)
    top = [out * width] * inset
    for weights in _mask(radius):
        edge = [mix(out, inside, a) if 0 < a < 1 else inside if a else out for a in weights]
        top.append(out * inset + b"".join(edge) + middle + b"".join(reversed(edge)) + out * inset)
    return ppm(master, width, height, b"".join(top + top[::-1]))


class Pill(tk.Label):
    """A fixed hit target with interruptible hover, press and focus feedback."""

    def __init__(self, ui, parent, title, action, primary=False, enabled=True, compact=False):
        self.face = font.Font(root=ui.root, family=ui.family, size=-13, weight="bold")
        self.base = ui.accent if primary else ui.soft
        self.hover = ui.hover if primary else ui.edge
        self.outer = parent.cget("background")
        self.motion = ui.motion
        self.height = 34 if compact else 38
        self.value = self.velocity = self.target = 0.0
        self.job = None
        self.pressed = False
        self.action = action
        self.pad = 26 if compact else 32
        width = max(self.height, self.face.measure(title) + self.pad)
        self.photo = _pill(parent, width, self.height, self.outer, self.base, 1)
        super().__init__(parent, text=title, image=self.photo, compound="center", width=width,
                         height=self.height, font=self.face, bg=self.outer, padx=0, pady=0, bd=0,
                         fg=(ui.active_text if primary else ui.fg) if enabled else ui.muted,
                         takefocus=enabled, highlightthickness=0, cursor="hand2" if enabled else "")
        if enabled:
            self.bind("<Configure>", lambda _: self.paint())
            self.bind("<Enter>", lambda _: self.aim(1))
            self.bind("<Leave>", lambda _: self.aim(0))
            self.bind("<FocusIn>", lambda _: self.aim(1))
            self.bind("<FocusOut>", lambda _: self.aim(0))
            self.bind("<ButtonPress-1>", self.press)
            self.bind("<ButtonRelease-1>", self.release)
            for key in ("<Return>", "<space>"):
                self.bind(key, lambda _: action())
            self.bind("<Destroy>", self.cleanup)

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

    def paint(self):
        width = max(self.height, self.winfo_width())
        fill = mix(rgb(self.base), rgb(self.hover), min(1, max(0, self.value)))
        inset = 3 if self.pressed else 0 if self.value > .5 else 1
        self.photo = _pill(self, width, self.height, self.outer, "#" + fill.hex(), inset)
        super().configure(image=self.photo)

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
            self.tick()

    def tick(self):
        delta = round(self.remaining * .36)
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


def onboarding(ui):
    top = tk.Frame(ui.panel, bg=ui.page)
    top.pack(fill="x", padx=30, pady=(22, 0))
    brand(ui, top)
    ui.button(top, "Setup guide", ui.guide)
    ui.button(top, "Dark mode" if ui.light else "Light mode", ui.switch)
    center = tk.Frame(ui.panel, bg=ui.page)
    center.pack(expand=True, fill="both", padx=36, pady=(14, 34))
    center.columnconfigure(0, weight=1)
    center.rowconfigure(0, weight=1)
    sheet = card(center, ui.card, radius=26, padx=16, pady=16)
    sheet.grid(row=0, column=0)
    art = tk.Canvas(sheet, width=748, height=148, highlightthickness=0, bg="#101935")
    art.pack()
    art.create_image(-100, 0, anchor="nw", image=ui.scene)
    art.create_text(28, 53, anchor="w", text="Welcome to CyberSnipe",
                    font=(ui.family, -29, "bold"), fill="#fafaff")
    art.create_text(28, 96, anchor="w", text="Choose a home for your workspace.",
                    font=(ui.family, -16), fill="#d6dbf7")
    # Mask only the outside of each arc so the underlying sky stays visible.
    for x, dx in ((0, 1), (748, -1)):
        for y, dy in ((0, 1), (148, -1)):
            arc = [(x + dx * 17 * (1 - math.cos(t / 10)),
                    y + dy * 17 * (1 - math.sin(t / 10))) for t in range(17)]
            art.create_polygon([(x, y), *arc], fill=ui.card, outline=ui.card)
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
