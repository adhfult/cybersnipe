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
    if sys.platform == "darwin":
        return not _mac_reduce_motion()
    if sys.platform == "win32":
        import ctypes
        enabled = ctypes.c_int()
        # SPI_GETCLIENTAREAANIMATION follows Windows accessibility preferences.
        if ctypes.windll.user32.SystemParametersInfoW(0x1042, 0, ctypes.byref(enabled), 0):
            return bool(enabled.value)
    return True


def _mac_reduce_motion():
    """Read AppKit's effective Reduce Motion setting on the Tk main thread."""
    import ctypes as c

    try:
        # Tk already loaded AppKit. Use the public NSWorkspace API, without
        # launching a defaults subprocess or requiring PyObjC in the desktop.
        objc = c.CDLL("/usr/lib/libobjc.A.dylib")
        for lookup in (objc.objc_getClass, objc.sel_registerName):
            lookup.argtypes = [c.c_char_p]
            lookup.restype = c.c_void_p
        workspace = objc.objc_getClass(b"NSWorkspace")
        reduced = objc.sel_registerName(b"accessibilityDisplayShouldReduceMotion")
        args = [c.c_void_p, c.c_void_p]
        objc.class_respondsToSelector.argtypes = args
        objc.class_respondsToSelector.restype = c.c_bool
        if not workspace or not objc.class_respondsToSelector(workspace, reduced):
            return False
        send = objc.objc_msgSend
        send.argtypes = args
        send.restype = c.c_void_p
        instance = send(workspace, objc.sel_registerName(b"sharedWorkspace"))
        send.restype = c.c_bool
        return bool(instance and send(instance, reduced))
    except (AttributeError, OSError):
        return False


def typography(root, size=14):
    available = {name.casefold(): name for name in font.families(root)}
    options = ("Segoe UI Variable Text", "Segoe UI", "Geist", "Inter", "SF Pro Text", "Helvetica Neue", "DejaVu Sans")
    family = next((available[name.casefold()] for name in options if name.casefold() in available), None)
    if not family:
        family = font.nametofont("TkDefaultFont", root=root).actual("family")
    for name in ("TkDefaultFont", "TkTextFont", "TkMenuFont"):
        font.nametofont(name, root=root).configure(family=family, size=-size)
    return family


# Motion is measured in seconds. A frame timer just requests the next paint.
FRAME_MS = 16
SNAPPY = 38
GLIDE = 28
RADIUS = 11


def spring(value, velocity, target, elapsed, rate=SNAPPY):
    """Exact critically damped step, including velocity when retargeted mid-flight."""
    distance = value - target
    decay = math.exp(-rate * elapsed)
    speed = velocity + rate * distance
    return (target + (distance + speed * elapsed) * decay,
            (velocity - rate * speed * elapsed) * decay)


def theme(ui):
    if ui.light:
        ui.page, ui.rail, ui.card, ui.soft, ui.edge = "#eff4f7", "#fafcfd", "#ffffff", "#e9f0f5", "#cbdbe4"
        ui.fg, ui.muted, ui.green, ui.blue = "#122335", "#4b6477", "#007353", "#036779"
        ui.amber, ui.red, ui.chip = "#894707", "#b22646", "#d5f5ed"
        ui.accent, ui.active_text, ui.hover = "#006953", "#ffffff", "#005443"
    else:
        ui.page, ui.rail, ui.card, ui.soft, ui.edge = "#0a1019", "#101925", "#152130", "#223246", "#354c60"
        ui.fg, ui.muted, ui.green, ui.blue = "#f1f7fd", "#a7bbcd", "#63e6b8", "#79dcec"
        ui.amber, ui.red, ui.chip = "#ffcd8a", "#ff9faa", "#183b40"
        ui.accent, ui.active_text, ui.hover = "#64e6c6", "#082922", "#97f5d9"
    if getattr(ui, "contrast", False):
        if ui.light:
            ui.page, ui.rail, ui.card, ui.soft, ui.edge = "#ffffff", "#ffffff", "#ffffff", "#edf1fa", "#8292a2"
            ui.fg, ui.muted, ui.green, ui.blue = "#000000", "#182436", "#005133", "#003d89"
            ui.amber, ui.red, ui.chip = "#753700", "#99001d", "#dbeafa"
            ui.accent, ui.active_text, ui.hover = "#00356b", "#ffffff", "#00172e"
        else:
            ui.page, ui.rail, ui.card, ui.soft, ui.edge = "#000000", "#000000", "#090e17", "#182432", "#64768a"
            ui.fg, ui.muted, ui.green, ui.blue = "#ffffff", "#e3edff", "#70ffc6", "#8ff5ff"
            ui.amber, ui.red, ui.chip = "#ffe46b", "#ffb9be", "#14354c"
            ui.accent, ui.active_text, ui.hover = "#90f5ff", "#000000", "#ffffff"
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
    out, inside = rgb(outer), rgb(inner)
    return b"".join((inside if a == 1 else out if a == 0 else mix(out, inside, a)) for row in rows
                    for a in (row[::-1] if side & 1 else row))


def _photo(master, factory, *args):
    """Share common sizes and colors only within the owning Tk interpreter."""
    root = master._root()
    if not hasattr(root, "_surface_photo"):
        @lru_cache(maxsize=64)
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
    for weights in _mask(RADIUS - inset):
        edge = [mix(out, inside, a) if 0 < a < 1 else inside if a else out for a in weights]
        rows.append((out * inset + b"".join(edge), b"".join(reversed(edge)) + out * inset))
    flat = inside * (RADIUS - inset)
    rows.extend([(out * inset + flat, flat + out * inset)] * (height // 2 - RADIUS))
    return rows


def _pill(master, width, height, outer, fill, inset):
    middle = rgb(fill) * (width - RADIUS * 2)
    top = [rgb(outer) * width] * inset
    top.extend(left + middle + right for left, right in _pill_edges(height, outer, fill, inset))
    return ppm(master, width, height, b"".join(top + top[::-1]))


class Pill(tk.Label):
    """A fixed hit target with interruptible hover, press and focus feedback."""

    def __init__(self, ui, parent, title, action, primary=False, enabled=True, compact=False):
        if not hasattr(ui, "button_font"):
            ui.button_font = font.Font(root=ui.root, family=ui.family, size=-ui.px(13), weight="bold")
        self.face = ui.button_font
        self.outer = parent.cget("background")
        neutral = ui.card if self.outer == ui.soft or (ui.light and self.outer == ui.page) else ui.soft
        self.base = ui.accent if primary and enabled else neutral
        self.hover = ui.hover if primary else ui.edge
        self.motion = ui.motion
        self.height = (34 if compact else 38) + 2 * (ui.px(13) - 13)
        self.value = self.velocity = self.target = 0.0
        self.job = None
        self.pressed = False
        self.action = action
        self.pad = 22 if compact or ui.scale > 100 else 28
        width = max(self.height, self.face.measure(title) + self.pad)
        self._appearance = width, self.base, 1
        self.photo = _photo(parent, _pill, width, self.height, self.outer, self.base, 1)
        super().__init__(parent, text=title, image=self.photo, compound="center", width=width,
                         height=self.height, font=self.face, bg=self.outer, padx=0, pady=0, bd=0,
                         fg=(ui.active_text if primary else ui.fg) if enabled else ui.muted,
                         takefocus=enabled, highlightthickness=1, highlightcolor=ui.accent,
                         highlightbackground=self.outer, cursor="hand2" if enabled else "")
        self.bind("<Configure>", lambda event: self.paint(event.width - 2))
        if enabled:
            self.bind("<Enter>", lambda _: self.aim(1))
            self.bind("<Leave>", lambda _: self.aim(0))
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
        self.focus_set()
        self.pressed = True
        self.paint()

    def release(self, event):
        pressed, self.pressed = self.pressed, False
        self.paint()
        if pressed and 0 <= event.x < self.winfo_width() and 0 <= event.y < self.winfo_height():
            self.action()

    def paint(self, width=None):
        width = self._appearance[0] if width is None else max(self.height, width)
        fill = self.base if self.value <= 0 else self.hover
        if 0 < self.value < 1:
            fill = "#" + mix(rgb(self.base), rgb(self.hover), self.value).hex()
        inset = 2 if self.pressed else 0 if self.value > .5 else 1
        # Ignore moves and the identical final frames of a settling spring.
        if (width, fill, inset) != self._appearance:
            self._appearance = width, fill, inset
            # Intermediate spring colors are rarely reused. Retain only the
            # current frame, sharing the normal resting image across buttons.
            if self.value == 0 and not self.pressed:
                self.photo = _photo(self, _pill, width, self.height, self.outer, fill, inset)
            else:
                self.photo = _pill(self, width, self.height, self.outer, fill, inset)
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
        now = time.monotonic()
        self.value, self.velocity = spring(self.value, self.velocity, self.target, now - self.last)
        self.last = now
        if abs(self.value - self.target) < .006 and abs(self.velocity) < .3:
            self.value, self.velocity, self.job = self.target, 0, None
        else:
            self.job = self.after(FRAME_MS, self.tick)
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
        win.bind("<FocusIn>", self.reveal, add="+")
        for key, step in (("<Prior>", -1), ("<Next>", 1)):
            win.bind(key, lambda event, n=step: self.page(event, n), add="+")
        for key in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
            win.bind(key, self.wheel, add="+")

    def attach(self, canvas):
        self.cancel()
        self.canvas = canvas
        canvas.configure(yscrollincrement=1)
        canvas.bind("<Destroy>", self.detach, add="+")
        canvas.bind("<Unmap>", lambda _: self.cancel(), add="+")

    def detach(self, event):
        if event.widget is self.canvas:
            self.cancel()
            self.canvas = None

    def cancel(self):
        if self.job is not None:
            self.canvas.after_cancel(self.job)
            self.job = None
        self.remaining = 0

    def reveal(self, event):
        """Keep keyboard traversal in view without moving the page for pointer clicks."""
        canvas, control = self.canvas, event.widget
        if not canvas or not isinstance(control, (tk.Label, tk.Entry, tk.Checkbutton, ttk.Combobox)):
            return
        if getattr(control, "pressed", False) or not str(control).startswith(str(canvas) + "."):
            return
        if not control.winfo_ismapped():
            return
        offset = control.winfo_rooty() - canvas.winfo_rooty()
        overflow = offset + control.winfo_height() - canvas.winfo_height()
        if offset < 0 or overflow > 0:
            self.cancel()
            canvas.yview_scroll(offset - 12 if offset < 0 else overflow + 12, "units")

    def page(self, event, step):
        if self.canvas and not isinstance(event.widget, (tk.Text, tk.Listbox, tk.Entry, ttk.Combobox)):
            self.cancel()
            self.canvas.yview_scroll(step, "pages")
            return "break"

    def wheel(self, event):
        widget = event.widget
        if isinstance(widget, tk.Text) and widget["state"] == "disabled" and widget.yview() == (0.0, 1.0):
            widget = widget.master
        while widget is not self.canvas:
            if widget is None or isinstance(widget, (tk.Text, tk.Listbox, ttk.Combobox)):
                return
            widget = getattr(widget, "master", None)
        if self.canvas is None or self.canvas.yview() == (0.0, 1.0):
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
        first, last = self.canvas.yview()
        self.remaining -= delta
        if (first <= 0 and delta < 0) or (last >= 1 and delta > 0):
            self.remaining = 0
        self.job = self.canvas.after(FRAME_MS, self.tick) if abs(self.remaining) >= .5 else None


def brand(ui, parent):
    ui.label(parent, "", image=ui.logo).pack(side="left")
    ui.label(parent, "CyberSnipe", 20, weight="bold").pack(side="left", padx=(10, 9))
    badge = card(parent, ui.chip, radius=10, padx=10, pady=4)
    badge.pack(side="left")
    ui.label(badge, "Beta", 12, ui.blue, "bold").pack()


_ARC = [(18 * (1 - math.cos(t / 10)), 18 * (1 - math.sin(t / 10))) for t in range(17)]


def landscape(ui, parent, title, caption, *, height=118, width=1):
    """Keep the landscape at its original scale and extend the solid sky to the left."""
    sky = tk.Canvas(parent, width=width, height=height, highlightthickness=0, bd=0, bg="#101935")
    scene = sky.create_image(0, 0, anchor="se", image=ui.scene)
    sky.create_text(28, height // 2 - 16, anchor="w", text=title, tags="copy",
                    font=(ui.family, -28, "bold"), fill="#fafaff")
    sky.create_text(29, height // 2 + 21, anchor="w", text=caption, tags="copy",
                    font=(ui.family, -15), fill="#d6dbf7")
    outer = parent.cget("background")
    # Only mask the outside of each arc. The image shows through on the inside.
    corners = []
    for dx in (1, -1):
        for dy in (1, -1):
            arc = [(dx * x, dy * y) for x, y in _ARC]
            item = sky.create_polygon([(0, 0), *arc], fill=outer, outline=outer)
            corners.append((item, dx, dy))

    # The large backdrop only moves on navigation, separately from the bird.
    scene_position = None
    drift = 18 if ui.motion and getattr(ui, "entering_page", False) else 0
    last = time.monotonic()
    velocity = 0
    job = None

    def settle():
        nonlocal drift, velocity, job, last
        now = time.monotonic()
        drift, velocity = spring(drift, velocity, 0, now - last, GLIDE)
        last = now
        if drift < .25 or not sky.winfo_viewable():
            drift = 0
        position(sky.winfo_width(), sky.winfo_height())
        job = sky.after(FRAME_MS, settle) if drift else None

    def position(w, h):
        nonlocal scene_position
        target = w + round(drift), max(h, 140)
        if target != scene_position:
            sky.coords(scene, *target)
            scene_position = target

    def resize(event):
        position(event.width, event.height)
        for item, dx, dy in corners:
            x, y = sky.coords(item)[:2]
            sky.move(item, (event.width if dx < 0 else 0) - x, (event.height if dy < 0 else 0) - y)

    sky.bind("<Configure>", resize)
    if drift:
        job = sky.after(FRAME_MS, settle)
        sky.bind("<Destroy>", lambda _: sky.after_cancel(job) if job else None)
    _Flight(ui, sky, text_edge=sky.bbox("copy")[2])
    return sky


# Each path is drawn inside the same 32-pixel tile.
_ICONS = {
    "compass": [(20, 11, 17, 17, 11, 21, 15, 14, 20, 11)],
    "sliders": [(6, 11, 10, 11), (16, 11, 26, 11), (6, 21, 16, 21), (22, 21, 26, 21),
                (10, 9, 15, 9, 15, 13, 10, 13, 10, 9), (17, 19, 22, 19, 22, 23, 17, 23, 17, 19)],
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


_SECTIONS = (
    ("autonomy", "Autonomy", "compass"),
    ("findings", "Findings", "layers"),
    ("setup", "Setup", "sliders"),
    ("health", "Health", "pulse"),
    ("cases", "Cases", "folder"),
    ("go-live", "Go live", "shield"),
)


class NavItem(tk.Canvas):
    """Each focusable row shows its slice of the same sliding selection."""

    def __init__(self, rail, key, title, symbol, index):
        ui = rail.ui
        super().__init__(rail, width=1, bg=ui.rail, bd=0, highlightthickness=0,
                         takefocus=1, cursor="hand2")
        self.pack(fill="x")
        self.index = index
        self.island = self.create_image(0, 0, anchor="nw")
        self.island_y = None
        self.title = self.create_text(0, 0, text=title, tags="ink")
        for points in _ICONS[symbol]:
            self.create_line(*points, width=2, capstyle="round", joinstyle="round", tags=("icon", "ink"))
        if symbol == "compass":
            self.create_oval(6, 6, 26, 26, width=2, tags=("icon", "ring"))
        self.focus_ring = self.create_rectangle(0, 0, 0, 0, width=1, outline=ui.accent, state="hidden")
        self.base = ui.accent if key == ui.page_name else ui.muted
        self.bind("<Enter>", lambda _: self.ink(ui.fg))
        self.bind("<Leave>", lambda _: self.ink(self.base))
        self.bind("<ButtonPress-1>", lambda _: self.ink(ui.hover))
        self.bind("<FocusIn>", lambda _: self.itemconfigure(self.focus_ring, state="normal"))
        self.bind("<FocusOut>", lambda _: self.itemconfigure(self.focus_ring, state="hidden"))
        self.bind("<Up>", lambda _: rail.advance(index - 1))
        self.bind("<Down>", lambda _: rail.advance(index + 1))
        self.bind("<Home>", lambda _: rail.advance(0))
        self.bind("<End>", lambda _: rail.advance(-1))

        def activate(event):
            self.ink(self.base)
            if event.type == tk.EventType.ButtonRelease:
                if not (0 <= event.y < self.winfo_height() and 0 <= event.x < self.winfo_width()):
                    return
            self.focus_set()
            ui._show_page(key)
            return "break"

        for event in ("<ButtonRelease-1>", "<space>", "<Return>"):
            self.bind(event, activate)

    def ink(self, color):
        self.itemconfigure("ink", fill=color)
        self.itemconfigure("ring", outline=color)

    def layout(self, ui, compact, width, height, image):
        self.configure(height=height)
        self.itemconfigure(self.island, image=image)
        self.coords(self.title, width // 2 if compact else 55, height - 16 if compact else height // 2)
        self.itemconfigure(self.title, font=(ui.family, -ui.px(12 if compact else 14), "bold"),
                           anchor="center" if compact else "w")
        left, top, right, bottom = self.bbox("icon")
        self.move("icon", (width // 2 if compact else 32) - (left + right) // 2,
                  (22 if compact else height // 2) - (top + bottom) // 2)
        self.coords(self.focus_ring, 1, 1, width - 2, height - 2)
        self.ink(self.base)


class Navigation(tk.Frame):
    def __init__(self, ui, version):
        super().__init__(ui.panel, bg=ui.rail)
        self.ui = ui
        self.pack(side="left", fill="y")
        self.pack_propagate(False)
        tk.Frame(self, bg=ui.edge, width=1).pack(side="right", fill="y")
        brand_row = tk.Frame(self, bg=ui.rail)
        brand_row.pack(pady=(20, 24))
        ui.label(brand_row, "", image=ui.logo).pack(side="left")
        self.wordmark = ui.label(brand_row, "CyberSnipe", 19, weight="bold")
        ui.label(self, "Beta" if version == "beta" else "Beta  ·  " + version, 12, ui.muted).pack(side="bottom", pady=(0, 19))
        self.tabs = {key: NavItem(self, key, label, icon, i)
                     for i, (key, label, icon) in enumerate(_SECTIONS)}
        self.guide = ui.button(self, "Setup guide", ui.guide, side=None)
        self.guide.pack(side="bottom", fill="x", padx=10, pady=(0, 12))
        self.commands = ui.button(self, ui.command_label, ui.commands, side=None)
        self.commands.pack(side="bottom", fill="x", padx=10, pady=(0, 8))
        self.current = self.tabs[ui.page_name]
        self.position = self.current.index
        self.velocity = 0
        self.job = self.compact = None
        self.resize(ui.panel.winfo_width() if ui.panel.winfo_width() > 1 else ui.initial_width)
        binding = ui.panel.bind("<Configure>", lambda event: self.resize(event.width), add="+")

        def cleanup(_):
            ui.panel.unbind("<Configure>", binding)
            if self.job:
                self.after_cancel(self.job)
                self.job = None

        self.bind("<Destroy>", cleanup)

    def resize(self, width):
        compact = width < 1070
        if self.compact == compact:
            return
        self.compact = compact
        size, self.step = (self.ui.px(94), 64) if compact else (self.ui.px(188), 50)
        self.configure(width=size)
        if compact:
            self.wordmark.pack_forget()
            self.guide.configure(text="Guide")
            self.commands.configure(text="Menu")
        else:
            self.wordmark.pack(side="left", padx=(10, 0))
            self.guide.configure(text="Setup guide")
            self.commands.configure(text=self.ui.command_label)
        width = size - 1
        self.image = _photo(self, _pill, width - 20, self.step - 6, self.ui.rail, self.ui.chip, 0)
        for tab in self.tabs.values():
            tab.layout(self.ui, compact, width, self.step, self.image)
        self.paint()

    def advance(self, index):
        list(self.tabs.values())[index % len(self.tabs)].focus_set()
        return "break"

    def select(self, page):
        self.current.base = self.ui.muted
        self.current.ink(self.ui.muted)
        self.current = self.tabs[page]
        self.current.base = self.ui.accent
        self.current.ink(self.ui.accent)
        if not self.ui.motion:
            self.position = self.current.index
            self.paint()
        elif self.job is None:
            self.last = time.monotonic()
            self.job = self.after(FRAME_MS, self.tick)

    def tick(self):
        now = time.monotonic()
        end = self.current.index
        self.position, self.velocity = spring(self.position, self.velocity, end, now - self.last, GLIDE)
        self.last = now
        if abs(self.position - end) < .006 and abs(self.velocity) < .2:
            self.position, self.velocity, self.job = end, 0, None
        else:
            self.job = self.after(FRAME_MS, self.tick)
        self.paint()

    def paint(self):
        # Only the rows intersecting the selection need new coordinates.
        center = round(self.position * self.step)
        for tab in self.tabs.values():
            y = center - tab.index * self.step
            if abs(y) >= self.step:
                y = -self.step
            if y != tab.island_y:
                tab.coords(tab.island, 10, y + 3)
                tab.island_y = y


def heading(ui, parent, title, symbol):
    row = tk.Frame(parent, bg=ui.card)
    row.pack(fill="x", pady=(0, 8))
    ink = ui.blue
    icon = tk.Canvas(row, width=32, height=32, bg=ui.card, highlightthickness=0)
    icon.pack(side="left", padx=(0, 10))
    icon.tile = _photo(icon, _pill, 32, 32, ui.card, ui.chip, 0)
    icon.create_image(0, 0, anchor="nw", image=icon.tile)
    for points in _ICONS[symbol]:
        icon.create_line(*points, fill=ink, width=2, capstyle="round", joinstyle="round")
    if symbol == "key":
        icon.create_oval(14, 7, 25, 18, width=2, outline=ink)
    ui.label(row, title, 17, weight="bold").pack(side="left")
    return row


def stats(ui, parent, items, refs=None):
    # One surface for the entire strip, with no per-cell corner widgets.
    grid = ui.card_frame(parent, pady=14)
    grid.pack(fill="x", pady=(0, 14))
    dense = len(items) > 4
    inset, wrap = (14, 104) if dense else (18, 156)
    for index, (name, value, color) in enumerate(items):
        grid.columnconfigure(index, weight=1, uniform="stat")
        if index:
            tk.Frame(grid, bg=ui.edge, width=1).grid(row=0, column=index, rowspan=2, sticky="nsw", pady=2)
        caption = {"Programs tracked": "Programs", "Daily spend (USD)": "Daily spend"}.get(name, name) if dense else name
        ui.label(grid, caption, 12 if dense else 13, ui.muted, wraplength=wrap, justify="left").grid(
            row=0, column=index, sticky="w", padx=(inset, 0))
        value_label = ui.label(grid, value, 21, color, "bold", wraplength=wrap, justify="left")
        value_label.grid(row=1, column=index, sticky="nw", padx=(inset, 0), pady=(4, 0))
        if isinstance(refs, dict):
            refs[name] = value_label


# One circuit combines a near pass, a bank and a more distant return.
_CIRCUIT = 8.0


def _flight_phase(elapsed):
    """Ease into and out of the logo pose, keeping a steady speed in flight."""
    ramp = .4
    if elapsed < ramp:
        distance = elapsed ** 2 / (2 * ramp)
    elif elapsed > _CIRCUIT - ramp:
        distance = _CIRCUIT - ramp - (_CIRCUIT - elapsed) ** 2 / (2 * ramp)
    else:
        distance = elapsed - ramp / 2
    return math.tau * distance / (_CIRCUIT - ramp)


def _pose(phase, cover, left, right, height):
    """Project the faceted bird onto the sky. Wing tips trail the shoulder stroke."""
    turn, depth = math.sin(phase), math.cos(phase)
    length = math.hypot(depth, .38 * turn)
    heading, side = depth / length, .38 * turn / length
    # Two short series of wingbeats per circuit with a glide between them.
    beat = 16 * phase
    power = min(1, max(0, 1.1 + 1.25 * math.sin(2 * phase + .4)))
    stroke = power * (.5 - .5 * math.cos(beat))
    wrist = power * (.5 - .5 * math.cos(beat + .55))
    scale = (3.45 + 1.45 * depth) if cover else (.96 + .22 * depth)
    x = (left + right) / 2 + (right - left) / 2 * turn
    y = height * ((.38 if cover else .46) + .065 * depth - .105 * math.sin(2 * phase))
    y -= 1.25 * scale * wrist
    pitch = -.12 * math.cos(2 * phase)
    bank = .18 * turn

    def point(forward, down, span=0):
        return (x + scale * (forward * heading + span * side),
                y + scale * (down + forward * pitch + span * bank))

    # The two wings share a hinge but have different span and foreshortening.
    shoulder = point(4, -3)
    reach = math.sin(math.pi * stroke)
    far = point(-7 + 3 * stroke, -15 + 24 * stroke, -12 - 5 * reach)
    tip = point(-15 + 5 * stroke, -12 + 25 * stroke, 13 + 6 * reach)
    fold = point(0, -8 + 17 * wrist, 8)
    tail = point(-17, 12 + 2 * depth)
    rump = point(-7, 0, -2)
    belly = point(8, 4, 2)
    joint = point(-3, 2, 2)
    return (
        (far, point(5, -5, -2), point(-4, 2, -3)),
        (tail, rump, shoulder, point(13, -5), belly),
        (tail, point(3, 4), belly),
        (point(-11, 9), point(6, -7, -2), point(11, -7, 2), point(17, -3),
         point(9, -3, 2), point(3, 4, 3)),
        (tip, fold, shoulder, joint),
        (tip, joint, rump),
    )


class _Flight:
    """Reuse six canvas polygons. Only a visible, moving bird needs a timer."""

    def __init__(self, ui, canvas, *, cover=False, text_edge=0):
        self.ui, self.canvas, self.cover = ui, canvas, cover
        self.text_edge = text_edge
        self.job = None
        self.bounds = None
        self.clipped = self.obscured = False
        self.show_hint = False
        self.last_pose = None
        self.parts = [canvas.create_polygon(0, 0, 0, 0, 0, 0, fill=color, outline="", tags="bird")
                      for color in ("#f2ffff", "#477bfa", "#2d55bd", "#70b7ff", "#8ef0ef", "#538ff9")]
        canvas.bind("<Configure>", self.resize, add="+")
        if not ui.motion:
            return
        canvas.configure(takefocus=True, cursor="hand2")
        # Small banners need fewer redraws than the large cover illustration.
        # Both cadences divide a 60 Hz refresh rate.
        self.frame_ms = 33 if cover else 50
        self.disc = canvas.create_oval(0, 0, 0, 0, fill="#101c34", outline="#779bb2", state="hidden")
        self.control = canvas.create_polygon(0, 0, 0, 0, 0, 0, fill="#ffffff", outline="", state="hidden")
        for event in ("<Button-1>", "<space>", "<Return>"):
            canvas.bind(event, self.toggle)
        for event in ("<Enter>", "<FocusIn>"):
            canvas.bind(event, lambda _: self.hint(True))
        for event in ("<Leave>", "<FocusOut>"):
            canvas.bind(event, lambda _: self.hint(False))
        canvas.bind("<Map>", self.visibility)
        canvas.bind("<Visibility>", self.visibility)
        canvas.bind("<Unmap>", self.stop)
        canvas.bind("<Destroy>", self.stop, add="+")
        # Tk keeps children of a scrolled window mapped outside the viewport.
        parent = canvas.master
        if isinstance(parent.master, tk.Canvas):
            binding = parent.bind("<Configure>", self.scrolled, add="+")
            canvas.bind("<Destroy>", lambda _: parent.unbind("<Configure>", binding), add="+")

    def resize(self, event):
        w, h = event.width, event.height
        if self.cover:
            self.bounds = (w * .28, w * .72, h)
        else:
            left, right = max(self.text_edge + 40, w - 420), w - 55
            self.bounds = (left, right, h) if right >= left else None
        self.canvas.itemconfigure("bird", state="normal" if self.bounds else "hidden")
        if self.ui.motion:
            self.control_pos = w - 25, h - 21
            self.hint(False)
        if self.bounds:
            self.paint()
            self.resume()
        else:
            self.stop()

    def hint(self, show):
        self.show_hint = show
        paused = getattr(self.ui, "flight_paused", False)
        state = "normal" if self.bounds and (show or paused) else "hidden"
        self.canvas.itemconfigure(self.disc, state=state)
        self.canvas.itemconfigure(self.control, state=state)
        if state == "normal":
            x, y = self.control_pos
            self.canvas.coords(self.disc, x - 13, y - 13, x + 13, y + 13)
            if paused or getattr(self.ui, "flight_time", 0) >= _CIRCUIT:
                self.canvas.coords(self.control, x - 3, y - 6, x + 6, y, x - 3, y + 6)
            else:
                self.canvas.coords(self.control, x - 5, y + 6, x - 5, y - 6, x - 2, y - 6, x - 2, y + 6,
                                   x + 2, y + 6, x + 2, y - 6, x + 5, y - 6, x + 5, y + 6)

    def toggle(self, _):
        if not self.bounds:
            return
        self.canvas.focus_set()
        if getattr(self.ui, "flight_time", 0) >= _CIRCUIT:
            self.ui.flight_time = 0
            self.ui.flight_paused = False
        else:
            self.ui.flight_paused = not getattr(self.ui, "flight_paused", False)
        self.hint(True)
        if self.ui.flight_paused:
            self.stop()
        else:
            self.resume()
        return "break"

    def scrolled(self, event):
        clipped = event.y + self.canvas.winfo_y() + self.canvas.winfo_height() <= 0
        if clipped != self.clipped:
            self.clipped = clipped
            if clipped:
                self.stop()
            else:
                self.resume()

    def visibility(self, event):
        self.obscured = event.state == "VisibilityFullyObscured"
        if self.obscured:
            self.stop()
        elif self.bounds and self.job is None:
            # A parked landing page may have missed a pause or a change in phase.
            self.hint(False)
            self.paint()
            self.resume()

    def stop(self, _=None):
        if self.job is not None:
            self.canvas.after_cancel(self.job)
            self.job = None

    def resume(self, _=None):
        if (self.ui.motion and self.bounds and not self.clipped and not self.obscured
                and self.job is None and not getattr(self.ui, "flight_paused", False)
                and getattr(self.ui, "flight_time", 0) < _CIRCUIT
                and self.canvas.winfo_viewable()):
            self.last = time.monotonic()
            self.job = self.canvas.after(self.frame_ms, self.tick)

    def tick(self):
        self.job = None
        if not self.canvas.winfo_viewable() or getattr(self.ui, "flight_paused", False):
            return
        now = time.monotonic()
        elapsed = min(.1, now - self.last)
        self.last = now
        self.ui.flight_time = min(_CIRCUIT, getattr(self.ui, "flight_time", 0) + elapsed)
        self.paint()
        if self.ui.flight_time < _CIRCUIT:
            self.job = self.canvas.after(self.frame_ms, self.tick)
        elif self.show_hint:
            self.hint(True)

    def paint(self):
        pose = self.bounds, getattr(self.ui, "flight_time", 0)
        if pose == self.last_pose:
            return
        self.last_pose = pose
        phase = _flight_phase(pose[1])
        for item, points in zip(self.parts, _pose(phase, self.cover, *self.bounds)):
            self.canvas.coords(item, *points)


def _cover(ui, parent):
    width, height = (300 if ui.scale > 100 else 360), 404
    art = tk.Canvas(parent, width=width, height=height, bg="#101c34", bd=0, highlightthickness=0)
    art.pack(side="left")
    for radius, color in [(219, "#12223f"), (173, "#142948"), (129, "#143353"), (90, "#163e5b")]:
        art.create_oval(180 - radius, 169 - radius, 180 + radius, 169 + radius, fill=color,
                        outline="#" + mix(rgb(color), rgb("#62cecf"), .2).hex())
    for i in range(65):
        x, y = (i * 101) % width, (i * i * 29 + 61) % 335
        if math.hypot(x - 180, y - 169) > 92:
            art.create_line(x, y, x + 1, y, fill="#80bcd3" if i % 3 else "#456481")
    for x, y in [(41, 101), (120, 270), (282, 80), (305, 238)]:
        art.create_polygon(x, y-6, x+1, y-1, x+5, y, x+1, y+1, x, y+6, x-1, y+1, x-5, y, x-1, y-1,
                           fill="#adffeb", outline="")
    _Flight(ui, art, cover=True)
    for i in range(22):
        t = i / 21
        color = "#" + mix(rgb("#215f8b"), rgb("#6cebd2"), t).hex()
        art.create_line(-5, 295 + 70*t, 80, 350 + 3*t, 170, 320 + 105*t,
                        270, 246 + 77*t, 370, 318 - 44*t, smooth=True, splinesteps=24, fill=color)
    for dx, dy in ((1, 1), (1, -1), (-1, 1), (-1, -1)):
        x = 0 if dx > 0 else width
        y = 0 if dy > 0 else height
        art.create_polygon((x, y), *[(x + dx * a, y + dy * b) for a, b in _ARC],
                           fill=ui.card, outline=ui.card)


def onboarding(ui):
    top = tk.Frame(ui.panel, bg=ui.page)
    top.pack(fill="x", padx=30, pady=(22, 0))
    brand(ui, top)
    ui.button(top, "About & Feedback", ui.about)
    ui.button(top, ui.command_label, ui.commands)
    ui.button(top, "Setup guide", ui.guide)
    ui.button(top, "Dark mode" if ui.light else "Light mode", ui.switch)
    center = tk.Frame(ui.panel, bg=ui.page)
    center.pack(expand=True, fill="both", padx=18, pady=(14, 34))
    sheet = card(center, ui.card, radius=28, padx=14, pady=14)
    sheet.pack(expand=True)
    _cover(ui, sheet)
    content = tk.Frame(sheet, bg=ui.card)
    content.pack(side="left", padx=(38, 26))
    ui.label(content, "Welcome to CyberSnipe", 30, weight="bold").pack(anchor="w")
    ui.label(content, "Choose a private folder on this computer for your settings and evidence.",
             15, ui.muted, wraplength=404, justify="left").pack(anchor="w", pady=(10, 28))
    ui.label(content, "Workspace folder", 14, weight="bold").pack(anchor="w")
    row = card(content, ui.soft, 14, padx=13, pady=12)
    row.pack(fill="x", pady=(8, 0))
    ui.button(row, "Choose folder", ui._choose_folder)
    box = tk.Frame(row, bg=ui.soft, width=240, height=44)
    box.pack(side="left", fill="x", expand=True)
    box.pack_propagate(False)
    path, title = str(ui.workspace), ui.workspace.name or str(ui.workspace)
    ui.label(box, title if len(title) <= 23 else title[:21] + "…", 14, weight="bold").pack(anchor="w")
    ui.label(box, path if len(path) <= 31 else "…" + path[-30:], 12, ui.muted).pack(anchor="w", pady=(4, 0))
    if ui._onboarding_error:
        ui.label(content, ui._onboarding_error, 13, ui.red, wraplength=390, justify="left").pack(anchor="w", pady=(10, 0))
    ui.button(content, "Create workspace", ui._initialize_current, True, side=None).pack(fill="x", pady=(24, 9))
    ui.label(content, "Existing files are kept. Nothing starts automatically.", 13, ui.muted, wraplength=405).pack()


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
