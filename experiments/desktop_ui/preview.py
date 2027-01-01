"""Two toolkit implementations of one fictional, in-memory desktop review."""
import argparse
from itertools import cycle
import json
from pathlib import Path
import sys
from time import perf_counter_ns

LOGO = str(Path(__file__).resolve().parents[2] / ".github/assets/logo.png")
BG, PANEL, TEXT, MUTED = "#101321", "#1d2237", "#f6f8ff", "#b8c4e1"
ACCENT, FOCUS, OK, WARN = "#b4a5ff", "#e1dbff", "#74dfc6", "#ffcf86"
TITLE = "CyberSnipe   /   UI study"
HINT = "Tab to focus   ·   Space to switch views   ·   Esc to close"
# Both frontends retain the same controls and only replace text.
PAGES = (
    ("Retention review", "One of three settings differs from the saved policy.", "View history",
     (("Setting", "Expected", "Observed", "Result"),
      ("Retention", "30 days", "45 days", "Review"),
      ("Access", "Private", "Private", "Match"),
      ("Backups", "Weekly", "Weekly", "Match"))),
    ("Review history", "Three saved comparisons of the same example.", "Back to review",
     (("Snapshot", "Retention", "Matches", "Result"),
      ("Today", "45 days", "2 of 3", "Review"),
      ("Yesterday", "30 days", "3 of 3", "Match"),
      ("Last week", "30 days", "3 of 3", "Match"))),
)


def cell_color(i):
    if i < 4:
        return MUTED
    if i % 4 == 3:
        return WARN if i == 7 else OK
    return TEXT


def qt_preview(start):
    from PySide6.QtCore import Qt, qVersion
    from PySide6.QtGui import QPixmap, QShortcut
    from PySide6.QtWidgets import QApplication, QGridLayout, QLabel, QPushButton, QWidget

    app = QApplication([])
    window = QWidget()
    window.setWindowTitle(TITLE)
    window.setMinimumSize(864, 510)
    window.setStyleSheet(f"""
        QWidget {{ font-family: "DejaVu Sans"; background: {BG}; color: {TEXT}; font-size: 15px; }}
        QLabel#cell {{ background: {PANEL}; padding: 16px 20px; }}
        QPushButton {{ background: {ACCENT}; color: {BG}; font-weight: bold;
            border: 3px solid {ACCENT}; border-radius: 18px; padding: 9px 18px; }}
        QPushButton:hover {{ background: {FOCUS}; }}
        QPushButton:focus {{ border-color: {FOCUS}; }}
    """)
    QShortcut("Escape", window, activated=window.close)
    layout = QGridLayout(window)
    layout.setContentsMargins(36, 24, 36, 24)
    layout.setSpacing(0)
    right = Qt.AlignmentFlag.AlignRight
    icon = QLabel()
    icon.setPixmap(QPixmap(LOGO).scaled(
        32, 32, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation
    ))
    layout.addWidget(icon, 0, 0)
    brand = QLabel("CyberSnipe")
    brand.setStyleSheet("background: transparent; font-size: 18px; font-weight: bold; padding-left: 42px;")
    layout.addWidget(brand, 0, 0, 1, 2)
    sample = QLabel("FICTIONAL DATA")
    sample.setStyleSheet(f"color: {ACCENT}; font-size: 12px; font-weight: bold;")
    layout.addWidget(sample, 0, 2, 1, 2, right)
    heading, detail, toggle = QLabel(), QLabel(), QPushButton()
    heading.setStyleSheet("font-size: 32px; font-weight: bold;")
    detail.setStyleSheet(f"color: {MUTED};")
    layout.addWidget(heading, 2, 0, 1, 3)
    layout.addWidget(detail, 3, 0, 1, 3)
    layout.addWidget(toggle, 2, 3, 2, 1, right)
    cells = []
    for i in range(16):
        cell = QLabel()
        cell.setObjectName("cell")
        cell.setStyleSheet(f"color: {cell_color(i)};")
        layout.addWidget(cell, 5 + i // 4, i % 4)
        cells.append(cell)
    hint = QLabel(HINT)
    hint.setStyleSheet(f"color: {MUTED}; font-size: 13px;")
    layout.addWidget(hint, 10, 0, 1, 4)
    for row in (1, 4, 9):
        layout.setRowStretch(row, 1)
    for col in range(4):
        layout.setColumnStretch(col, 1)

    pages = cycle(PAGES)

    def render():
        title, line, action, rows = next(pages)
        heading.setText(title)
        detail.setText(line)
        toggle.setText(action)
        for i, cell in enumerate(cells):
            row, col = divmod(i, 4)
            cell.setText(rows[row][col])

    def flush():
        app.processEvents()
        app.sync()

    render()
    toggle.clicked.connect(render)
    window.show()
    if start is None:
        return app.exec()

    def visible():
        return toggle.isVisible() and (heading.text(), [cell.text() for cell in cells])

    measure(start, qVersion(), flush, toggle.click, visible)


def tk_preview(start):
    import tkinter as tk

    window = tk.Tk()
    window.title(TITLE)
    window.minsize(864, 510)
    window.configure(bg=BG, padx=36, pady=24)
    window.bind("<Escape>", lambda e: window.destroy())

    def label(text="", size=15, color=TEXT, weight="normal", **opts):
        return tk.Label(window, text=text, font=("DejaVu Sans", -size, weight),
                        fg=color, bg=BG, anchor="w", **opts)

    logo = tk.PhotoImage(file=LOGO).subsample(32)
    label(" CyberSnipe", 18, TEXT, "bold", image=logo, compound="left").grid(
        row=0, column=0, columnspan=2, sticky="w")
    label("FICTIONAL DATA", 12, ACCENT, "bold").grid(row=0, column=2, columnspan=2, sticky="e")
    heading, detail = label(size=32, weight="bold"), label(color=MUTED)
    heading.grid(row=2, column=0, columnspan=3, sticky="w")
    detail.grid(row=3, column=0, columnspan=3, sticky="w")
    toggle = tk.Button(window, bg=ACCENT, fg=BG, activebackground=FOCUS, relief="flat",
                       font=("DejaVu Sans", -15, "bold"), padx=18, pady=9,
                       highlightbackground=BG, highlightcolor=FOCUS, highlightthickness=3)
    toggle.grid(row=2, column=3, rowspan=2, sticky="e")
    cells = []
    for i in range(16):
        cell = label(padx=20, pady=16, color=cell_color(i))
        cell.configure(bg=PANEL)
        cell.grid(row=5 + i // 4, column=i % 4, sticky="ew")
        cells.append(cell)
    label(HINT, 13, MUTED).grid(row=10, column=0, columnspan=4, sticky="w")
    for row in (1, 4, 9):
        window.grid_rowconfigure(row, weight=1)
    for col in range(4):
        window.grid_columnconfigure(col, weight=1, uniform="columns")

    pages = cycle(PAGES)

    def render():
        title, line, action, rows = next(pages)
        heading.configure(text=title)
        detail.configure(text=line)
        toggle.configure(text=action)
        for i, cell in enumerate(cells):
            row, col = divmod(i, 4)
            cell.configure(text=rows[row][col])

    render()
    toggle.configure(command=render)
    if start is None:
        return window.mainloop()

    def visible():
        return toggle.winfo_viewable() and (heading["text"], [cell["text"] for cell in cells])

    measure(start, window.tk.getvar("tk_patchLevel"), window.update, toggle.invoke, visible)
    window.destroy()


def measure(start, version, flush, click, visible):
    def check(index):
        title, _, _, rows = PAGES[index]
        if visible() != (title, [value for row in rows for value in row]):
            raise RuntimeError(f"Expected a visible button and all values for {title}")

    flush()
    startup = (perf_counter_ns() - start) / 1e6
    check(0)
    switches = []
    for i in range(20):
        before = perf_counter_ns()
        click()
        flush()
        switches.append((perf_counter_ns() - before) / 1e6)
        check((i + 1) % 2)
    report = {"version": version, "startup_ms": startup, "switch_ms": switches}
    if sys.platform.startswith("linux"):
        import resource
        report["peak_mib"] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024
    print(json.dumps(report))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("toolkit", choices=("qt", "tk"))
    parser.add_argument("--measure-start-ns", type=int, help=argparse.SUPPRESS)
    args = parser.parse_args()
    (qt_preview if args.toolkit == "qt" else tk_preview)(args.measure_start_ns)
