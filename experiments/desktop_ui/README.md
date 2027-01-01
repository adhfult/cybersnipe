# Desktop toolkit comparison

**Keep Tk for the current beta.** This experiment isolates a single question.
Would moving a small review screen to Qt Widgets materially improve responsiveness?
Both versions switch quickly. The Qt process has a substantially larger peak
resident footprint. Neither version loads CyberSnipe, opens a workspace, writes
case data, contacts a service or needs credentials.

## Try the two views

Use a Linux Python installation with Tk, a graphical session and DejaVu Sans.
The Python environment for this experiment is disposable. PySide6 Essentials
contains the Qt Widgets bindings. The application has no new dependencies.

From this directory, in a source checkout, run

```sh
env_dir=$(mktemp -d)
uv venv --python python3 "$env_dir/ui"
py="$env_dir/ui/bin/python"
uv pip install --python "$py" PySide6-Essentials==6.9.3
"$py" preview.py tk
"$py" preview.py qt
"$py" compare.py > "$env_dir/measurements.json"
```

Use **Tab**, **Space** and **Escape** to focus the button, switch views and
close. The same fictional retention review, history and logo appear in both
864 × 510 windows. To reproduce the headless Linux test with Xvfb and D-Bus
installed, replace the last command with

```sh
xvfb-run -a dbus-run-session -- "$py" compare.py > "$env_dir/measurements.json"
```

## Measurements

Each run discards one warmup per toolkit, then alternates which toolkit goes
first across 20 pairs of fresh Python processes. Startup includes process
creation, imports, logo decoding, layout and the first event flush. Each
process invokes its real button 20 times. Switch timing includes text changes
and a toolkit event flush (Tk update or Qt processEvents and sync). The
harness checks button visibility, the heading and every cell after each
measurement. Validation time stays outside the timings. The JSON records
individual samples, medians and nearest-rank p95s. Linux peak RSS includes
the interpreter and loaded libraries.

Two runs on shared Linux x86-64, CPython 3.13.5, Xvfb and a local D-Bus session.
Each row includes 20 launches and 400 switches.

| Run | Toolkit | Startup median / p95 (ms) | Switch median / p95 (ms) | Median peak RSS (MiB) |
|---|---|---:|---:|---:|
| 1 | Tk 8.6.16 | 345.08 / 440.34 | 3.64 / 11.77 | 24.73 |
| 1 | Qt 6.9.3 | 335.38 / 446.89 | 1.99 / 5.72 | 63.78 |
| 2 | Tk 8.6.16 | 200.56 / 360.64 | 1.42 / 4.00 | 24.73 |
| 2 | Qt 6.9.3 | 231.00 / 341.33 | 1.07 / 3.41 | 63.85 |

The startup ranking changed between runs. Qt switched faster in both, saving
under 2 ms at the median and using about 39 MiB more peak RSS. Before setting
up a D-Bus session, Qt also incurred a roughly three-second startup delay on
this headless host. Record the desktop environment when comparing machines.

These are warm-cache widget measurements. They exclude physical input,
compositor presentation, cold disk reads and the rest of the desktop app.
Window-system synchronization, font caches and host load affect the numbers.
Inspect both windows at normal and increased display scaling and test actual
keyboard and screen reader behavior on each target OS before inferring UX
quality. No speedup of the complete application has been established.

## Linux accessibility smoke test

The same prototypes accepted Tab, Space and Escape in Xvfb. To check whether
assistive software could also find and activate controls, a separate test
enumerated the desktop through libatspi 2.56.2 using a private D-Bus session,
temporary home and runtime directories and in-memory settings. Each window
was mapped, focused and given two seconds to register before reading the tree.

- With no screen reader running and default bridge settings, the AT-SPI
  desktop was empty for both prototypes.
- With `QT_LINUX_ACCESSIBILITY_ALWAYS_ON=1` and `QT_ACCESSIBILITY=1` in
  the test processes, Qt 6.9.3 exposed the review heading as a label and
  **View history** as a named button. Invoking action zero through AT-SPI
  changed the heading to **Review history** and the button to **Back to
  review**. Cells were individual labels without row or column associations.
- Tk 8.6.16 and a second trial with Tk 9.0.4 exposed no application node.
  The Qt flags enable only the Qt bridge. Keyboard success alone gives
  insufficient evidence for Linux screen-reader support.

These checks cover the isolated prototype controls. No spoken output was
evaluated. Test the actual desktop build with Orca on Linux, NVDA on Windows
and VoiceOver on macOS. Verify names, roles, tab order, focus return after
dialogs, status announcements and header associations for comparison data.
If the missing Linux tree reproduces in the shipped runtime, treat it as an
accessibility blocker and evaluate native accessible controls before claiming
screen-reader support.

## Decision

Keep the production toolkit while measuring where the real application
spends time. Revisit Qt if accessible native controls or complex layouts
justify the added distribution size, licensing review and porting work.
Tauri 2 would require a web frontend, a Rust host and a reviewed boundary
between the two. Its per-platform system webviews would need separate
measurements. This experiment evaluates only Tk and Qt.
