# Desktop accessibility checks

**The Linux desktop passed six AT-SPI checks when run from source with
AccessKit 0.7.0.** In the earlier run without AccessKit, AT-SPI found no
CyberSnipe application node. Spoken output, braille, packaged builds,
Windows and macOS remain unverified.

## Reproduce the Linux check

Use a disposable Linux test account with no running Orca instance. The check
needs Python 3 with Tk and PyGObject, GTK 3 and AT-SPI introspection, Orca,
Xvfb, xauth, xdotool and dbus-run-session. The `desktop` and `dev` extras
include AccessKit 0.7.0 on Linux CPython x86-64 and aarch64. The bridge
requires `DBUS_SESSION_BUS_ADDRESS`, which the test session supplies.
Run from the repository root.

```sh
python3 tools/check_desktop_atspi.py
```

The tool starts its own X display and D-Bus session with a temporary home
and in-memory GSettings. It uses real desktop widgets with fictional status,
a temporary folder and background refresh disabled. It does not open an
existing workspace, start jobs or send diagnostics. Orca runs with speech
and braille disabled. Its diagnostic log stays inside the temporary home.
Never use a switch that replaces an existing screen reader.

The GTK control requires Orca and a separate AT-SPI client to identify
the focused test button. The tool exits with 0 for a pass, 1 for an unmet
accessibility requirement and 2 for an inconclusive run, including a failed
GTK control.

## Observed results

Debian 13 x86-64, Python 3.13.5, Tk 8.6.16, Orca 48.1, AT-SPI 2.56.2 and
GTK 3.24.49, using the desktop source in Xvfb. The GTK control passed.
AT-SPI found each named control in an accepted role and reported focus
matching Tk on every view.

| View | Named control | Accepted AT-SPI role |
|---|---|---|
| Welcome | Create workspace | Push button |
| Commands | Search commands | Entry or text |
| Appearance | Text and control size | Combo box |
| Cases | Try examples | Push button |
| Health | View diagnostics | Push button |
| Privacy | Reveal workspace | Push button |

An AT-SPI action opened **About & Feedback**. **Done** received focus and
Escape returned focus to **About & Feedback** on Welcome. In Privacy, the
tested control names and the fictional workspace marker were absent from
the accessibility tree. A nonfatal `GetItems` cache warning occurred.

### Terminal fallback on Linux

In a separate isolated Xfce Terminal session, Orca logged terminal focus.
The AT-SPI text interface exposed the three example titles and the recorded
value in the retention comparison. It also exposed database status and the
empty-history message in the read-only maintenance browser. Speech and
braille were disabled. This establishes text availability in that terminal
only. It does not establish spoken usability or support for GUI editing.

To repeat the terminal task, open [the demo](TERMINAL.md#try-local-cases),
enter `1` and ask the reader to repeat the line with the expected and
observed values. In the health browser, use an empty test directory, press
`h` and Enter, and listen for the absence of samples. Quit with `q` and Enter.

## Manual release checks

Use a clean test account, a fresh local folder and fictional examples only.
Record the build, OS, screen-reader version and display scale. Keep real
files, account names, credentials and diagnostic logs out of reports.

- **Windows with NVDA** — Start NVDA before opening the desktop build.
  Use Tab and Shift+Tab to navigate. Use NVDA+Tab to hear the current focus.
  Optionally open Speech Viewer in the NVDA Tools menu for the synthetic test.
- **macOS with VoiceOver** — Start VoiceOver with Command+F5 or the system
  accessibility shortcuts. Use Control+Option+Left or Right to navigate
  and Control+Option+Space to activate a control. Interact with groups using
  Control+Option+Shift+Down. Test keyboard navigation separately.
- **Linux with Orca** — Repeat in a normal desktop session with speech enabled.
  Use Tab and Shift+Tab and the configured Where Am I command. Verify the
  application in an AT-SPI inspector if the reader stays silent.

Repeat each task using the keyboard alone, then with spoken feedback.
Use Command instead of Ctrl for CyberSnipe shortcuts on macOS.

1. On Welcome, establish where focus starts. Each control should have a
   meaningful name, role and availability state. Reverse traversal must work.
2. Open Commands with Ctrl+K. Search for appearance. Verify the result count,
   selected row, arrow navigation, Enter to choose and Escape to restore focus.
3. In Appearance, verify the selected size and checkbox states. Try high
   contrast, reduced motion and 120% text. Check clipping and visible focus.
4. In an offline sample case, verify that the reader identifies each setting,
   expected value, observed value and result together. Check dialog focus and
   the return to the previous control when closing.
5. In Health and About & Feedback, confirm that warnings, headings, form
   labels and validation messages are understandable without color.
6. Press Ctrl+Shift+P. Verify that focus moves to the privacy view and that
   hidden workspace contents are unavailable to navigation. Cancel the reveal
   confirmation. Confirm the privacy view remains active, then explicitly
   reveal it and check focus restoration.

Stop on data exposure, inaccessible confirmation prompts or trapped focus.
For each failure, report the shortest key sequence, the expected announcement
and the actual outcome using only the fictional data.
