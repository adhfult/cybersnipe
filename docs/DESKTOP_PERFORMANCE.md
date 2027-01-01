# Measuring desktop responsiveness

## Local diagnostics

In the desktop, open **About & Feedback → Diagnostics**. Select **Include
session performance** to see the extra fields in the exact export preview.
The checkbox starts off. Measurements stay in memory unless you enable
local history, save a report or copy a preview. Only fixed numeric fields enter this section. The
sampler never records page names, file names, keystrokes, workspace data or
free text.

| Field | Meaning |
| --- | --- |
| `startup_ms` | From the desktop module's startup marker to the first Tk timer after layout. Excludes the launcher and interpreter startup. |
| `navigation_p95_ms` | Time from requesting a page to the first Tk timer after its layout. Rapid switches coalesce to the latest request before completion. |
| `render_p95_ms` | Synchronous work inside a desktop redraw. Excludes asynchronous data loading, deferred layout and monitor presentation. |
| `navigation_samples`, `render_samples` | Counts in the two rolling windows, up to 128 measurements each. Both percentiles use nearest rank. |
| `stall_count`, `max_lag_ms` | Delays of at least 100 ms and the largest delay on a 250 ms event-loop probe. Intervals beginning or ending with the window unmapped are skipped. |
| `cpu_percent` | Process CPU time divided by elapsed time since the monitor started, expressed as a percentage of one logical CPU. It can exceed 100% with multiple threads. |
| `peak_rss_mib` | Highest resident process memory on Linux and macOS, or peak working set on Windows, in MiB. Omitted if unavailable. |

Stall measurements are samples. Short freezes between probes can escape
detection. Machine sleep, a native dialog or contention with another process
can inflate a sample. A low render time alone cannot establish smooth animation.
The optional **Check for interrupted sessions** setting in Appearance is
off by default. If enabled, one desktop process at a time locks a one-byte
marker at `~/.cybersnipe/desktop-session`. It marks the session open and clears
the flag on normal exit or when you disable the check. A second concurrent
window or an inaccessible marker omits the reading. When available,
`previous_interruption` is 1 if the last monitored session did not mark a
clean exit, otherwise 0. This cannot distinguish a crash from a force quit or
power failure. This check alone keeps no crash dump or session history.

## Optional desktop history

Open **About & Feedback → History**, or search for **Desktop diagnostic history**
in Commands. History starts off. You can preview the current session before
choosing **Enable history**. That choice applies across workspaces for this
computer account. The demonstration session never records history.

- **Sample now** adds a snapshot of this session's measurements. No recurring
  sample runs in the background.
- **Up** and **Down** select a saved event. Press **Enter** to bring its details
  into view. The timestamp is UTC to the minute. Session age measures time
  since desktop startup. Unavailable readings appear as a dash.
- **Clear** removes all entries and keeps recording enabled. Closing the window
  immediately afterwards leaves the list empty. The next sample or monitored
  launch starts a fresh list.
- **Disable & erase** stops recording and deletes the history file. Both
  deletion actions ask for confirmation.

The file `~/.cybersnipe/desktop-history.json` contains up to 48 events,
limited to 32 KiB. Entries age out after 14 days. Readers immediately omit
expired entries and the next write removes them from disk. Each entry has
a time, event type, session age in seconds and fixed numeric measurements
from the table above. Enabling history saves the current session summary,
including earlier timings from that session. Opening and closing CyberSnipe
also save a summary. No identifiers, page names, workspace paths, settings,
logs, keystrokes or case contents enter the timeline. Reports and clipboard
previews never include the saved timeline. Treat local timestamps as private.

An independent one-byte file, `~/.cybersnipe/desktop-history.lock`, limits
recording to one window. A second window has read-only access. Reopen it
after closing the first to resume recording. Normal shutdown and disabling
history reset the lock byte to zero. A detected unclean exit appears as
**After interruption** on the next monitored launch. Its measurements describe
the new session. The history check is independent of the optional Appearance
setting and the exported `previous_interruption` field.

Opening the history file is deferred by 1.2 seconds unless you open the panel
sooner. Short sessions and failures before this check can leave no trace.
A missing, unreadable or malformed file never causes automatic recording.
The reader rejects symlinks, oversized files, invalid fields and unprotected
POSIX files. Keep the OS account and its local storage private.

## Reproduce a desktop comparison

Use Python 3.11 or newer with Tk and a graphical display. Run from the source
checkout. On headless Linux, prefix the benchmark command with `xvfb-run -a`.

```sh
python3 tools/bench_desktop.py --processes 9 --rounds 12 --idle-ms 1500
python3 tools/bench_desktop.py --processes 2 --rounds 1 --settle-ms 11000 --idle-ms 5000
python3 -m unittest discover -s tests -p test_desktop_metrics.py
```

The benchmark starts a fresh isolated interpreter per sample, gives it a
temporary home and disables status polling. It measures process launch through
the first visible welcome screen and drained Tk event queue. It then switches
between **Cases** and **Health** with synthetic data. The first Cases opening
also creates the navigation shell. Warm timings exclude the first opening of
each page. Short entrance animations can continue past the navigation timer.

The final two CPU samples use the Health page, first with the configured motion
preference and then with the bird paused. `animated_processes` counts workers
where the bird phase actually changed during the first sample. The second
command waits eleven seconds before sampling to capture the idle state after
the bird lands. Pointer movement no longer restarts the animation. The CPU figures
exclude the display server. Keep the window visible and use the same display
size, power settings, Python and Tk versions for each comparison.

Source timings include benchmark imports. The benchmark uses the desktop's
fallback images when generated assets are absent. It omits launcher work,
workspace reads and background activity. OS file caches may already be warm.
Measure the installed desktop separately on each supported device before
making claims about actual cold launch or release performance.

## Hosted Windows, macOS and Linux results

The [desktop run](https://github.com/adhfult/cybersnipe/actions/runs/53149389888)
used desktop source fingerprint `412e488c0475`, Python 3.13 and Tk 8.6 on
GitHub-hosted runners. Each OS completed seven launches and 70 warm visits
to each page. Times are in milliseconds. With seven launches the startup
p95 is the single slowest sample.

| OS | Startup median / p95 | First Cases median | First Health median | Warm Cases p95 | Warm Health p95 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Windows | 232.67 / 1273.37 | 76.17 | 66.91 | 15.77 | 22.30 |
| macOS | 528.10 / 1631.31 | 28.10 | 29.59 | 31.00 | 31.98 |
| Linux (Xvfb) | 103.60 / 544.84 | 27.67 | 17.92 | 2.68 | 3.20 |

On all three systems the real Tk controls passed comparison, filtered save,
reopen, history and unsaved-work checks using fictional cases and simulated
file pickers. No installed builds, native file pickers, external services or
personal workspaces were exercised. Machine configurations differ. Avoid
ranking operating systems or estimating a speedup from these numbers.

The Windows runner had animations disabled. On macOS the median process CPU
sample while the bird moved was 16.80% of a logical CPU and 2.33% when paused.
The [previous run](https://github.com/adhfult/cybersnipe/actions/runs/53148905228)
also measured higher CPU during motion. These 800 ms samples include work
soon after navigation. See the [matched motion comparison](#macos-animation-comparison)
for the later change. First Windows Cases reached 138.68 ms in
the slowest sample. Investigate the slow launches on actual devices too.

Use the manual **Offline desktop measurements** workflow, or run these
commands from a graphical session. For headless Linux, prefix both with
`xvfb-run -a`. Treat any skipped desktop test as an incomplete result.

```sh
python3 -I tools/bench_desktop.py --processes 7 --rounds 10 --idle-ms 800
python3 -I tests/test_desktop_journey.py -v
```

### Device checklist

Use the same candidate on each test machine. Record the build ID, OS version,
CPU architecture, display scale and motion preference. Keep OS security
protections enabled. Record any installation or launch block and stop.
Time the first launch after a restart from opening the app until a control
responds. Record four subsequent launches separately. On a temporary workspace,
complete the [first-session exercise](BETA_STUDY.md#for-testers), switch
between Cases and Health ten times, then repeat with reduced motion. Check
keyboard focus, clipping at 120% and any pauses. Record observed exits
separately from interruption markers. Share timings only with consent.

## Linux desktop measurements

The same harness ran on revision `02dd435` and the desktop accessibility
update using Linux, CPython 3.12.14, Tk 9.0.4 and Xvfb with motion enabled.
The first command above produced the following wall-clock measurements.

| Operation | Samples per build | Earlier median / p95 (ms) | Updated median / p95 (ms) |
| --- | ---: | ---: | ---: |
| Welcome from process launch | 9 | 723.91 / 805.75 | 478.18 / 930.48 |
| First Cases, including shell | 9 | 174.51 / 340.08 | 130.87 / 740.91 |
| First Health | 9 | 53.34 / 89.07 | 28.39 / 69.11 |
| Return to Cases | 108 | 12.16 / 26.77 | 6.66 / 15.64 |
| Return to Health | 108 | 31.49 / 65.58 | 8.25 / 20.07 |

Warm navigation p95 stayed under 100 ms in the updated build.
First opening Cases still exceeded that target. Shared-machine contention
was substantial. An earlier pilot on unchanged source measured 359 ms
median startup. With nine launches the nearest-rank p95 is the single
slowest launch. These results cannot establish a startup speedup.

| Visible Health page | Earlier median CPU | Updated median CPU | Earlier / updated processes with moving bird |
| --- | ---: | ---: | ---: |
| 1.5 seconds after a 300 ms wait | 3.65% | 3.92% | 9 of 9 / 9 of 9 |
| 5 seconds after an 11 second wait | 4.06% | 1.56% | 2 of 2 / 0 of 2 |

The bird stopped updating during the longer idle sample. The two idle
measurements per build only indicate direction. CPU use while the bird
moved remained similar. A sustained idle budget below 1% still needs
verification on real desktops.

A follow-up run of nine launches with eight rounds and 350 ms CPU samples
measured a 564 ms median to welcome, 128 ms to first Cases, and warm p95s
of 21.51 ms for Cases and 23.22 ms for Health. One return to Cases took
122 ms. That variation is another reason to track outliers on real devices.

## macOS animation comparison

The bird lands after eight seconds of visible flight. Banners request
20 frames per second and Welcome requests 30. Hidden, obscured and scrolled
out banners stop scheduling frames. The desktop checks macOS Reduce Motion
on startup.

The [paired test](https://github.com/adhfult/cybersnipe/actions/runs/53152506115)
compared the illustration in `653f8d4` with this change on one hosted Mac
using the synthetic Health view. The runner opted out of animation. For this
comparison the test fixture enabled motion on both revisions. Three fresh
processes per block used five navigation rounds and a two-second CPU sample
after one second of settling. Each active process showed a moving bird.

| Block order | Median process CPU as a share of one logical core |
| --- | ---: |
| Earlier | 13.98% |
| Updated | 9.50% |
| Updated | 10.37% |
| Earlier | 15.79% |

After eleven seconds both revisions were idle. Two more processes per
revision measured 0.34% earlier and 0.25% updated. The short windows and
small sample make the idle difference inconclusive. These source measurements
exclude the display server, launcher and background work.

## Toolkit comparison

In the Git checkout, `experiments/desktop_ui/` contains matching Tk and
PySide6 prototypes and a separate benchmarking guide. Both display the
same fictional case. Over two runs Qt saved under 2 ms per median view
switch and used about 39 MiB more peak memory. Startup ordering varied.
Keep Tk for this beta while measuring full application workloads.

In the isolated Linux AT-SPI check Qt exposed an actionable named button.
The [Tk check with AccessKit](DESKTOP_ACCESSIBILITY.md) now verifies control
names and focus on six views. Test actual builds with Orca, Narrator or NVDA,
and VoiceOver before promising screen-reader support.
