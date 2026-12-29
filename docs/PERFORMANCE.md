# Offline performance and language evaluation

**Keep Python for the application.** The largest measured maintenance improvement
came from changing the bundled safety defaults to JSON. Rust and Blood are
worth considering for isolated, CPU-heavy file transformations. Neither is
required for installation. No agent, external service, live case or target
was part of these measurements.

## Reproduce the checks

Use Linux with Python 3.11+ and uv. Run from the project root.

```sh
uv sync --locked --extra dev --no-install-project
PYTHONPATH=src .venv/bin/python tools/bench_offline.py
PYTHONPATH=src .venv/bin/python tools/soak_offline.py --seconds 300
```

The benchmark emits JSON with a median, nearest-rank p95, maximum, population
standard deviation and sample count per operation. Fresh commands start
a new process with warmed file caches. The in-process checks use the same
temporary workspace across repetitions. Each local notification run gets
a new database. Allocation tracing and SQL counting use separate runs.
Peak RSS in that report belongs to the benchmark driver. The optional
`--enforce` flag exits nonzero if any provisional p95 limit is exceeded.
The offline test suite checks the harness with synthetic data and no timing
assertions so shared-machine contention cannot fail correctness tests.

## Configuration and startup

Profiling 100 warm health checks attributed 324 ms of 768 ms under cProfile
to YAML loading. The small packaged fallback now uses the standard JSON
parser. No workspace settings are cached. Every read still checks for local
overrides. Tests confirm that the packaged values are independent across
calls, YAML edits are visible immediately and a clean wheel can read the
defaults without importing PyYAML.

The following comparison used the same benchmark driver with the original
and updated package sources on Linux x86-64, CPython 3.12.14 and SQLite
3.53.1. The table uses the second pair of runs, after the stability test
ended. Times are milliseconds.

| Measurement | Runs | Original median | Updated median | Updated p95 | Provisional p95 limit |
|---|---:|---:|---:|---:|---:|
| New maintenance process through exit | 21 | 124.34 | 96.42 | 158.27 | 250 |
| Load defaults | 101 | 0.865 | 0.223 | 0.514 | 10 |
| Load and validate | 101 | 0.917 | 0.200 | 0.485 | 50 |
| Warm health check including SQLite integrity | 101 | 2.465 | 1.278 | 2.911 | — |
| Close an idle SQLite store | 31 | 0.063 | 0.062 | 0.212 | — |
| Flush 100 synthetic local events | 11 | 25.05 | 23.77 | 37.06 | — |

Default loading fell by about 74% and the warm check by 48% in this pair.
The two runs during the stability test had startup p95 values of 276.11 ms
and 266.40 ms respectively. Both exceeded 250 ms. Scheduling and contention
can affect these small samples. The measurement does not establish a
guaranteed startup time or a material change in unrelated database operations.

## Backup recovery cost

Use `PYTHONPATH=src .venv/bin/python tools/bench_offline.py --recovery`
on Linux to measure the current checkup at four sizes. The fixture inserts
1 KiB synthetic payloads, creates a verified backup, then times the workspace
health read, temporary restore, verification, aggregate read and cleanup.
Fixture preparation and interpreter startup are excluded. Each size uses a
warmup and eleven timed runs. Allow room for the database and its copies.

During development, the first implementation repeated the full integrity
and foreign-key checks after reopening the restored file. The revised
implementation verifies the live database and the private copy once each.
It then reopens the copy for schema and aggregate queries. A regression
test counts verification calls on distinct files.

| Synthetic rows | Snapshot bytes | Initial median ms | Revised median ms | Revised p95 ms |
|---:|---:|---:|---:|---:|
| 0 | 126,976 | 13.69 | 13.27 | 43.96 |
| 1,024 | 1,568,768 | 42.18 | 38.08 | 84.24 |
| 8,192 | 11,689,984 | 127.45 | 95.49 | 129.36 |
| 32,768 | 46,444,544 | 307.24 | 282.91 | 462.48 |

This comparison used 21 timed pairs per size with alternating order, the
same snapshot for each pair, Linux x86-64, Python 3.12.14 and SQLite 3.53.1.
Other stability tests ran concurrently. The largest fixture's median fell
by about 8%. The maxima varied substantially. Size, disk speed and system
load matter when setting a scheduler timeout. The benchmark command runs
the current implementation only.

## Stability

The five-minute check repeatedly reads health, opens and verifies a private
SQLite snapshot, and closes and removes it. It waits 250 ms between cycles.
After five warmups, 1,070 cycles completed in 300.03 seconds with 22.13 CPU
seconds. Post-cycle samples retained four open descriptors, three files and
159,744 logical disk bytes throughout. Those three counts determine the
`stable` result. The separate memory readings require interpretation.

Resident memory increased from 15.75 to 16.20 MiB. Traced live Python
allocations increased from 351,587 to 786,829 bytes. Peak traced allocation
was 1,213,444 bytes.

A separate 2,500-cycle allocation probe attributed a 405 KiB step to
`pathlib` interning path components on Python 3.12. Live traced allocations
were 772,904, 776,776, 772,065, 773,953 and 773,186 bytes at successive
500-cycle checkpoints. That looks like a plateau. It cannot rule out slower
growth. The harness accepts durations up to 86,400 seconds. The two-hour, eight-hour and full-day runs have not been performed.

### Thirty-minute stability comparison

Two processes used separate synthetic databases and the same 250 ms delay
on Linux x86-64 with CPython 3.12.14 and SQLite 3.53.1. The second started
about three minutes later. Each repeated the existing status and snapshot
loop. The new checkup command is measured separately above. The runs
overlapped each other and other checks, so cycle counts and CPU times
should not be interpreted as a controlled throughput comparison.

| Validator | Cycles | CPU seconds | Initial RSS MiB | Sampled high MiB | Final RSS MiB |
|---|---:|---:|---:|---:|---:|
| Previous | 6,505 | 112.89 | 15.75 | 16.78 | 16.20 |
| Refactored | 6,500 | 111.36 | 15.82 | 16.84 | 16.45 |

Both runs passed. The initial, maximum sampled and final readings matched
at four open file descriptors, three files and 159,744 logical disk bytes
in each run. These are post-cycle samples. Temporary files are expected
during each copy. Memory is reported separately and is outside the pass
criterion. The results cannot rule out slower growth or leaks in other
workloads. Use `--seconds 1800` with the soak command to repeat this duration.

## Native language comparison

The [stream experiment](../experiments/auditstream/README.md) goes beyond the
[original line counter](../experiments/auditcount/README.md). It validates
UTF-8, parses delimited records, tracks transitions, sums elapsed times, and
in a separate mode emits JSON Lines with the private note removed. Of 100,000
synthetic rows, 90,000 were valid. All implementations matched the expected
summary and the 2,420,253 output bytes on every run.

Median wall times below show both batches of 21 measured processes. The
memory column is peak RSS from a separate redaction run in the second batch.

| Runtime | Summary ms, batches 1 / 2 | Redaction ms, batches 1 / 2 | RSS KiB | Binary bytes |
|---|---:|---:|---:|---:|
| Python 3.12.14 | 174.91 / 147.95 | 157.00 / 181.83 | 7,680 | Uses interpreter |
| Rust 1.85.1 | 15.99 / 16.05 | 22.17 / 29.38 | 1,116 | 399,872 |
| Blood 0.0.25 | 16.09 / 14.07 | 17.13 / 19.09 | 936 | 235,848 |
| Blood 0.0.26 | 15.39 / 15.40 | 19.22 / 20.82 | 936 | 231,752 |

Blood 0.0.25 had the lowest median redaction time in both batches. The
summary ordering changed between batches. Cached repeat builds on this
machine took 496 ms for rustc, 65 ms for Blood 0.0.25 and 163 ms for Blood
0.0.26. Each figure is the median of two unchanged builds after the first
build. They say little about a large application or incremental source edits.

These are small standalone implementations with different parsing and output
libraries. The Python process includes interpreter startup. Both Blood
versions passed their native tests and the same byte-level fixtures. There
is no evidence here about real-world network latency, provider behavior,
TLS, or portability. Keep the native tools experimental and disconnected
from production decisions.

[Recorded JSON results](performance-results.json) include both timing pairs,
the stability run, process CPU measurements and both language comparisons.

## Standalone administration experiments

Run these on Linux with the locked environment. The second command needs
at least 4 GiB free in temporary storage. It creates a synthetic SQLite
database, a backup and a scratch restore. It deletes them on normal exit.
Choose scratch storage explicitly with `TMPDIR` when comparing filesystems.

```sh
PYTHONPATH=src .venv/bin/python tools/maintenance_research.py
PYTHONPATH=src .venv/bin/python tools/maintenance_research.py --large
```

On Linux x86-64 with CPython 3.12.14 and SQLite 3.53.1, a simulated day
advanced the clock in five-minute steps including both endpoints. All 289
real health checks recorded samples in 2.59 seconds. This checks cadence
and accounting. It does not exercise eight or 24 hours of real uptime,
timer drift, suspend and resume, or a scheduler restart. For an opt-in
wall-clock run, use `tools/soak_offline.py --seconds 28800` with the
environment shown at the top of this guide.

Ten thousand configuration reads observed all 100 edits. Traced live
Python allocations after garbage collection at every 2,000 reads were
431,226, 433,414, 433,682, 434,068 and 434,572 bytes. The increase between
the first and last checkpoints was 3,346 bytes. The run took 13.59 seconds
with allocation tracing enabled.

Seven isolated interpreter imports measured median self time of 3.93 ms
for typing, 3.42 ms for ipaddress and 3.38 ms for inspect. These are individual
import costs. They exclude most startup and filesystem work. Dashboard and
scheduler modules load only when requested. Existing native file-processing
experiments above remain separate from administration.

| Scratch filesystem | Snapshot seconds | Health and recovery seconds |
|---|---:|---:|
| Cloud overlay | 2.410 | 2.346 |
| Memory-backed tmpfs | 1.038 | 2.303 |

Each snapshot contained 1,091,854,336 bytes, mostly zero-filled synthetic
pages. The timings include verification. These are single runs with warm
caches. Temporary memory storage is volatile and unsuitable for durable
backups. The data does not establish a production throughput guarantee.

[Raw measurements](maintenance-results.json) include the top ten import
times and the two filesystem measurements.

## Larger Cloud checks

The [Cloud results](cloud-checks.json) use Linux x86-64, CPython 3.12.14
and SQLite 3.53.1. All data was synthetic. The two large tests ran
sequentially. Choose a private temporary directory with at least four
times the requested size free. These tests are opt-in.

```sh
PYTHONPATH=src .venv/bin/python tools/maintenance_research.py --gib 5
PYTHONPATH=src .venv/bin/python tools/maintenance_research.py --gib 10
PYTHONPATH=src .venv/bin/python -m tools.admin_research --enforce
```

| Fixture bytes | Verified snapshot | Health and restore drill |
|---:|---:|---:|
| 5,391,540,224 | 25.619 s | 44.004 s |
| 10,766,147,584 | 18.385 s | 74.639 s |

The first 10 GiB drill failed after the backup completed. The old generic
error did not distinguish timeout from other input or storage failures.
The successful retry used Cloud scratch storage and a progress-aware
copy guard. The measurements do not isolate the cause of that failure.
Concurrent load, filesystem caching and zero-filled fixture pages make
the two snapshot timings unsuitable as a linear scaling estimate.
The regression test simulates stalled and continuously progressing
copies and checks both time limits.

### History query and compression

The benchmark creates an indexed history and renders the newest 48 rows
after a warmup. It includes aggregate health, query time and server-side
HTML generation. Network, browser layout and a populated operational
store are outside this measurement.

| Stored samples | Runs | Median | p95 | Maximum |
|---:|---:|---:|---:|---:|
| 1,000 | 21 | 2.62 ms | 5.08 ms | 6.45 ms |
| 100,000 | 21 | 1.99 ms | 2.78 ms | 14.78 ms |

The larger set followed the smaller run. The difference is too small
to infer that a larger history improves performance. The optional
`--enforce` check uses a provisional p95 ceiling of 250 ms. The regular
test suite checks the index, bounded selection and redaction independently
of machine speed.

For the 7,426,048-byte synthetic history database, gzip level 1 produced
2,618,622 bytes in 93 ms of CPU time. Level 6 produced 2,511,273 bytes
in 387 ms. Level 9 produced 2,397,085 bytes in 1,364 ms. Each result was
decompressed and checked byte for byte. Compression was measured in memory.
No backup format changed. The current restore command requires an
uncompressed standalone database.

A separate 10,000-read configuration probe saw all 100 edits, with
419,476 to 433,442 live traced bytes at the first and last checkpoints.
The profiler attributed the three largest median import self times to
ipaddress, typing and importlib.resources.abc, each under 3.3 ms. These
results support keeping dashboard imports lazy and reading current settings
on every health check. See the native language experiments above for
the separate audit-processing results.

## Comparing local runs

From the same host and interpreter, retain the JSON from
`PYTHONPATH=src python -m tools.bench_offline --enforce` in a private results
directory. Pass that file to a later run with `--baseline previous.json`.
For startup investigations, add `--startup-runs 200` to both runs. The
default 21 launches put p95 at the second slowest observation. With 200
launches, p95 is the 190th fastest. Time the entire process because the
status report's own elapsed time excludes imports and argument parsing.
The comparison flags p95 increases above both 25 percent and 5 ms for review.
Repeat flagged runs on an idle host before diagnosing a regression. Only the
fixed budgets affect exit status. Host load and storage can distort tails.
Never compare a short stability check with an endurance run.

## Accelerated recovery regression

On Linux, run the following command in the locked development environment.

```sh
PYTHONPATH=src .venv/bin/python tools/maintenance_research.py --recovery-week
```

A simulated clock advances every 15 minutes for seven days. SQLite copies,
restore checks and retention writes run on the real scratch filesystem. Each
day uses a fresh synthetic backup with a 23-hour age limit. The check expects
651 verified restores and 21 stale rejections. A two-day retention window
keeps 193 samples including the boundary and records 479 removals. Both the
source and backup bytes must stay unchanged. This exercises time-dependent
logic. Use a separate wall-clock soak to measure sustained resource use.
