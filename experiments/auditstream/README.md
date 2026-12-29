# Synthetic audit stream comparison

These independent programs read standard input and write standard output.
They have no production integration. Only use synthetic input. The redaction
experiment strips a field from a single defined format. It is not a general
purpose privacy filter.

## Protocol

The first byte chooses summary (`S`) or JSON Lines (`R`). Empty input or a
different mode exits with status 2. The remaining input contains LF-terminated
rows of at most 255 bytes before the LF. Each row has a status (`O` or `E`),
one to six decimal ASCII digits representing elapsed milliseconds, and an
opaque, nonempty UTF-8 note. Commas separate the fields. Everything after
the second comma belongs to the note. Quoting has no special meaning.
Malformed lines, including an incomplete final row, are rejected once.
Implementations cap the row buffer and continue at the next LF.

Summary emits one line with five comma-separated integers in this order.

1. Accepted rows
2. Rejected rows
3. Accepted errors
4. Total accepted milliseconds
5. Status changes between consecutive accepted rows

JSON Lines emits just the status and integer milliseconds of accepted rows.
Invalid input and notes must never be copied into output.

## Run the comparison

Use Linux x86-64 with Python 3.11+, rustc, Blood 0.0.26, Clang 19 and optionally
GNU time. Run from this directory with the compilers on PATH.

```sh
python3 build.py
```

To include the previous compiler, supply both local executables.

```sh
python3 build.py --blood /path/to/0.0.25/blood --blood blood
```

The experiment uses only standard libraries. Blood 0.0.25 lacks the newer
offline option. The script tests both native implementations and builds each
three times in a temporary output directory. Build figures include compiler
caches and follow unit tests. They are not clean toolchain installation times.
Rust uses optimized native CPU code and stripped symbols. Blood uses its
release defaults. Native executable sizes exclude shared libraries.

To compare existing trusted binaries, use `python3 compare.py /path/to/binary`.
The harness first checks explicit fixtures, malformed modes, invalid UTF-8,
overlong rows and read boundaries. It then creates 100,000 synthetic rows
with a fixed seed, with every tenth row deliberately invalid. Expected output
is constructed from the generator's decisions independently of each parser.
It checks the complete output after the warmup and every measured run.

Each measured subprocess reads a regular file and writes a regular file.
Timing includes startup, processing, buffered output and exit. The harness
rotates execution order, excludes the first run, and measures 21 runs per
workload. Reported p95 uses nearest rank. Peak RSS is measured with GNU time
in one additional run with output discarded. The [performance report](../../docs/PERFORMANCE.md)
explains the results and limits.
