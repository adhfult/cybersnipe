# Counting completed records

This experiment counts newline bytes from standard input. Each newline marks
one completed record, including an empty record. A truncated last record
without a newline is ignored. This does not validate JSON or delivery status.
The experiment has no dependencies on the main package or real logs.

From this directory on Linux with Python, rustc, Clang 19 and Blood 0.0.26 available, run

```sh
out=$(mktemp -d)
blood test --offline
blood build --offline --release -o "$out/bloodcount"
rustc -O -C strip=symbols -C target-cpu=native main.rs -o "$out/rustcount"
python3 compare.py "$out/bloodcount" "$out/rustcount"
```

Blood 0.0.25 passed the same source test and build without the newer
`--offline` flag. No external Blood packages are used. The harness checks
empty input, a partial record, CRLF, empty lines, a buffer boundary and
non-UTF-8 bytes. It measures fresh processes reading an empty stream and a
16 MiB file with 262,144 complete synthetic lines and a partial tail. It
discards one warmup and reports the median of 15 runs, including startup.
GNU time, when installed, measures peak RSS on a separate run.

| Implementation | Empty (ms) | File (ms) | Peak RSS (KiB) | Executable bytes |
|---|---:|---:|---:|---:|
| Python 3.12.14 | 18.95 | 33.02 | 6,528 | Uses interpreter |
| Rust 1.85.1 | 1.30 | 5.33 | 1,056 | 399,872 |
| Blood 0.0.25 | 1.18 | 5.01 | 832 | 219,464 |
| Blood 0.0.26 | 1.18 | 4.75 | 932 | 215,368 |

These are one Linux x86-64 cloud machine's results with cached input. Compiler
defaults, CPU features and scheduling affect them. The native tools had much
lower startup costs here. The difference between the native builds is too
small to base an architecture decision on. No model, service or production
workload was benchmarked. Keep this experiment independent of the application.
