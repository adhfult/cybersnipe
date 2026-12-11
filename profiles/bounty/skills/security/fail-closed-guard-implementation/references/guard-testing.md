# Testing a fail-closed guard offline

Everything here runs with no network, no live board, no target contact. Fixtures
are synthetic files in a temp dir; the clock is injected.

## 1. Baseline first

```
<venv>/bin/python3 -m unittest discover -s tests -p 'test_*.py'
```

Record `Ran N tests ... OK (skipped=M)`. If a test needs a package the system
interpreter lacks, use the project's runtime venv; note which interpreter runs
which shard.

**Use the runner the suite was written for, and prove it is the same one.** A
pytest-style suite run under `unittest discover` collects a subset, misreports
the count, and surfaces dozens of failures that are runner artifacts — which
reads as "your change broke everything". Two checks before believing any
failure count:

- Compare the collected total against the number you were told was green. A
  drop (e.g. 491 → 384) means the wrong collector, not broken code.
- A suite that imports `pytest` or uses `pytest.raises`/`tmp_path` is not a
  unittest suite. Find the interpreter that actually has the package
  (`find / -name pytest -type f`), rather than concluding pytest is absent
  because the project venv lacks it.

Also: a `grep` for an import can be fooled by a function-local `import x`
inside one test method. Check the module-level import block, not the first
match in the file.

## 2. Clock matrix

For a window of `MAX_AGE` over a fixture stamped `T`, every row is one test:

| now | expected | why |
|---|---|---|
| `T` | pass | zero age |
| `T + MAX_AGE` | pass | boundary is inclusive |
| `T + MAX_AGE + 1µs` | deny | first stale instant |
| `T + 30 days` | deny | plainly stale |
| `T - 1s` | deny | future stamp |
| real now (no `now=`) | deny | default clock refuses an old fixture |

Plus, with the stamp mutated instead of the clock:

- `None`, `''`, `'   '`, `12345`, `[]`, `{}` → deny (wrong type / empty)
- key deleted → deny (missing)
- `'2026-01-01T00:00:00'` → deny (naive, no tz)
- `'yesterday'` → deny (unparseable)
- `'2025-12-31T19:00:00-05:00'` → pass at `T=2026-01-01T00:00:00Z` (same instant)
- `max_age=MAX_AGE/2` → deny (owner tightened)

Assert the message contains the distinguishing word (`stale` / `future`) so a
denial for the wrong reason does not pass.

## 3. Mutation check

Prove the tests guard the code, not just the fixture:

```
cp script.py /tmp/script.bak
# delete the check call, or loosen the constant
<run suite>   # must FAIL
cp /tmp/script.bak script.py
<run suite>   # must be OK again
```

Run at least three mutations: remove the check from each call site, and loosen
the window to 2×. Record how many tests each breaks in the project notes.

**A surviving mutation is a finding.** If removing the check from `authorize()`
leaves the suite green, check whether another call site (`min_interval()`, a
shared helper) still enforces it. Confirm by removing *all* call sites; only
then is a green suite evidence the test is weak.

## 4. Offline CLI verification

The unit tests prove the function; this proves the entry point wires it.

```
T=$(mktemp -d); cat > $T/scope.json <<'EOF'
{ ...synthetic scope with a fixed verified_at... }
EOF
python scripts/guard.py $T/scope.json <url> --now 2026-01-01T12:00:00Z   # exit 0
python scripts/guard.py $T/scope.json <url> --now 2026-01-02T00:00:01Z   # exit 1, 'stale'
python scripts/guard.py $T/scope.json <url>                              # exit 1, real clock
rm -rf $T
```

Capture `exit=$?` after each run; assert on both the code and the message.

## 5. Chained gates: test the whole chain, and test the ordering

A gate that calls other gates (a submit path running packet → duplicate →
review → approval) needs tests over the *chain*, not only each part. Build one
valid fixture, then break exactly one thing per case and assert the denial —
that isolates which gate fired.

Two properties are easy to miss and deserve their own tests:

- **The happy path returns ids and performs no side effect.** Assert the action
did not happen (no output file, no submission record), so "passed" never means
"did it".
- **Ordering cannot be rescued.** A valid approval must not rescue a bad packet,
and a valid packet must not rescue a bad approval. One test each direction.

Enumerate deny cases by category, not by incident: missing files, empty or
escaping artifacts, out-of-scope asset, incomplete prerequisite record,
attempt-marker present, wrong-case/consumed approval, stale timestamps.
Mutation-check by deleting one gate's call and confirming only its own tests
fail.

## 6. Repointing existing tests

When a new gate breaks existing tests, the failure message should name the new
rule (`scope verification is stale (age 316 days ...)`). If it does, the tests
were relying on the gate being absent — pin `now=NOW` in them. If the message
names something else, the gate has a bug.

Prefer a single module-level `NOW` constant next to the fixture and import it
from the sibling test module, so every test in the tree agrees on the clock.
