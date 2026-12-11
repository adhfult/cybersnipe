# Inventory a Go handler package by sink, not by substring (chainlink, 2026-11-26T16)

When a card asks which handlers consume an attacker-influenced value, `grep 'Inputs(inputs)'` (or any one call-site
name) under-enumerates twice:

1. It misses handlers that consume the slice directly — chainlink's `task.vrfv2plus.go` checks `len(inputs) != 1` (`:44`)
   and reads `inputs[0].Value` (`:50`) with no `CheckInputs` call at all.
2. It misses the dominant channel entirely. Most handlers resolve their *parameters* from a shared `vars` map
   (`VarExpr(t.Field, vars)`): 35 of 41 chainlink task types. Whatever writes into `vars` (in chainlink,
   `reconstructResults` → `s.vars.Set(task.DotID(), result.Value)`) therefore reaches nearly the whole package.

Do this instead: enumerate three signatures separately and report counts for each — (a) call sites that keep a
validation helper's return value, (b) direct indexing of the argument slice, (c) parameter resolution through the
shared context map. Then state the consumer set in the broader signature; the narrower one understates surface by an
order of magnitude and looks like rigour while being wrong.

## Closing a predecessor's "executed at the wrong tag" gap

A researcher whose source grant lapsed mid-run will execute files at the previous tag and flag it as a publication
risk. The scout can settle it cheaply because scout egress reaches `raw.githubusercontent.com`: fetch the same path at
both tags, `wc -c` and `sha256sum` each, `diff` the rc branch too, and hand the researcher the sizes/hashes plus the
line-numbered excerpts. Then the card can say "do not re-litigate this" and the researcher spends its budget on the open
question instead of the fetch that failed last time.
