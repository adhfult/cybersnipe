# Named inputs: verify content, not existence

A card's "read this first" file can exist, be plausibly sized, and belong to a **different program**.

## Measured case

A gocardless card stated: *"A `lead_settlement.md` was written by the scout this run and copied into
this workspace. It settles scope questions (S1–S5)."* The file was present in the mounted workspace,
5,484 B, 61 lines. It was the **s-pankki** settlement — mtime three days older than the run, mapping
that program's continuation legs (`A01…J03`) to a different card, and ending by explaining why
gocardless was chosen *instead* of s-pankki. It settled nothing about the program under test.

Treating it as authoritative would have injected a foreign program's scope decisions into the run.

## Rule

Before inheriting any quote, scope decision or hypothesis statement from a named input:

1. `stat` it — is the mtime from this run (or plausibly the tick that produced the card)?
2. Grep it for **your** program name, **your** card id, and the section labels the card promised
   (`S1`–`S5` and the like). If they are absent, the file is not the one described.
3. If it fails either check, record `UNVERIFIED (named input absent)` in `ledger.md` and derive scope
   only from (a) the machine grant (`researcher-scope.json` / `scope.json`) and (b) the pinned policy
   text you can read yourself.
4. Say plainly in the completion handoff that the named input was the wrong file. The next run
   inherits your ledger, so an unflagged stale file gets re-read forever.

## Why it recurs

The scout tick copies its most recent settlement into whatever case dir it cards, so a run that
follows a different program can receive the previous program's document under an unchanged filename.
Filename is not provenance.
