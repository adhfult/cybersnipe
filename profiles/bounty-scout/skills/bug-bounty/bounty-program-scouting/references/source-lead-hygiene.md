# Falsify a source lead against the stored value before carding it

A lead that reads alarming in a diff is usually dead one dereference further in. Card only
claims you traced to the value or path they actually reach, or the researcher spends a tick
replaying your mistake.

- "Secret is logged": check what the logged variable holds. A config field that looks like a
token is often a keyring id (`secret-<uuid>`); the debug line prints the id, not the secret.
- "File keeps a permissive mode": check the write primitive. Write-temp-then-rename makes the
destination inherit the temp file's mode, so a pre-existing 0666 destination becomes 0400 --
the opposite of the claim. Residual risk lives only in the Windows rename branch.
- Rank leads by who controls the input, not by how loud the sink is. An untrusted cloned repo's
  config file is worth more than a local-only FIFO symlink swap that needs a writable parent dir.
- Re-read every cited function on the default branch as well as the tag. Byte-identical means the
  seam is still open; a diff means the fix landed and the lead is a duplicate.
- Keep one lead numbering and one settle order, in a comment. A card body that orders "L2, L3"
  without defining L1 sends the researcher at the wrong lead; post the numbering after the body.
- A program whose scope table renders only as a JS shell cannot be re-verified: say so and cite the
  shortlist's `source_payability` as the (host-side) evidence, never as something you read.
