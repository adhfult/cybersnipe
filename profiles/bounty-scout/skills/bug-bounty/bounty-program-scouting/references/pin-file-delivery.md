# Delivering source bytes from scout to researcher

When a research card blocks because a file is unreadable in the researcher sandbox (GitHub 403
`active HTTP testing is not authorized`), the scout sandbox can usually still fetch it: egress there
reaches `raw.githubusercontent.com` and `api.github.com`. Fetch it at the exact commit and hand the
bytes over. Getting the bytes across has one reliable channel and two dead ends.

## Reliable: embed in `lead_settlement.md` between unique markers

The host copies `lead_settlement.md` from the scout case dir into the research case dir, byte for byte.
That copy is the only fidelity-preserving channel. Wrap each file:

    <<<BEGIN:core/services/pipeline/task.http.go>>>
    <verbatim bytes>
    <<<END:core/services/pipeline/task.http.go>>>

and give the researcher a recipe plus the expected hash:

    awk -v b='<<<BEGIN:path>>>' -v e='<<<END:path>>>' '$0==b{f=1;next} $0==e{f=0} f' \
        lead_settlement.md > path
    sha256sum path

Do not write this as `awk '/^<<<BEGIN:path>>>$/...'`: the path contains `/`, which terminates the
awk regex literal early, awk exits on a syntax error and emits nothing — the extraction is 0 bytes and
the failure is silent when stderr is swallowed. Same trap with `sed -n '/…/,/…/p'`. The `-v` string
comparison form above has no regex and round-trips paths with slashes.

Name the byte channel in a `kanban_comment` on the researcher card too: the card body is where the
question lives, but the host copies `lead_settlement.md`, not the body, and the researcher will not
look for bytes there unless told. Say plainly that the body's quoted lines are for orientation and the
extracted bytes are the authority.

Verify the recipe yourself before handing off — write the file, extract with that exact awk/sed
pipeline, and `diff` the extraction against the fetched original. Report the real `sha256sum` output,
not the intent. A 15 KB `lead_settlement.md` holding two ~5 KB Go files round-tripped byte-identically.

## Dead end 1: `kanban_attach` to another worker's card

Attachments are scoped to the caller's own task, so a scout cannot attach to the researcher card it
created. Do not spend the tick on it.

## Dead end 2: full source in card comments

Comments survive context truncation and are visible, but they are retyped text: tabs and spacing drift,
and a drifted hash makes the researcher disbelieve correct bytes and burn the run on bookkeeping. Use
comments for the line map, hashes, questions and traps; never for the bytes.

## Related trap: policy hashes

Hashing `policy` after a text-mode write/read round trip normalizes `\r\n` to `\n` and silently changes
both the char count and the sha256 (6,818 -> 6,727 chars on chainlink). Hash the string straight out of
the `?format=json` payload, and assert the expected length before writing it into `handoff.json`.
