# Continuation blocks and void handles

A CONTINUATION block in the scout task body can name a handle that is not a real program. Verify the handle
before carrying its leads — otherwise the research card inherits hypotheses that belong to no scope.

## Three cheap probes that decide it

1. `python3 fetch.py "https://hackerone.com/<handle>?format=json"` → `STATUS 404` with body
   `{"status":404,"error":"Not Found"}` means no policy feed exists; a real program returns 200 with a
   `policy` field.
2. `python3 fetch.py "https://hackerone.com/<handle>"` → 404 (the HTML page is a ~1.7 KB error shell).
3. `grep -c "<handle>" program_shortlist.json` → 0, and `grep -c "<handle>" sitemap-letter.xml` → 0 after
   `fetch.py "https://hackerone.com/sitemap.xml?first=<first-letter>"`. Check that the letter page really was
   fetched (it is ~1.9 MB and lists dozens of neighbours sharing the prefix) — a grep zero on an empty file
   proves nothing.

All four zeros together = the handle has no directory entry, no `submission_state`, no policy and therefore no
scope that could grant an origin.

## What to write

- Record the probes **with their byte counts and status codes** in `lead_settlement.md` and in the handoff's
  `continuation` object (`supplied_handle`, `disposition`, `evidence[]`).
- Keep the inherited hypotheses labelled **UNMEASURED, not REFUTED**. Nothing was measured against a real
  origin, so calling them refuted is a fabricated negative — the same error the previous run avoided when its
  proxy refused the origin.
- Paste the continuation block verbatim into the settlement file, then state explicitly that the researcher
  must not inherit, re-test, or report those leads.
- The continuation rule's own escape clause then applies ("only select a new program when there is no
  continuation block, or when the leads are settled or the program is no longer cash-paying/open"), so select a
  fresh program and say so in `reason`.

## Pitfall: quoting policy sentences

When a policy sentence contains markdown (a `[label](url)` link, emphasis), a hand-retyped copy stops being
verbatim and the `quote in policy` check fails. Extract the substring programmatically from the saved policy
JSON and paste that, then assert `quote in policy` for every quoted string before writing the handoff — a
reformatted quote is a fabricated quote even when the words are right.
