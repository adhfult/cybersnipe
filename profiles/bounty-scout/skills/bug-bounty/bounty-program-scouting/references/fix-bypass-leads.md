# Fix-bypass leads in the hourly scouting body

An hourly scouting body can end with a `## FIX-BYPASS CANDIDATE (start here)` block naming a
repo, a commit and a security fix. Treat it as a continuation lead, not as new work for the
scout.

## Routing (scout does not research)

1. Do **not** work the diff, decide reachability, or build a PoC. That is the researcher stage.
2. Resolve the repo to a HackerOne program from the shortlist's `source_repos`, then re-verify the
   program (`<handle>?format=json`: `submission_state`, `offers_bounties`, policy text). A repo can
   belong to a program ranked near the bottom; the lead outranks the ranking and the handoff should
   say so explicitly (`shortlist_rank`, `shortlist_rank_note`).
3. Pin an **exact** ref: the fix commit SHA is valid and is what the block names. Confirm it is real
   and on the default branch with `api.github.com/repos/<o>/<r>/compare/main...<sha>` —
   `status: behind` means the SHA is an ancestor of `main` (good), `diverged`/`ahead` means it is not.
4. Check the stable-release angle before carding: `releases/latest` gives `tag_name`, and raw files
   at that tag show whether the fix is already shipped. A fix younger than the newest stable tag
   means no stable release contains it — record that, because programs commonly require findings to
   be reproducible on a stable release.
5. Card it for `bounty-researcher` and paste the whole block verbatim into the card body.

## What the scout may verify itself (cheap, no target contact)

- The commit exists, files changed, additions/deletions, and the diff hunks (commit API returns
  `files[].patch` within ~300 lines).
- The PR body/labels — it often reveals whether the change is a port of an existing fix, and
  whether any advisory/GHSA already exists (duplicate risk).
- The project's `SECURITY.md` at the pin: it can widen or narrow what the program accepts (e.g.
  remote-only dev-server issues accepted). Quote it into the card.
- `fixability.py --repo <o>/<r> --ref <sha>` for a fix-delivery score.

## Card must carry the program's own exclusions verbatim

A fix-bypass is usually an "insufficient fix" and often sits in a dev-runtime class the program
may exclude. Quote those exclusion lines into the card so the researcher tests reachability
against the program's standard, not against the diff's intent.
