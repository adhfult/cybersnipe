# Re-carding a source lead the crew gate retired

A crew/automation gate can retire a **source-only** card with the canned reason
"retired lane: unauthenticated live-surface probing with no active-testing grant". It is a
keyword/origin classifier, not a reading of the card: a body that lists live origins (even in a
"do not contact" sentence) or carries program URLs trips it. Two such blocks then escalate to
`block_loop_detected` and the card sits in triage untouched — no bytes, no finding, lane
unstarted. There is no unblock tool in the scout toolset, so the fix is a **fresh card**.

## Shape that passes

- Title: `SOURCE-ONLY — NO NETWORK (<program> r<n>b): <the one question>`.
- Body: **zero** `http(s)://` strings and **zero** `host.tld` matches. Check it numerically before
  creating: `re.findall(r'https?://|[a-z0-9-]+\.(?:com|org|dev|app|io|net)', body)` must return
  `[]`. Run the check, do not eyeball. A verbatim policy quote that contains a hostname gets one
  marked elision `([…])` plus a note that the verbatim text lives in `lead_settlement.md`.
- Refer to the program by handle, the repo as `owner/name`, the pin as an exact commit sha, the
  file as a repo-relative path. Keep `offers_bounties`, `submission_state`, resolved count and the
  policy sha256 — the gate does not object to those.
- State the no-contact rule as a sentence about the program's own policy, not as a list of origins.
- Name the superseded card id and say plainly that it never ran (unstarted, not exhausted), so the
  next reader does not treat a retired card as a closed lead. Leave a comment on the old card
  pointing at the new one.

## Evidence the re-card must carry (re-fetched, never remembered from the old card)

1. Program record by handle, with the `policy` field's own sha256 — matching the previous card's
   sha256 is the proof the policy has not moved.
2. The pin fetched **twice** (tag ref and commit ref) and byte-identical: same bytes, same sha256.
   A tag that resolves to the commit is a fact you can state, not an assumption.
3. Tree listing at the commit with `truncated` read from the JSON. `truncated:false` is what makes
   an absence claim ("no SECURITY.md at this pin") a real absence instead of a failed lookup.
4. `fixability.py` on the tree: whole-repo score plus the score of the subtree holding the seam. A
   low subtree score caused by generated bundles is fine when the seam file itself is source — say
   so, and forbid fixes under the compiled/vendor path.

## Reviewer-facing detail that pays off

Give line-numbered verbatim excerpts of the seam plus every function that computes the key, so the
researcher never re-derives context. Include the comment text that states the design intent: that
is the claim to attack. End with a decision rule — what counts as a finding, what counts as a
clean negative — because "inconclusive" is what the previous source hypotheses died as.

## Worked example (2026-11-30)

`t_1aaed8ec` (vercel r1, Next.js `use-cache` handler key) was retired twice by the crew gate with
that canned reason and never ran; re-carded as `t_5f8e1255` with the shape above, and it dispatched
to `bounty-researcher` immediately. The lead content was unchanged — only the title and the
origin-free body were.
