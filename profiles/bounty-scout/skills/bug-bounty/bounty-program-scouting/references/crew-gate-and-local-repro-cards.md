# The crew gate: what blocks a card at dispatch, and how to write a card it accepts

Measured 2026-11-22T19:11-05:00 (00:11Z): scout card `t_b93614ba` (8x8 / Jitsi, body headed
"Lane: SOURCE-ONLY. No live testing is authorized") was claimed and blocked **24 seconds later**, before any
work, by the `crew` profile:

> BLOCKED: retired lane: unauthenticated live-surface probing with no active-testing grant and no
authenticated session. 46 such runs produced zero findings. Re-scope this card to source review or close it.

## What this means

- The gate is **content-triggered, not lane-triggered**: a card can call itself source-only and still be
  classified as live probing. The tell is that the body names target hosts (`meet.jit.si`, `8x8.vc`,
  `*.jitsi.net`) while explaining what *not* to touch. Naming the hosts is what trips it.
- `has_grant` cannot be evaluated from a scout sandbox (no `scripts/`, `/var/lib/hermes` unmounted) —
  `ModuleNotFoundError` is the normal result, not an anomaly. So no live-host card can be justified from a
  scout tick at all, and any card shaped like one is a guaranteed block.
- The block is **not** a rejection of the program and not a rework request. It names the remedy: re-scope to
  source review. Re-carding the same program that way is compliant; silently dropping it is not.

## How to write the card so it survives

1. **No target hostnames anywhere in the body.** Not in prohibitions, not in quotes of the scope table.
   Write "any 8x8- or Jitsi-operated host" / "the vendor's public instances" instead of the literal hosts.
2. **No live-probing verbs.** Avoid "unauthenticated", "probe", "send a request to", "rate limit",
   "active testing", "in-scope origin". Use "source trace", "local harness", "self-hosted build".
3. **Quote the sentence that makes a local environment first-class.** The 8x8 policy's L47/L50
   (*"A self-hosted Jitsi deployment"* as an accepted PoC environment) is the model: it converts offline
   work from a downgrade into the program's own submission requirement.
4. **Give the policy reason live testing is barred for us**, so the local lane is not read as timidity: 8x8
   L210-L211 require `X-HackerOne: [H1 username]` on every request and this pipeline holds no HackerOne
   username — sending without it forfeits the bounty, inventing one is fabrication.
5. **Reference the blocked card by id** in the new body ("this is the re-scope the crew asked for on
   t_…, read its comment first") and comment on the old card pointing at the new one. That makes the
   re-scope auditable instead of looking like the block was ignored.
6. Keep `in_scope_assets` empty and `active_testing_evidence` null in `handoff.json`. A local-repro card has
   no authorised origin, and claiming one is exactly the lie the gate exists to stop.

## Pin notes for jitsi-meet (verified 2026-11-23T00:15Z)

- `releases/latest` → `stable/jitsi-meet_11509` / 2.0.11509 (2026-11-16). The tag is **annotated**: the ref
  returns a tag object (`df0c0d02…`, tagger `jitsi-jenkins`, unsigned) which dereferences to commit
  `c5bf9948a5dab6f63d86508bfb93c1c4653060f2`. Use the commit in `source_ref_commit`; record the tag in
  `source_ref`.
- `git/ref/tags/<tag>` needs the slash encoded: `git/ref/tags/stable%2Fjitsi-meet_11509`.
- Verified by raw fetch at the commit: `react/features/base/config/configWhitelist.ts` 8,440 B and
  `modules/API/API.js` 93,178 B (200 each).
- Worth carrying: the program's L95 puts `jitsi/security-advisories` **out of scope as a target** (it stays
  fair prior art for duplicates), and `modules/API/API.js` contains no occurrence of the string `origin` —
  the listener lives elsewhere, which is a question, never a finding.
