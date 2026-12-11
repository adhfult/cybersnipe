# Program scope notes (verified from policy text)

## basecamp (rank 3 in program_shortlist.json, 2026-12)

Cash is real and stated in policy, not the flag: offers_bounties=true, submission_state=open,
resolved_report_count=641, "**Bounties range from USD $100 to $10,000**".

Open-source eligibility is *conditional*, and this is the trap:

- In scope: Fizzy, ONCE Campfire, ONCE Writebook, Trix, Stimulus, "other first-party
  open-source projects under the Basecamp org".
- But: "In general, vulnerabilities in our open-source projects that don't translate into a
  vulnerability in our paid in-scope apps won't be eligible for a bounty."
- Fizzy is explicitly excluded ("Fizzy is not eligible for bounties as it's a free app"), so the
  fresh 2026 Kanban code is useless for cash even though it is the most under-scrutinized repo.
- Only two repos have a paid-app bridge: **Trix** ("Used in HEY") and **Stimulus** (HEY and
  Basecamp). Campfire/Writebook/Mission-Control-style repos have no paid translation -> skip.

So basecamp is a source-viable program only through Trix or Stimulus, and the card must quote
the bridge sentence.

## Trix sanitizer state at v2.1.19 (latest stable, 2026-05-09)

The obvious seams are already reported: main carries post-release fixes for
`data-trix-serialized-attributes` (H1 #3581911, already in the release), `<style>` elements
(#1369), angle brackets in attachment JSON (#1338), and serialized-attribute overrides (#1370).
Testing those in the released tag is a duplicate.

The channel that main does NOT fix (checked at main 2026-12):

- `models/editor.js` `loadHTML()` parses stored HTML with `HTMLParser.parse` and never calls
  `HTMLSanitizer`.
- `config/text_attributes.js` href parser returns `link.getAttribute("href")` unfiltered.
- `views/piece_view.js` `createContainerElement()` -> `makeElement('a', {href: value})` ->
  `setAttribute` (main only swapped `document.createTextNode` for `callDocumentMethod`).

Honest caveat to hand the researcher: an editor loaded with the author's own draft is self-XSS;
the paid chain needs received content reaching a Trix editor in HEY, which cannot be verified
without an account.
