# WordPress source lane (Gutenberg pin v24.5.0 = c95168be4c5b891baf0ea083a6612dcbb27a8172)

## Closed: icon collections

`lib/compat/wordpress-7.1/class-wp-icon-collections-registry.php` `register()` sets
`$allowed_keys = array( 'label', 'description' )` and returns false for every other key.
So no collection can be registered `public => false`, and a read route that skips the
`public` test (the control gap the icon-collections controller has versus its sibling
icons routes) has no impact. Do not re-open this lane; the gap is real but unreachable.

## The note/mention kses pair is core's, not Gutenberg's

Gutenberg ships `_wp_kses_allow_note_mention_span()` and
`_wp_kses_sanitize_note_mention_classes()` in `lib/compat/wordpress-7.1/block-comments.php`,
but registers them only under
`if ( ! function_exists( '_wp_kses_allow_note_mention_span' ) )` (line 179). Core 7.1+
already defines both in `src/wp-includes/kses.php`, so on a 7.1 harness the Gutenberg copies
are inert. Test whichever copy the harness loads; quoting the Gutenberg file as the live
surface is wrong.

The seam itself: the allowance adds `class` to `span` for the `pre_comment_content` context
unconditionally (anonymous commenters included), and the reducer that narrows classes to
`wp-note-mention` / `user-N` is a single `pre_comment_content` pass at priority 11 that
self-disables when `wp_filter_kses` is not on that hook. Two questions worth a run:
write-path differential (allowance applies, reducer skipped) and a tokenization
differential between `WP_HTML_Tag_Processor::class_list()` and a real browser parser.

## Read the exclusion list before writing the lead

The WordPress policy kills the two obvious notes/mention angles by name:
* "Usernames and user IDs are not private therefore disclosure and enumeration of usernames and user IDs is not in scope."
* "Brute force, denial of service (DoS), memory exhaustion, phishing, text injection, or social engineering attacks are not in scope."

The only shape that pays here is "a less-privileged user is able to execute a XSS attack on a
higher-privileged user". Mention-email spoofing, mention-driven user enumeration and
notification flooding are all out of scope by those two lines; do not spend a run on them.

## Pin hygiene

* `lib/compat/wordpress-6.9/block-comments.php` 404s at this pin although a docblock points
  at it. Do not treat a docblock pointer as an existing file.
* Scout egress reads files the researcher proxy refuses (the registry file above was
  "refused by the scope proxy" in r1 and returned 200 to the scout sandbox the next tick).
  Verify a path is reachable from the scout sandbox before writing "unreadable" into a
  settlement, and ship the sha256 with the card so the researcher knows the bytes to expect.
* PHP 8.4.28 is present but WordPress cannot boot (no mysqli/pdo/sqlite). `wp_kses`,
  `safecss_filter_attr` and `WP_HTML_Tag_Processor` are DB-free, so a stubbed-core harness
  is the workable shape; chromium headless is available offline for parser comparisons.
