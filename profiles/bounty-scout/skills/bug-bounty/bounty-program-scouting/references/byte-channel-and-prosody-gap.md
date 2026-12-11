# Handing pinned bytes to the researcher, and what cannot be reached

Measured on the 8x8/Jitsi continuation (card t_38e25f72, 2026-12-03T16Z).

## The card comment channel: real, but with two hard edges

- **~2,000 chars per comment is the readable limit.** A comment longer than that is displayed
  with its tail cut (`…[truncated by omh]`) while `dropped_comments` still reads 0 — the drop
  counter only counts whole comments, not truncation. A post of 2,059 chars lost its last two
  lines; a post of 2,584 lost its closing paragraph. Keep every post under ~1,900 chars
  *including* the `[n/m]` header line, and repair anything longer with a follow-up comment.
- **Secret redaction rewrites source.** `session.auth_token` followed by the equality operator
  is rendered as `session.auth_token=***` in the stored/displayed body. Any quoted line with
  that shape arrives syntactically broken. Post a repair comment that states the real operator
  in words, and tell the researcher to read `=***` as `==` wherever it appears.
- **Checking the delivery.** The `commented` events carry the stored `len`; compare them against
  the text you sent, and re-read the card once after posting. 7 comments / ~12 KB stayed fully
  visible on a fresh card.

## Prosody core is unreachable — stop carrying leads that need it

`api.github.com/repos/prosody/prosody`, `raw.githubusercontent.com/prosody/prosody/0.12.5/util/jid.lua`
and the `github.com/prosody/prosody` page all return 404, and a repository search finds no upstream
mirror. Prosody's server source is off GitHub. Any lead whose decisive fact lives in
`util/jid.lua` (`join`/`bare` escaping and prep), `mod_smacks.lua` or `plugins/muc/muc.lua` cannot
be measured, only assumed — record it as UNMEASURED with the reason, and do not spend a second
tick re-deriving the 404s.

Jitsi's own `tests/prosody/lua/util_spec.lua` carries a `util.jid` stub (`split`/`join`/`prep`/`bare`/`node`,
identity prep, `join` without escaping, `bare` without lowercasing). Ship that stub with the code so the
researcher executes against the repo's model and states the prep assumption explicitly rather than
inventing one.

What IS reachable and worth shipping for Jitsi token work: the whole of
`resources/prosody-plugins/token/util.lib.lua` (661 lines), `mod_auth_token.lua`, `mod_token_verification.lua`,
`mod_muc_allowners.lua`, and `resources/prosody-plugins/util.lib.lua`'s `extract_subdomain`
(`^%[([^%]]+)%](.+)$` — first `]` splits, no leading `[` means no subdomain) plus `ends_with`.
