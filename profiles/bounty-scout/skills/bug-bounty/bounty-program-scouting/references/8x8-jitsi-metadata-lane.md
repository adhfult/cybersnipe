# 8x8 / Jitsi is the only program that survives every screen — what is settled at the pin

Measured 2026-11-21 (scout tick 20:xx, card `t_5f0ec9d3`). This is the program the pipeline has
actually converted (`t_5f5f40fb` confirmed + fix packet), so when the live lanes are dead it is the
correct place to go deeper instead of opening a new program.

## Why it survives, in one line each

- **Cash**: `offers_bounties: true`, `submission_state: open`, **1,363 resolved reports**,
  `default_currency: usd` — and **zero `$` figures anywhere in the policy text** (re-confirmed on
  2026-11-21; the only award language is L125 *"Vulnerabilities disclosed under Responsible
  Disclosure assets will not be eligible for bounties."*). Quote the flags; never invent a ceiling.
- **Code-level reports are downgraded, not rejected** (L55), which is what makes an offline run
  worth carding at all.
- **Source is in scope by the policy's own words** (L40 `* Source Code: https://github.com/jitsi`)
  and it is Apache-2.0 Lua/JS, so `fix.patch` + `fix-test/` are deliverable.
  **But L58 `**Out of Scope:**` (from L59 `▶︎ Not actively maintained or archived repositories`) is a
  36-row repo list that subtracts from that blanket grant** — `jitsi-meet-file-sharing-service` is row
  L79 there, alongside `jitsi` (desktop), `jicofo`-adjacent tooling, `Smack`, `jitsi-meet-torture`,
  `jitsi-meet-logger`, `excalidraw*`, `zrtp4j` and the rest. Check a repo against that list before
  carding it; L124 (`"Vulnerabilities disclosed under Responsible Disclosure assets will not be
  eligible for bounties."`) is what makes an out-of-scope row unpaid rather than merely low severity.
  Of the 35 shortlist `source_repos` rows, only `jitsi-meet` survives the subtraction (verified
  2026-12-03T21, policy 12,882 chars, sha256 `95b9c99c…ed739a`).
- **No live grant is needed** for a source-only card here — which is why this is the right pick in a
  tick where every live lane has expired.

## The pin and its traps

`stable/jitsi-meet_11509` → `c5bf9948a5dab6f63d86508bfb93c1c4653060f2` (release `2.0.11509`,
2026-11-16, `prerelease: false`; `releases/latest` confirms it is newest). Tags come back with the
junk `vtesting1.2.3` / `v0.0.1` first — skip them.

- **The whole-repo recursive tree is truncated by the egress proxy at 923,904 B** and the saved file
  is unterminated JSON (`json.load` → `Unterminated string`). Use the path-scoped tree instead:
  `api.github.com/repos/jitsi/jitsi-meet/git/trees/<sha>:resources/prosody-plugins` (19,589 B,
  `truncated: false`, 77 `.lua` files). Generalise: when `?recursive=1` fails to parse, scope the
  tree to the directory you care about rather than assuming the repo is small.
- All 77 plugin `.lua` files fetch 200 from the scout sandbox; a scout can therefore enumerate a
  whole prosody directory itself and hand the researcher a *settled* question instead of a hunt.
- At this pin several plugins carry long "how this module works" prose headers. **Prose in the file
  is not evidence** — cite code lines.

## Settled at the pin (do not re-derive)

**H3 broad form — "some module over-allows any metadata key" — is falsified.** Exactly **two**
modules register `jitsi-metadata-allow-moderation` across all 77 files:

- `mod_audio_translation_component.lua:679` — only when `key == ENABLED_METADATA_KEY`
  (`audioTranslation`); `false` unless `is_feature_allowed('live-translation', …)`; stores a rebuilt
  `{ enabled = <bool> }`.
- `mod_filter_iq_rayo.lua:309-333` — only when `key == 'recording'` **and** the payload carries
  `isTranscribingEnabled`/`isRecordingRequested`; non-moderators need the `transcription` JWT
  feature and get a **2-key rebuilt table** (`:317-320`); every other key → `nil`.
- Gate helper `util.lib.lua:314-320`: `features[ft] == "true" or features[ft] == true`, else
  `is_moderator` (so no token features ⇒ moderator-only).
- `blocked_metadata_keys` (`mod_room_metadata_component.lua:100-124`) contains `recordingParams`,
  `transcriberType`, `transcription`, `services`, `moderators`, `participants` — but **not**
  `recording`, which is why the rayo hook exists for it.

**H2 broad form — "an unapproved joiner reaches `member` in the lobby" — is falsified.**
`mod_muc_lobby_rooms.lua:583-656`: early return for non-members-only rooms and focus (`:586`);
grant at `:614-616` requires `whitelistJoin`, which comes only from the operator's
`muc_lobby_whitelist` set (`:111`, `:601-603`) matching the joiner's **domain or bare JID**, or from
supplying `room:get_password()` (`:605-608`). Everything else gets 406 (`:629-637`) or 407 + lobbyroom
(`:642-654`). No self-serveable route.

## What is genuinely open (the shape a card should carry)

The asymmetry between the two code paths that write the **same** metadata key:

- main room: `mod_filter_iq_rayo.lua:317-320` — non-moderator output is rebuilt to two booleans;
- vnode→main forwarding: `mod_visitors_component.lua:397-410` — `json.decode` of `<recording-metadata>`
  is assigned **whole** to `room.jitsiMetadata.recording` (`:410`) behind only a `from_vnode`
  provenance check (`:399-403`), with no feature re-check and no key filtering;
- producer: `mod_fmuc.lua:98-110` `send_recording_metadata_update()` encodes the vnode-local
  `room.jitsiMetadata.recording` verbatim;
- broadcast: `get_client_metadata` (`mod_room_metadata_component.lua:157-168`) strips only
  `transcription.httpHeaders`, so `recording.*` reaches every non-admin occupant, and jicofo gets
  `room.jitsiMetadata` wholesale.

The decisive question is therefore **who can write the vnode-local `recording` table**, not whether a
hook over-allows. Fix shape: mirror the rayo whitelist in `mod_visitors_component` and/or add
`recording` to the stripped keys.

## CLOSED 2026-11-21 (scout tick 21:xx): the whole lane is dead, do not card 8x8 again on it

`t_5f0ec9d3` falsified H1 (only producer is `mod_fmuc.lua:123` encoding the already-sanitised
vnode-local table; visitors are forced to role `visitor` at `mod_fmuc.lua:171`). The one residual it
left — *does jicofo act on `isRecordingRequested` / a non-boolean placed by a transcription-feature
visitor?* — was unanswerable in the researcher sandbox only because `github.com/jitsi/jicofo` was
403 there, so the scout settled it directly:

- Pin: `jitsi/jicofo` annotated tag **`stable/jitsi-meet_11509`** → tag object
  `c6108d77795cf040a7d5d3ea8ebf9d3b96c76f4e` → commit
  **`6336123908ef29a5a50e7b0799c49831a69a7cd4`** (`releases/latest` agrees, 2026-11-16).
  jicofo's Jibri code is Kotlin: `jicofo/src/main/kotlin/org/jitsi/jicofo/jibri/`.
- `BaseJibri.kt:178-183` — `if (ConferenceConfig.config.enableModeratorChecks) { verifyModeratorRole(iq)?.let {
  logger.warn("Ignored Jibri request from non-moderator."); return IQ.createErrorResponse(iq, it) }` ; `:235-246`
  returns `forbidden`/`not_allowed` for any role without `hasModeratorRights()`.
- `reference.conf:23-24` ships `enable-moderator-checks = true` as the default.
- `JitsiMeetConferenceImpl.java` (127,076 B at the pin) has **zero** occurrences of
  `isRecordingRequested`/`isTranscribingEnabled`: jicofo acts on a client `JibriIq`, never on room
  metadata, so the `get_client_metadata` broadcast gap has no instruction channel to abuse.

Net: no reportable 8x8 candidate remains in this area; the missing key whitelist at
`mod_visitors_component.lua:405-410` is defence-in-depth only. A future 8x8 card must open a
*different* lane (client-side, jitsi-meet TS, or jvb), not this one.

## Do not re-card

`t_5f5f40fb` closed the `watchRTCConfigParams.rtcApiKey` lead at this pin (confirmed, with fix
packet) — retired. `t_ce730cc9` closed the T01–T22 config-whitelist matrix.

## 8x8 is also a LIVE program — the policy *directs* testing at meet.jit.si / 8x8.vc

Correcting the "no live grant is needed" framing above: policy lines 47–49 require it —
"Vulnerability submissions must include practical exploitation demonstrations on one of the following
environments / ▶︎ The public Jitsi Meet instance (meet.jit.si) / ▶︎ 8x8 Video Meetings platform (8x8.vc)".
Both are quotable as bare origins, are reachable unauthenticated, and lines 7/17/103 say "Testing
accounts or credentials are not being provided at this time." — so no account is needed. Line 214 is
only "The [Gold Standard Safe Harbor](…/safe_harbor) applies."; the linked page is a **1,807-byte JS
shell** unauthenticated, so quote the reference line, never an invented safe-harbor sentence.
Lines 210–211 require `X-HackerOne: [H1 username]` appended to the User-Agent on every request.

Rank note: 8x8-bounty sat at **53** on the 2026-11-24 array, because ranks 0–52 each fail on policy
text (twilio 25/39/49 accounts + table-only scope; amazonvrp puts AWS-customer assets "strictly out of
scope" and excludes ip-ranges; pingidentity/shopify/mercadolibre/att/spotify/stripe/valve/starbucks/
tiktok have no authorization sentence at all; bybit/ring/krisp/clear require signup). Re-derive the
index every tick; the handle is the only stable key.

## CLOSED 2026-11-24: the shared-video iframe cannot be pointed at an arbitrary origin

Refuted end to end at `c5bf9948…`, so do not re-open it: the receiver calls the allowlist
(`react/features/shared-video/middleware.ts:99`); `DEFAULT_ALLOWED_URL_DOMAINS = ['youtube.com']`
(`constants.ts`) is always merged with tenant config/branding (`middleware.ts:197-204`); an
`http(s)` URL to any other host hits the confirm dialog (`functions.ts:135-137`), never playback.
Non-URL strings *do* skip the prompt (`new URL` throws → `functions.ts:138-139`) but they render via
`SharedVideo.tsx` `getManager()` → `YoutubeVideoManager.tsx:4,229` (react-youtube `videoId`), i.e. a
fixed `youtube.com/embed/` origin. `javascript:`/`data:` are rejected by the protocol check at
`functions.ts:135`. The `confirmShowVideo` sticky bypass (`middleware.ts:95-104`) is consent scope,
not an origin bypass.

The lane that was opened instead (card `t_a611dc7b`): `deep-linking/functions.web.ts:37-41` templates
`window.location.href` into `intent://…#Intent;scheme=…;package=…;end` with no escaping of the
fragment, and `openDesktopApp.web.ts:15-19` rewrites only the scheme. `URI_PROTOCOL_PATTERN` is
`'^([a-z][a-z0-9\\.\\+-]*:)'` (`base/util/uri.ts:60`) — scheme only, so everything after it survives.
