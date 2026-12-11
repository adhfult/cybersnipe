# Prosody 13 MUC: where a mirrored join's payload goes

Settled from Prosody 13.0.6 for the 8x8/jitsi-meet visitor lane (`t_b178939a`). Reusable whenever a
finding depends on a stanza *payload* being rebroadcast by a MUC room.

## Reading the source
- Upstream lives in hg; `prosody.im`, `hg.prosody.im`, `packages.prosody.im`, `codeberg.org`,
  `sources.debian.org` are typically refused by the case proxy. `raw.githubusercontent.com` + the
  GitHub API work. Full tree with release tags `0.10.3 … 13.0.6`: `acheck/prosody-git`
  (`raw.githubusercontent.com/acheck/prosody-git/<tag>/plugins/muc/...`). Disclose it as a
  third-party mirror.
- docker-jitsi-meet ships **13.x**: `prosody/Dockerfile` `ARG PROSODY_PACKAGE_VERSION="13.*"` from
  the prosody.im apt repo. Its only core edit is `sed -i '/idna_to_ascii/d' .../util/jid.lua`;
  `jitsi-meet-prosody` contributes only `prosody-plugins/*`. No patch touches MUC.

## Three traps that flip a verdict
1. **`stanza:tag()` is cursor-based and returns `self`** (`util/stanza.lua` `tag`, `up`, `last_add`).
   `s:tag('x',{xmlns=muc}); s:tag('password'):text(p)` puts `<password>` **inside** `<x>`, not as a
   sibling. Never infer shape from call order — serialise (`tostring(st)`) or assert `get_child`.
2. **Occupant presence is stored filtered** (`plugins/muc/occupant.lib.lua` `set_session` ->
   `util.filter_muc_x`), dropping direct children whose `attr.xmlns` is `…muc` or `…muc#user`.
   `publicise_occupant_status` and `send_occupant_list` clone *that* stored copy, so a join-time
   `<x xmlns='…muc'>` and everything inside it never reaches another occupant.
3. **`get_child(name, xmlns)` matches `child.attr.xmlns == xmlns` exactly.** A child that merely
   inherits the namespace has `attr.xmlns == nil` in a locally built stanza, so the password gate
   (`plugins/muc/password.lib.lua`, `muc-occupant-pre-join` at priority -20) misses it — but
   `util/xml.lua` sets `attr.xmlns = curr_ns` on every parsed element, so the same child is found
   after s2s. Same-process routing (`core/stanza_router.lua`: `if hosts[to_host] then
   core_post_stanza`) passes the object without re-parsing. Delivery path decides the outcome.

## Topology facts for jitsi visitors
- The vnode MUC is on a **separate visitors Prosody** (`visitors.cfg.lua` VirtualHost
  `v<N>.<visitors-domain>` + `Component '<prefix>.v<N>…' 'muc'`, `s2sout_override` to the main
  server); the main config has only `Component "visitors.<domain>" "visitors_component"`. So the
  mirror crosses s2s and *is* re-parsed.
- `connect_vnode` sends mirrored presences before the `visitors` IQ that arms the vnode room's
  password, so the first burst meets a room with no password (`if not get_password(room) then return`
  skips the gate).

## Harness pattern that worked
Load the real `util/stanza.lua` and `plugins/muc/util.lib.lua` under lua5.1 with `package.preload`
stubs (`prosody.util.table` with a `move` polyfill, `prosody.util.encodings`, failing
`termcolours`), set `module = { shared = ... }` for util.lib, then replay the plugin's exact call
sequence and assert on `tostring()`. `lxp` is absent, so model the parser branch by setting
`xmlns` explicitly and label it as modelled. Keep a sibling-shape control case: it proves the
filter/nesting is what decides the verdict.
