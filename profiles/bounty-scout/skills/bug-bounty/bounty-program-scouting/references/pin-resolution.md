# Resolving and verifying a source_ref without guessing

## Slashed release tags look like branches

Jitsi-style projects tag releases as `stable/jitsi-meet_11509`. Probe results that fool you:

- `GET /repos/<o>/<r>/branches/stable%2Fjitsi-meet_11509` -> 404. Expected: it is a tag, not a branch. A 404 here is not evidence the pin is dead.
- `raw.githubusercontent.com/<o>/<r>/stable/jitsi-meet_11509/package.json` -> does resolve.

Verify with two cheap calls and record the commit SHA, not just the name:

1. `GET /repos/<o>/<r>/releases/latest` -> `tag_name` is what "newest release" means.
2. `GET /repos/<o>/<r>/tags?per_page=100` -> `name` plus `commit.sha`.

Put the tag verbatim in `source_ref` and the SHA in `source_ref_note`. Keep `per_page` generous: the default page can be so short that the version you need is not listed.

## A 404 on a file path means the path is wrong, not the ref

When a file 404s at a ref you just verified, confirm the ref by fetching a file that must exist (`package.json`) at that ref. 200 means the ref is fine and the path guess is wrong: find the real path with `GET /repos/<o>/<r>/contents/<dir>`, which returns real filenames and sizes. Renamed extensions are the usual cause (`ChatMessage.js` -> `ChatMessage.tsx`); guessing three candidate names burns calls and still misses.

Do not silently drop a file you could not locate. Write in the settlement which path you failed to find and which candidates you tried, so the researcher does not repeat the search.

## Security-relevant code often lives in a pinned dependency

If the trace leaves the repo (`modules/transport/index.js` imports `@jitsi/js-utils/transport`), read the version out of the pinned `package.json` and pin the dependency's own tag in the handoff too: `secondary_repository` / `secondary_ref`. Otherwise the proxy allowlists the primary repo only and the decisive line -- the origin check, the deserializer, the auth filter -- cannot be read at all, and a lead that looks confirmed stays unverifiable.

## Report a counted surface, not adjectives

Enumerate the surface mechanically at the pin: grep for the dispatch table, count the command keys, list the handlers that return data. Put the count and list in the card with file:line. A count is falsifiable by the researcher in minutes; "the API is permissive" is not.

## When the library check exists but the app never sets it

Distinguish "no check in the code" from "check present but inert". If the gate reads `if (this.allowedOrigin && ...)`, the finding is that no caller ever passes `allowedOrigin` -- quote both sides (the library line and the constructor call that omits it). Writing it up as "no origin check" invites a reviewer to dismiss it with one link to the library.
