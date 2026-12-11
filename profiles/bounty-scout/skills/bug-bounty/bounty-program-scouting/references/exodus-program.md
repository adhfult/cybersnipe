# exodus (HackerOne `exodus`) — source lanes

Checked 2026-12-04T05. Open, offers_bounties=true, resolved=123, $100-$100,000 stated.

## Pins and access

- Monorepo moved: `github.com/ExodusMovement/exodus-hydra` is **404**; use
  `github.com/ExodusOSS/hydra`. Pin `e550f650f968c3abf2d9a00c03ac22b2d1898ec3` (2026-11-19).
- Layout: `libraries/*` (bip32, bip39, slip10, sodium-crypto, secure-container, serialization,
  errors, key-utils), `features/*` (keychain, connected-origins, tx-signer, message-signer,
  key-viewer, hardware-wallets), `libraries/browser-extension-rpc`.
- Scout egress: `api.github.com` and `raw.githubusercontent.com` are 200; `registry.npmjs.org` is
  refused. Researcher has npm but not GitHub — hand over verbatim excerpts, never a bare repo path.

## Payability evidence (verified substrings against the fetched policy JSON)

- `Minimum reward for a vulnerability report: $100`
- `Maximum reward for a vulnerability report: $100,000`
- `Technical vulnerabilities or security-related problems in our company's Desktop Wallet application.`
- The known-findings table is per-asset and proves npm packages are assets, e.g.
  `| `@exodus/keychain` | Race between `lock()` and a pending `unlock()` ... |` and the
  `@exodus/errors` `sanitizeErrorMessage()` redaction row. Treat the rows as EXCLUSIONS on in-scope
  assets, not as a scope boundary.
- Shortlist marks `source_payability=unverified` with `repos=0`; that is a failed structured lookup,
  not a policy finding. Quote the table rows when overriding it.

## Known / do not re-derive

`@exodus/errors` redaction gaps; `@exodus/keychain` lock/unlock race; `my.passkeys.network`
postMessage origin validation; `fiat.a.exodus.io` HMAC oracle; `exchange.exodus.io` order endpoints;
`api.passkeys.network` relay; `*.a.exodus.io` sidecar/RPC + OAuth redirect_uri; `fetch-n-cache` SSRF.

## Structural caveat

The packages are open, the Desktop Wallet shell is closed. A package-level defect whose reachability
leg lives in the shell is **unresolved**, not confirmed — say so instead of inflating it.

## Falsified on sight

`@exodus/connected-origins` `add()` without `trusted` does NOT create a trusted row: `#addNewItem`
destructures `trusted = false`, so an `undefined` argument hits the default. Only rows with the field
*absent* are trusted (`isTrusted`: `return value.trusted === undefined || value.trusted`), which is a
legacy/restore-path question.
