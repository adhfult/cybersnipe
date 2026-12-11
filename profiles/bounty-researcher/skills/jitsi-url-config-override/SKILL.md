---
name: jitsi-url-config-override
description: Use when auditing Jitsi Meet #config.* URL overrides.
version: 1.0.0
author: Hermes Agent
license: MIT
metadata:
  hermes:
    tags: [bounty, jitsi, xss, config-override]
    related_skills: [bug-bounty-research-preflight]
---

# Jitsi Meet URL config-override surface

## When to Use

Any research card on 8x8/Jitsi (meet.jit.si, 8x8.vc) that touches `#config.*` /
`#interfaceConfig.*` hash parameters, `setConfigFromURLParams`, or a claim that a
config key reaches a URL or script sink from a crafted link.

Applies to `jitsi/jitsi-meet` (meet.jit.si, 8x8.vc) hash-param overrides like
`#config.subject=x&interfaceConfig.TOOLBAR_BUTTONS=[...]`.

## Where the guards actually are

Trace exactly these hops; do not assume the whitelist is the only check.

1. `react/features/base/util/parseURLParams.ts` — key blacklist
   `['__proto__','constructor','prototype']` applied to each dot-segment of the
   **key** (not the value). Values go through `safeJsonParse` =
   `@hapi/bourne` `parse`, which **throws** on an own `__proto__`; a throw drops
   the whole parameter, so bare strings like `#config.subject=hello` are dropped
   too (values must be valid JSON, e.g. `%22hello%22`).
2. `react/features/base/config/functions.any.ts` — dotted-key expansion (~L338),
   `overrideConfigJSON` (~L159, only roots `config`/`interfaceConfig`),
   `getWhitelistedJSON` (~L198, `pick` against the whitelists), `mergeWith` with
   an array-overwrite customizer (~L176).
3. Whitelists: `configWhitelist.ts` (`bosh`/`hosts` are deliberately absent),
   `interfaceConfigWhitelist.ts`, plus `isEmbeddedConfigWhitelist.ts` which adds
   exactly `customToolbarButtons`, `defaultLogoUrl`, `deploymentUrls`,
   `liveStreaming` when `isEmbedded()` (page is in an iframe).

## Lodash is a second guard, not the primary one

`pick`/`mergeWith` in lodash-es >= 4.17.11 refuse or `defineProperty`
`__proto__`/`constructor`/`prototype` (`_baseSet.js`, `_baseAssignValue.js`).
Test with the real version from the pinned `package.json`, fetched as a tarball
from `registry.npmjs.org` and extracted — no `npm install` needed offline.

## Verify the deployed build, not just the pin

`GET https://meet.jit.si/libs/app.bundle.min.js` (≈3.7 MB) is in scope for the
8x8 program and is the fastest production evidence:

* `const B=["__proto__","constructor","prototype"]` → parser guard shipped.
* the whitelist array ending `.concat([]).concat(I()?["customToolbarButtons",…]:[])`
  → same embedded gate.
* absence of `Whitelisting is disabled in dev mode` while sibling `logger.warn`
  literals survive → the `__DEV__` branch was build-eliminated.
* `config.js` occurring **once** (inside `buildConfigURL`) and no `config.js/`
  template → `restoreConfig`/`storeConfig` are dead code in the shipped build.

## Sinks that are already safe

* `liveStreaming.*Link` → `@braintree/sanitize-url` (`about:blank` for
  javascript:/data:/vbscript:).
* `deploymentUrls.*` → helper that allows only `http:`/`https:` then
  `window.open(url, "_blank", "noopener")`.
* `customToolbarButtons` has no `url` field in 2.0.11xxx; buttons dispatch by id.

## Known duplicates

CVE-2021-39205 / GHSA-6582-8v9q-v3fg "DOM-based XSS via Prototype Pollution"
(8x8 H1 report 1214493, fixed 2.0.6173) covers the pollution class; do not
re-report it. CVE-2025-64754 is a Microsoft OAuth DOM redirect (fixed 2.0.10532).

## Practical notes

* The overriding page can unlock the embedded gate by framing meet.jit.si; that
  is user-visible-link control inside a page the attacker already owns — no
  privilege boundary, and clickjacking is excluded by the 8x8 program.
* Build the PoC by transcribing `functions.any.ts`/`parseURLParams.ts` verbatim
  and importing real lodash-es from the npm tarball; always include a control
  run with the guard removed so the test proves the guard is load-bearing.
