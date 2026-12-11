# Chainlink CRE vault: what is already closed (through v2.74.0)

Chainlink is the only eligible HackerOne program that pays for logic findings in its own source
(`source_payability` covered), so source-only ticks keep landing here. Do not re-walk these; each was
settled by reading the pinned file, not by inference.

Pin used for rounds 1-4: `v2.74.0` = `97eb53e7f27aa135e97300753fbe97c45b0e4fa5`.
Policy sha256 `e9a968afd90b6b1bb54ec3a0799a1515b42ab2d38391fc91e5cdc4bca7d17309` (6,818 chars).

## Closed negative

| Route | Verdict | Line |
|---|---|---|
| `RequestMetadata.WorkflowOwner` producer-settable? | engine-stamped | `capability_executor.go:219`, `engine.go:222`, `base_engine.go:1202` all copy `cfg.WorkflowOwner` |
| `capability.go:156` `if req.Id != nil &&` skips the owner check | unreachable | `validator.go:193` rejects nil Id before the loop |
| direct-read path bypasses the owner gate | no | `capability.go:146-172` — validation + owner loop run before `handleGetSecretsDirect` |
| vault web routes | edit-role gated | prior round |
| gateway nil-public-key label skip | compensated | `ocr2/plugins/vault/request_validation.go` label check |
| plugin pprof proxy, `PATCH /v2/resume/:runID` | settled rounds 1-2 | case artefacts |

Rounds 1-3 artefacts live in `cases/research-chainlink` and must not be re-derived or overwritten.

## Open: the vault DON's receiving side (round 4, card t_4b3ce7f4)

The read gate runs on the vault capability DON and trusts the calling peer's metadata:

- `server_request.go:147-149, 449-455` binds `Metadata.WorkflowDonID` to the authenticated calling DON,
  comment "so it cannot be spoofed". **No analogous check for `Metadata.WorkflowOwner`** — grep returns
  nothing in that file, while `capability.go:156` compares against exactly that field.
- `server_request.go:210-224` `latestPayloadAccumulator` "executes with the most recently received
  payload"; `Add` discards the sender and overwrites, so F+1 counts requesters, not agreement on bytes.
- The vault plugin cannot compensate: `request_validation.go` validates identifier shape only, and
  `plugin.go:1010-1014` derives the TDH2 label from the secret's own owner. The plugin never sees
  Metadata, so it structurally cannot bind caller to owner.

Decision rule handed to the researcher: CONFIRM only if a lone calling-DON member can win execution
with a foreign `Id.Owner` **and** open the result; if the response only yields a share that needs other
DON members, it degrades to a hardening note and the verdict is REFUTE-AS-BOUNTY.

## Reachability notes that keep costing ticks

- The scout sandbox reaches `raw.githubusercontent.com` at an arbitrary tag (200 on 13 files this tick);
  the researcher sandbox is denied. Hand bytes over via `lead_settlement.md`, see `pin-file-delivery.md`.
- `api.github.com/repos/.../git/trees/<sha>?recursive=1` returns the full 5,890-entry tree
  (`truncated:false`) — use it to locate a file instead of guessing paths.
- The grant check stays unrunnable in the scout sandbox (no `scripts/`, no `/var/lib/hermes`, no
  `AUTHORIZATION.json`), so no live card for this program; do not re-probe it hoping otherwise.
- Chainlink is absent from `program_shortlist.json`'s eligible array (0 hits), so selecting it always
  requires quoting its own cash sentence instead of relying on the shortlist row.
