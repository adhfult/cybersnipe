# Phabricator — automatic capability is checked before the policy

Residue of the `f2a7db1b` cards (`t_e5cc628a` done/0 findings, `t_d6b7d337`). Read this before
re-opening Phabricator; do not re-derive H6/H7a/H8/H9.

## The ordering fact

`PhabricatorPolicyFilter::checkCapability()` (`PhabricatorPolicyFilter.php:499-599`):

- `:503` policy lookup, `:510-523` `POLICY_PUBLIC` downgrade (policy leg only)
- `:527-529` omnipotent short-circuit
- **`:539 if ($object->hasAutomaticCapability($capability, $viewer)) { return true; }`**
- `:543-562` the switch — `POLICY_USER` only checks `$viewer->getPHID()`

So an object whose automatic check compares a nullable PHID field to `$viewer->getPHID()` with no
null guard grants the capability to a viewer with no PHID, before any policy is consulted.

An anonymous viewer's PHID is provably null: `PhabricatorUser.php:265-267`
(`isLoggedIn() { return !($this->getPHID() === null); }`) and `PhabricatorController.php:73`
(a sessionless request is `$user = new PhabricatorUser();`). PHP then makes `null == null` true.

## The eight unguarded implementations (at `f2a7db1b`)

`PholioMock:188`, `SlowvotePoll:152`, `PhabricatorApplicationTransaction:1989`,
`PhabricatorApplicationTransactionComment:174`, `DifferentialDiff:452` (no-revision branch),
`NuanceItem:123` (`ownerPHID`), `LegalpadDocumentSignature:92` (`signerPHID`), Ponder `173/213`.

The guarded siblings are the argument that guarding is intended: `ManiphestTask:346`,
`PhabricatorCalendarEvent:1245`, `DifferentialRevision:487`, `PhabricatorFile:1641`,
`PhabricatorUserLog:157`.

## Object existence

- `NuanceItem` — `'ownerPHID' => 'phid?'` (`:45`), capabilities `CAN_VIEW`+`CAN_EDIT` (`:112-115`),
  policy `POLICY_USER` (`:118-121`), and `initializeNewItem()` (`:29-36`) sets only itemType and
  status, so **every queued item starts unowned**. `NuanceConsoleController.php:5` is public.
- `LegalpadDocumentSignature` — `'signerPHID' => 'phid?'` (`:32`), `CAN_VIEW` only (`:78-81`),
  policy = the document's `CAN_EDIT` policy (`:84-90`); `LegalpadDocumentSignController:7` and
  `...SignatureVerificationController:6` are public.
- `DifferentialDiff` — `'authorPHID' => 'phid?'` (`:55`).
- `PhabricatorApplicationTransaction`/`…Comment` — `authorPHID` is **not** declared nullable; do
  not claim null authors there without evidence.

## Reachability and the eligibility trap

Measured at the pin: all 235 controller files from the `shouldAllowPublic` code search were
fetched, and **207 override it to `return true`**. The per-controller flag is therefore not the
obstacle; the gate is the install config `policy.allow-public`
(`PhabricatorController.php:189-198`, ships **off**), proven by the in-tree test
`PhabricatorAccessControlTestCase.php:171-199` (public user denied with the config off, allowed
with it on).

That is also the eligibility problem: program policy line 14 demands a vulnerability that
"significantly compromise[s] the security of a typical Phabricator installation". A bug whose only
trigger is `policy.allow-public=true` is **not submittable** — decide that early and record the
verdict instead of writing it up.

## Enumeration numbers (and their limits)

GitHub code search for `hasAutomaticCapability` in `phacility/phabricator` returned `total_count`
158 then 161 on consecutive calls (index is unstable). All 161 paths fetched 200 at the pin; 160
definitions; buckets 8 author-equality (unguarded) / 19 other PHID equality / 77 constant /
56 delegation-or-edge. The set is **default-branch derived**, so a pin-exact count must be
re-derived from `tree.json` -- say which ref you counted.

Phabricator has no tags and no releases; the pin is the stable-branch head SHA. `php 8.4.27` exists
but `mysqli`/`pdo_mysql`/`mbstring`/`curl` are missing and there is no MySQL and no docker socket,
so the policy's "install a local copy" cannot be satisfied — predicate-layer harness only.

## Re-opening it: pin `stable`, and only these surfaces are untouched

Re-checked 2026-11-21: `branches/stable` still resolves to `f2a7db1b…`, while `master` is a
*different, actively committed* branch (tip `c64f9e4`, 2026-11-20, PHP 8 implicit-property fixes).
Pin `stable` — it keeps this file's line numbers and `tree.json` blob shas valid; pinning `master`
throws away every prior trace. `git hash-object` each included class against `tree.json` before
citing it.

Settled, do not spend another cycle: remarkup token forgery, Phurl/hyperlink/eval/code-block,
markup-cache viewer leak, policy-filter matrix, file MIME type, chunk path/MIME, `file.uploadchunk`
CAN_EDIT. The automatic-capability bug above is real but unsubmittable, so re-enumerating its 158
implementations is not a lead.

Genuinely unread at the pin, and the only reason to fund another cycle here:
`PhabricatorFileImageProxyController.php` (caller-supplied URI → outbound fetch),
`DiffusionServeController.php` / `DiffusionChangeController.php` (git HTTP serve path, read authz on
private repos), and the *policy* half of `PhabricatorFileDataController` (is the file's own
`CAN_VIEW` checked before bytes are emitted — distinct from its MIME behaviour, which is settled).
