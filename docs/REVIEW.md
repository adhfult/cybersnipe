# CyberSnipe offline review kit

**Test only.** The enclosed public key belongs to a disposable signer.
Anyone replacing the entire kit could replace that key. Compare the ZIP
digest with an independently retained copy before trusting any included
tool. This kit carries no production authorization or independent approval.

The wheel contains the local maintenance interface. The full research engine,
live workspaces, provider accounts, private signing keys and personal profiles
are excluded. The desktop beta described in STANDALONE.md is a separate
full-feature distribution and is not part of this maintenance-only review kit.
The included threat model also describes full-project controls that require
separate source review.

## Reproduce the checks

Use a disposable Linux account with Python 3.11–3.14, SQLite, venv with
ensurepip, OpenSSH and sha256sum. Disconnect networking. From the extracted
CyberSnipe-TEST directory inspect the verifier, signers file and manifest
before running the commands. A trusted checkout also has the verifier at
`tools/verify_review.py`.

```sh
ssh-keygen -Y verify -f test-signers -I cybersnipe-offline-test -n cybersnipe-review-test -s REVIEW.sha256.sig < REVIEW.sha256
sha256sum --strict -c REVIEW.sha256
python3 -I verify_review.py . --signers test-signers --identity cybersnipe-offline-test --test-only --admin-version 0.4.2
```

Optional installation uses a private copy of the verified bytes in a fresh
environment. An existing destination is refused. Replace the test key with
a separately trusted signer for any real release. Never install a test build
in a production environment.

```sh
REVIEW_ROOT="$(mktemp -d)"
python3 -I verify_review.py . --signers test-signers --identity cybersnipe-offline-test --test-only --admin-version 0.4.2 --install-to "$REVIEW_ROOT/env"
mkdir -m 700 "$REVIEW_ROOT/workspace"
export BOUNTY_WORKSPACE="$REVIEW_ROOT/workspace"
"$REVIEW_ROOT/env/bin/workspace-care" doctor --json
"$REVIEW_ROOT/env/bin/workspace-care" status --json
```

## Try an upgrade and roll back

For each maintenance wheel, use a new `--install-to` directory beside the
previous environment. Keep the old environment intact. Launchers refer to
their original installation path, so leave both directories in place.

After authenticating the wheel, the installer checks the installed version
and runs the new `workspace-care doctor --json` with an empty temporary home
and no workspace setting. Look for `installed` and `doctor_verified` set to
`true`. This checks local capabilities only. Test the new launcher with a
disposable workspace before choosing it for future use.

On setup or self-check failure the installer attempts to remove only the
new directory it created. If power loss or another process interrupts
cleanup, keep using the previous launcher and retry in a fresh directory.
To roll back after a successful trial, select the previous launcher again.
Switching launchers cannot undo changes to workspace data.

## Check a native backup verifier

The optional checker kit includes Go source, the Go license and standalone
executables for Linux, macOS (`darwin`) and Windows (`.exe`), each for amd64
and arm64. Each executable has a detached OpenSSH test signature. Verify
the archive and manifest first. This Linux example uses the x86-64 binary.
Use a separately recorded backup digest in the final command.

```sh
tool=check-backup-linux-amd64
ssh-keygen -Y verify -f test-signers -I cybersnipe-offline-test \
  -n cybersnipe-backup-checker-test -s "$tool.sig" < "$tool"
./"$tool" -expect "$TRUSTED_DIGEST" ./example.json
```

The verifier compares the project to both the adjacent checksum and the
external digest. It independently checks the JSON structure, field limits
and comparison timestamps. Check field semantics and restore behavior in
the application using [Case recovery](CASE_RECOVERY.md). Preserve both
original files until a trial restore succeeds.

From a reviewed checkout, use `python -m tools.prepare_review review.zip
--checkers` with Go 1.27, the local maintenance build dependencies and
OpenSSH. Each invocation generates a new disposable signing key. The
signatures exercise offline verification only. No Authenticode or Apple
publisher identity is supplied.

## Independent reviewer checklist

Use synthetic data only. Record the archive digest, reviewer identity, date,
platform, observed result, exceptions and residual risk for each item.

- Confirm the kit contains no private key, live records or credentials.
- Verify the signed manifest and wheel. On a disposable copy, append one
  byte to the wheel and confirm verification fails before installation.
- If checkers are present, verify each signature. Change a copy and its
  companion checksum together and check rejection against the original
  digest. Try a clean restore and compare case and history counts.
- Reconcile a small fictional month manually against [Statements](STATEMENTS.md).
  Check partial prices, missing providers, invalid invoices and CSV privacy.
- Confirm the standalone installation has no operational agents or adapters.
  Review the packaged Python sources in the wheel.
- Follow ASSURANCE.md. Check that a malformed flag is reported, a change to
  a reviewed configuration is visible and a truncated log fails verification
  against the previous external head.
- Confirm dashboard authentication, local binding, read-only behavior,
  export redaction, and credential removal with an isolated keyring.
- In a separately trusted full checkout, review the approval transaction
  and run the offline tests for stale, paused, non-paying, mismatched,
  expired, revoked and concurrent decisions. Review each external integration
  separately. No live activity is required.
- Record open findings, remediation owners and retest results. Leave the
  disposition pending until an independent reviewer has actually signed off.
