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

## Independent reviewer checklist

Use synthetic data only. Record the archive digest, reviewer identity, date,
platform, observed result, exceptions and residual risk for each item.

- Confirm the kit contains no private key, live records or credentials.
- Verify the signed manifest and wheel. On a disposable copy, append one
  byte to the wheel and confirm verification fails before installation.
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
