# CyberSnipe desktop beta changes

**Unreleased source changes.** Check the revision of your installed build
before using these instructions. Existing downloads do not update automatically.

| Start here | What changed |
| --- | --- |
| Go live | Review a read-only readiness guide that explains authorized target/scope and lists exact blockers, warnings and next steps before enabling live hunting. If active testing has no grant and nothing else is blocking, the explicit acknowledged **Enable live hunting** action (or `go-live --create-persistent-approval`) can create the persistent blanket approval at `state/active-testing/BLANKET_APPROVAL.json` in one click with safe defaults (GET/HEAD, 0.2 RPS, no expiry, immediately revocable), without overwriting existing grant or blanket files. The owner may still use a manual persistent blanket approval or the legacy expiring grant path; public report submission still requires independent review plus explicit per-report owner approval. Opt-in boxes for active testing and continuous scheduling start selected, but enabling still requires the separate written-authorization/owner-approval acknowledgement; safe defaults remain off until then. See [Guided live hunting](LIVE_HUNTING.md). |
| Health → Statements | Browse daily spending for a UTC month, inspect provider subtotals, compare a local invoice CSV and export a statement. The report flags unpriced calls and estimates. See [Statements](STATEMENTS.md). |
| Cases → Recovery | Opt in to a local recovery copy for the session, create a portable backup or check a copy before adding its cases. See [Case recovery](CASE_RECOVERY.md). |
| About & Feedback → Privacy & storage | Check which local records are enabled, how long they last and how to stop or erase them. |
| Desktop navigation | The desktop releases intermediate button images and defers loading some dialogs. Timing and memory results vary by operating system. |
| Accessibility | Linux focus tracking covers more dialogs and exposes daily statement text. Keep the keyboard-accessible daily list available when using the chart. |

## Before upgrading

Keep your previous installation and make a verified copy before changing
versions. Use a separate destination and check it with fictional data first.
The local maintenance installer checks its version and runs a self-test.
[Review and rollback instructions](REVIEW.md) cover the maintenance wheel.
This update does not migrate the workspace database.

- A case copy contains inputs, notes, tags and up to 20 comparisons per case.
  It excludes unsaved editor text, Setup edits, credentials and decisions.
  Record the backup digest separately and test a restore on the destination.
- Recovery is off by default. Saved copies and CSV exports are unencrypted.
  Stopping updates leaves existing copies in place. Exported files need
  separate deletion. No statement or invoice is submitted with feedback.
- Review kits use a disposable test identity. They provide no trusted
  publisher signature or independent approval. The optional native
  executables verify case backups only.
- On hosted macOS the desktop source used 126 MiB peak memory at p95,
  above the 96 MiB target. Startup p95 increased from 585 to 805 ms on
  that machine. Windows and macOS both met the two-second startup goal.
  Check installed performance separately on the intended hardware.
- Screen-reader acceptance remains open on installed desktops. Linux checks
  exercised focus and generated speech requests with audio disabled.
  Windows and macOS timing checks did not run NVDA or VoiceOver.

If you report an issue, include your build, OS, steps using fictional data
and expected result. Review any optional diagnostics before sharing.
