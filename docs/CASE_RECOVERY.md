# Recover and move local case projects

Use **Cases → Recovery** or search Commands for **Case recovery & backups**.
The button changes to **Recovery on** while updates are enabled and **Recover
cases** when a copy remains after stopping. The dialog separates automatic
recovery on this computer from portable backups you choose to create.

## Keep a recovery copy

1. In the current workspace, choose **Enable this session**. Recovery starts
   off on every launch and after changing workspaces. If a previous copy is
   available, restore it or clear it first.
2. Compare, edit or import cases. After each completed action, CyberSnipe
   updates a single local snapshot. Enabling with cases already open saves
   them immediately. An empty session creates no snapshot until it has cases.
3. After an interruption, reopen the same workspace and choose **Recover
   cases → Restore copy**. Review the counts and confirm. Restored cases are
   appended with fresh IDs and **Ready** status. Open **History** and check
   the comparisons. Save the project under a new name.
4. Choose **Stop updates** to pause recording while keeping the latest copy.
   Choose **Clear copy** and confirm to stop updates and delete that copy.
   These controls leave the ordinary case database and exported files intact.

A snapshot contains case inputs, tags, the latest note and up to 20 comparisons
per case. A review decision cannot be restored from a snapshot. Unfinished
editor text, Setup settings and other workspace files are outside this feature.

The snapshot is **unencrypted**. It stays in the local account's
`~/.cybersnipe` folder under `case-recovery-<workspace fingerprint>.snapshot`
until replaced or cleared. A separate one-byte lock file coordinates access.
The fingerprint uses the workspace path, so renaming the workspace changes
which copy appears. Make a portable backup before moving. Keep the account
and storage private. Use sanitized data and avoid synchronized folders.

Only one window can update a workspace snapshot. An interrupted replacement
normally leaves the preceding complete copy available. If updates stop,
save to a new file immediately. Check available space and permissions, then
close competing windows before trying again. Sudden power loss, disk failure
and storage outside the program's control can still cause data loss.

## Back up before upgrading or moving

1. In **Recovery**, select **Create backup**. Choose a new filename in a
   private directory. This includes the entire open case list, even when a
   filter hides some cases. Existing files are never replaced.
2. Keep both the JSON project and its sibling `.json.sha256` file. The app
   reads the pair back and checks the saved cases. Copy the SHA-256 displayed
   in the dialog into a separate trusted record. The files are unencrypted.
   The adjacent checksum by itself cannot establish who made the backup.
3. Copy both files unchanged to the destination. Keep your original and the
   previous version of the app until you have checked the new copy. If you
   have the standalone verifier, use the digest saved at backup time.

   ```sh
   check-backup -expect "<separately retained SHA-256>" CyberSnipe-backup.json
   ```

4. Open the destination workspace, preferably in an empty session. Select
   **Recovery → Check backup** and choose the JSON file. **No** checks only.
   **Yes** adds the cases after checksum and project validation. Compare the
   counts, notes, tags and History to the originals before saving a new file.

Backups use `cybersnipe-project-1` with up to 200 cases and 8 MiB of JSON.
The companion file contains 64 lowercase SHA-256 hex digits and one newline.
An unsupported version, malformed file, missing companion or mismatch stops
the checked import. Preserve both files and use a compatible version or a
trusted earlier copy. **Open** still accepts ordinary projects without a
checksum, so use **Check backup** for integrity checks. A portable case
backup does not contain application settings, credentials or the workspace
database. Keep any sensitive text out of case fields and notes.
