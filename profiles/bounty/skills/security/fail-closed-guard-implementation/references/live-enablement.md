# Enabling enforcement in a live process

The code is right and the tests are green; this is the part that strands the
operator. A fail-closed backend that refuses every command also refuses *your*
commands, and the tools you would use to fix it route through it.

## Order of operations (do not reorder)

1. Write the **fallback** config first — a valid, permissive-enough value that
   lets a plain session start (e.g. an explicit `workspace` directory that
already exists, alongside the per-task `workspace_root`).
2. **Verify the config landed** with a read-back (`config get <key>` must echo
   the value). A `config set` that reports success has still written to
   whichever profile was resolved — check the path in its output.
3. Restart the process that holds the plugin in memory.
4. **Confirm a trivial command still runs** (`echo ok`) before doing anything
   else. This is the gate: if it fails, you are locked out and step 5 is
   impossible.
5. Only then tighten toward the strict configuration.

Skipping step 1 is the common failure: the strict config is correct and the
sandbox is *working as designed*, but no session can obtain a workspace, so
there is no way to edit the config back.

## After the restart: distinguish "refused" from "started but cannot enter"

Once the provider is loaded the failure mode changes, and the new error is easy
to misread as the old one. Read the message:

- `SandboxPolicyError: ... requires an explicit workspace` — the provider never
  got a workspace. Config or stale process (see above).
- `SandboxPolicyError: invalid task_id ...` — the provider ran but rejected the
  id. The id-mapping bug, not a config problem.
- `bash: cd: <path>: No such file or directory` (exit 126) — **the sandbox
  started and ran bash.** This is progress, not a lockout. The working
  directory it was told to enter does not exist *inside* the sandbox.

That last one is the trap: a cwd setting is often the **host** path, because
that is what the provider uses to pick the case directory, but the same value
is also passed through as the in-sandbox working directory. The host path is
mounted at a different location inside (typically `/workspace`), so `--chdir`
fails before any command runs. Keep the two meanings separate: the host path
selects what to bind, the in-sandbox path is what to `cd` into. If the backend
passes one value for both, either translate host→in-sandbox in the provider or
set the cwd to the in-sandbox path and let the bind mapping do the rest.

Also verify the bind source exists on the host before enabling: a directory the
config points at but nobody created fails the same way, and the error looks
identical.

## Restarting the process that loaded the plugin

A plugin installed or edited after the process started is not in its memory.
Restarting is mandatory — there is no hot-reload path for a backend provider.

- **From inside the process, a restart is blocked.** Hermes refuses
  `gateway restart/stop/uninstall` issued from a process inside the gateway
  (SIGTERM would kill the command mid-flight). This applies to `systemctl`
  invocations too, and to backgrounding the command — the guard inspects the
  command, not how it is launched. Do not try to defeat it; ask the human for a
  shell outside the process tree.
- **From a normal shell**, use the product's own verb first (`hermes gateway
  restart`); it knows which supervisor is in use. If you must use systemd,
  establish the unit scope before guessing: a unit listed by `systemctl
  --user list-units` needs `--user`, and `systemctl restart <name>` without it
  reports "Unit not found" even though the unit exists in the other scope.
- **A successful `config set` is not a successful restart.** If the guard still
  refuses after the human reports running the commands, the config is fine and
  the process is stale. Verify by the error text: a message naming *both*
  settings as unset means the provider never re-read the config at all.

## What the operator can still do when locked out

Only surfaces that do not route through the sandbox work. In practice: cron job
management, and reading job state. Everything that executes a command, reads a
file, or writes a file is refused.

- A cron job is **not** a workaround: its prompt runs in a session that uses the
  same backend, so a "check whether the sandbox is unlocked" job reports
  "still locked" forever and cannot do the work either. Use it only to produce
  a timed evidence trail, and bound it (`repeat: N`) so it does not outlive the
  absence.
- Say plainly that you cannot watch, poll, or proceed. Do not narrate standby as
  if it were progress.

## Recovery checklist

```
# from a shell with no session env (echo $HERMES_SESSION_ID prints nothing)
hermes -p <profile> config set plugins.entries.<plugin>.settings.<fallback-key> <existing-dir>
hermes -p <profile> config get plugins.entries.<plugin>.settings.<fallback-key>   # must echo it
hermes gateway restart
# then, in the agent: a trivial command must succeed before anything else
```
