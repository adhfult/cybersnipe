# Browse offline in a terminal

Use the installed Python commands in a terminal with keyboard input and
visible output. Both views use plain text, keep scrollback intact and wait
for you to press Enter after each command. Neither view saves changes or
opens a network connection.

## Try local cases

```sh
cybersnipe-cases browse --demo
```

Type `1` to see why the retention example differs. Type `/backup` to find the
backup example, then `2` to see which observation is missing. Use `q` to quit.
The demo uses three examples in memory and creates no files.

Open a saved case or project with `cybersnipe-cases browse project.json`.
The browser reads the file once. Reopen it after editing elsewhere.

| Command | Result |
| --- | --- |
| `n`, `p`, `l` | Next, previous or current page of up to ten cases |
| `/text`, `/` | Search titles, scopes and tags, or clear the filter |
| `2` | Show case 2 with its scope, tags and differences, including values |
| `h 2` | Show case 2's recorded states and counts of changed fields |
| `?`, `q` | Show help or quit |

Numbers stay with the same cases when you search. Notes stay hidden.
Only open sanitized files, especially when sharing your screen.

## Check an existing workspace

```sh
bounty-maintenance browse --workspace ./workspace
```

Replace `./workspace` with your directory or omit the option to use
`BOUNTY_WORKSPACE`. The first check shows health, configuration counts and
database state. Use `r` to refresh, `h` for up to ten previously recorded
samples in UTC, `d` for runtime versions and capabilities, and `q` to quit.
Saved diagnostic history requires POSIX and a private history file.
With the separate maintenance-only Python installation, use
`workspace-care browse --workspace ./workspace` for the same view.

## Scripts and exit codes

For redirected input or output use `cybersnipe-cases check project.json --json`
or `bounty-maintenance status --workspace ./workspace --json`. Case checks
include values. Keep the output private.

Quitting or ending input returns 0 for valid case data or a healthy last
workspace check. Invalid case input returns 2. An unhealthy or unavailable
workspace returns 1. Ctrl+C at the prompt returns 130.
