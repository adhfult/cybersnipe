# Browse offline in a terminal

Use the installed Python commands in a terminal with keyboard input and
visible output. Both views keep scrollback intact. Press Enter after each
command. Neither browser saves changes or opens a network connection.

Type `?` for the command list or `? history` to search it. You can also type
`:history` or `help history`. Use either the shortcut or the full command.

| Command | Result in either browser |
| --- | --- |
| `l`, `n`, `p` | List the current, next or previous page |
| `/text`, `/` | Search the list or clear the search |
| `s`, `c` | Summarize the selection or clear every filter |
| `f` | Show a feedback template with the version, view and display mode |
| `q` | Quit |

For a screen reader, add `--plain` to either browse command. The options
`--screen-reader` and `--no-color` do the same thing. They label rows and skip
alignment and color. Set `NO_COLOR` to disable only color. Terminals narrower
than 60 columns show five rows per page instead of ten. Text wraps and
record numbers stay the same as you search.

## Try local cases

```sh
cybersnipe-cases browse --demo
```

Type `1` to see why the retention example differs. Type `/backup` to find the
backup example, then `2` to see which observation is missing. Use `q` to quit.
The demo uses three examples in memory and creates no files.

Open a saved case or project with `cybersnipe-cases browse project.json`.
You can start with filters such as `--state "In review" --tag monthly`.
Reopen the file after editing elsewhere.

| Command | Result |
| --- | --- |
| `/text` | Search case titles, scopes and tags |
| `tag monthly`, `tag` | Match an exact tag or remove the tag filter |
| `state`, `state Needs evidence`, `state all` | List states, select one, or remove the state filter |
| `2`, `all 2` | Show case 2 with differing values, or show every field and value |
| `h 2` | List the recorded states for case 2 and counts of changed fields |
| `changes 2 3` | Show the values that changed between runs 2 and 3 of case 2 |

Filters combine. Only selected cases can be opened. Notes stay hidden.
Use sanitized files, especially when sharing your screen.

## Check an existing workspace

```sh
bounty-maintenance browse --workspace ./workspace
```

Replace `./workspace` with your directory or omit the option to use
`BOUNTY_WORKSPACE`. The first check shows health, configuration counts and
database state. With the separate maintenance-only Python installation, use
`workspace-care browse --workspace ./workspace` for the same view.

| Command | Result |
| --- | --- |
| `r` | Leave history and refresh workspace health |
| `d` | Show local versions and runtime capabilities |
| `u`, `spend` | Show [today’s spend](STANDALONE.md#daily-spend) by router in USD, with current key variable names |
| `h` | Load up to 100 saved checks for this workspace from its private POSIX history file |
| `t` | Load this user's opt-in desktop events, separate from the workspace |
| `/text` | Search the open list by time, job, outcome or desktop event |
| `2` | Open record 2 and show the available measurements |

History lists show newest first in UTC. Only `t` or `desktop` reads the
desktop history. It covers up to 48 events from the last 14 days. An
`interrupted` event means the desktop reopened after an interruption.
Its measurements refer to the new session. Use `h` or `t` again to reload.

## Scripts and exit codes

For redirected input or output use `cybersnipe-cases check project.json --json`
or `bounty-maintenance status --workspace ./workspace --json`. Case checks
include values. Keep the output private.

Quitting or ending input returns 0 for valid case data or a healthy last
workspace check. Invalid case input returns 2. An unhealthy or unavailable
workspace returns 1. Ctrl+C at the prompt returns 130.
