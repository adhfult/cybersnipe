"""Shared line-oriented controls for the two read-only local browsers."""

import os
import shutil
import sys
import textwrap
import unicodedata

from . import __version__


_COMMON = {
    "l": ("list", "Show the current page again"),
    "n": ("next", "Next page"),
    "p": ("previous", "Previous page"),
    "s": ("summary", "Count the current selection"),
    "c": ("clear", "Clear all filters"),
    "f": ("feedback", "Prepare a feedback template for this view"),
    "?": ("help [word]", "Find commands, for example ? history"),
    "q": ("quit", "Leave this read-only view"),
}


class Terminal:
    def __init__(self, name, commands, plain):
        self.name = name
        self.commands = {**commands, **_COMMON}
        self.aliases = {usage.split()[0]: key for key, (usage, _) in self.commands.items()}
        self.width = min(110, max(1, shutil.get_terminal_size().columns))
        self.linear = plain or self.width < 60
        self.color = (not plain and "NO_COLOR" not in os.environ
                      and os.environ.get("TERM", "") not in ("", "dumb")
                      and os.name != "nt" and sys.stdout is sys.__stdout__)

    def say(self, text, *, heading=False):
        # Long identifiers and double-width text must fit without truncating values.
        wide = any(unicodedata.east_asian_width(ch) in "WF" for ch in text)
        width = max(1, self.width // 2) if wide else self.width
        for line in textwrap.wrap(text, width, break_on_hyphens=False):
            print(f"\033[1;36m{line}\033[0m" if heading and self.color else line)

    def start(self, hint):
        self.say(f"CyberSnipe  /  {self.name}  /  Read-only", heading=True)
        self.say(hint)
        self.say("Press Enter after each command. ? help, q quit.")

    def _palette(self, query):
        self.say("Commands", heading=True)
        found = False
        for key, (usage, description) in self.commands.items():
            if query and query != key and query not in f"{usage} {description}".casefold():
                continue
            found = True
            name = f"{key} or {usage}" if self.linear else f"{key}  {usage:<20}"
            self.say(f"{name}  {description}")
        if not found:
            self.say("No commands matched. Type ? for all commands.")

    def _feedback(self):
        mode = "linear" if self.linear else "columns"
        self.say("Feedback template", heading=True)
        self.say(f"CyberSnipe {__version__}  /  Terminal  /  {self.name}  /  {mode}")
        self.say("1. Steps using sample data")
        self.say("2. Expected result")
        self.say("3. Actual result")
        self.say("Omit names, paths, values and credentials. Nothing was saved or sent.")

    def actions(self):
        prompt = f"{self.name} (? help) > " if self.width >= 24 else "> "
        while True:
            try:
                line = input(prompt).strip().casefold()
            except EOFError:
                return
            key, _, arg = line.partition(" ")
            key = self.aliases.get(key, key)
            if key == "q":
                return
            if line.startswith(("?", ":")):
                self._palette(line[1:].strip())
            elif key == "?":
                self._palette(arg.strip())
            elif key == "f":
                self._feedback()
            elif line.startswith("/"):
                yield "/", line[1:].strip()
            elif line.isascii() and line.isdigit():
                yield "#", line
            elif key in self.commands:
                yield key, arg.strip()
            else:
                self.say("Unknown command. Type ? to see commands or ? word to search.")


class Pages:
    """Filter numbered rows without renumbering them or changing the source."""

    def __init__(self, ui, rows):
        self.ui = ui
        self.size = 5 if ui.width < 60 else 10
        self.rows = {str(i): row for i, row in enumerate(rows, 1)}
        self.selected = self.rows
        self.offset = 0

    def select(self, keep):
        self.selected = {key: row for key, row in self.rows.items() if keep(row)}
        self.offset = 0

    def page(self, title, key):
        count = len(self.selected)
        if not count:
            self.ui.say(f"No {title.lower()} matched. Type c to clear all filters.")
            return ()
        if key == "n" and self.offset + self.size >= count:
            self.ui.say("No next page.")
            return ()
        if key == "p" and not self.offset:
            self.ui.say("No previous page.")
            return ()
        self.offset += {"n": self.size, "p": -self.size}.get(key, 0)
        end = min(self.offset + self.size, count)
        self.ui.say(f"{title} {self.offset + 1}-{end} of {count}", heading=True)
        return list(self.selected.items())[self.offset:end]
