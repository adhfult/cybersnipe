"""Plain-text inputs and comparison rules shared by the desktop and terminal."""

import json
import os
from pathlib import Path
import stat
import tempfile


FIELDS = ("title", "scope", "expected", "observed", "impact")
SAMPLES = (
    dict(title="Retention review", scope="Sample · export records",
         expected="retention_days = 30\nowner = assigned\nreview = current",
         observed="retention_days = 45\nowner = assigned\nreview = current",
         impact="Sample records remain in storage for 15 extra days."),
    dict(title="Backup verification", scope="Sample · monthly recovery drill",
         expected="backup = complete\nrestore = verified",
         observed="backup = complete", impact="Recovery readiness is unknown."),
    dict(title="Access review", scope="Sample · quarterly sign-off",
         expected="owner = assigned\nreview = signed",
         observed="review = signed\nowner = assigned", impact="No change observed."),
)


def clean(text, limit):
    if (not isinstance(text, str) or len(text) > limit or
            any(not c.isprintable() and c != "\n" for c in text)):
        raise ValueError(f"Use plain text up to {limit} characters.")
    return text.strip()


def controls(text):
    items = {}
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        key, _, value = line.partition("=")
        key = key.strip().casefold()
        if not 1 <= len(key) <= 80 or not 1 <= len(value.strip()) <= 150:
            raise ValueError(f"Line {number} needs name = value (up to 80 and 150 characters).")
        if key in items:
            raise ValueError(f"Duplicate field name on line {number}.")
        items[key] = value.strip()
    if len(items) > 50:
        raise ValueError("Use up to 50 controls in each column.")
    return items


def validate(data):
    if not isinstance(data, dict) or set(data) != set(FIELDS):
        raise ValueError("Unexpected case fields.")
    fields = {k: clean(data[k], 100 if k in ("title", "scope") else 4096) for k in FIELDS}
    for k in ("title", "scope"):
        if not fields[k] or "\n" in fields[k]:
            raise ValueError("Provide a title and scope, each on one line.")
    for column in ("expected", "observed"):
        try:
            items = controls(fields[column])
        except ValueError as error:
            raise ValueError(f"{column.title()} — {error}") from None
        if column == "expected" and not items:
            raise ValueError("Add at least one expected field.")
    return fields


def assess(fields):
    """Evaluate validated fields. Missing observations take priority over impact."""
    expected = controls(fields["expected"])
    observed = controls(fields["observed"])
    rows = []
    for name in dict.fromkeys((*expected, *observed)):
        target, value = expected.get(name), observed.get(name)
        if target is None:
            status = "Extra"
        elif value is None:
            status = "Missing"
        else:
            status = "Matched" if target == value else "Different"
        rows.append(dict(name=name, expected=target, observed=value, status=status))
    statuses = {row["status"] for row in rows}
    if "Missing" in statuses:
        state = "Needs evidence"
    elif "Different" in statuses:
        state = "In review" if fields["impact"] else "Needs impact"
    elif "Extra" in statuses:
        state = "Extra observations"
    else:
        state = "Matched"
    return state, rows


def snapshot(fields, notes=""):
    # Decisions are session-specific. Only text can cross the file boundary.
    return json.dumps({"format": "cybersnipe-local-1", "case": fields, "notes": notes},
                      ensure_ascii=False, indent=2)


def private_write(path, text):
    """Publish a complete private file without replacing an existing destination."""
    path = Path(path)
    if os.path.lexists(path):
        raise FileExistsError("Choose a new file name.")
    temp = tempfile.NamedTemporaryFile(dir=path.parent, prefix=".cybersnipe-", delete=False)
    try:
        with temp:
            temp.write(text.encode("utf-8"))
            temp.flush()
            os.fsync(temp.fileno())
        if os.name == "nt":
            # Windows rename refuses an existing destination. POSIX rename replaces it.
            os.rename(temp.name, path)
        else:
            os.link(temp.name, path)
    finally:
        Path(temp.name).unlink(missing_ok=True)


def _unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate JSON field.")
    return result


def read_text(path: Path, *, limit=128 * 1024):
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError("Choose a regular file.")
    with path.open("rb") as source:
        raw = source.read(limit + 1)
    if len(raw) > limit:
        raise ValueError(f"File exceeds {limit // 1024} KiB.")
    try:
        return raw.decode("utf-8-sig").replace("\r\n", "\n")
    except UnicodeDecodeError:
        raise ValueError("Choose a UTF-8 text file.") from None


def read_column(path):
    text = read_text(path)
    if path.suffix.casefold() != ".json":
        return text.strip()
    try:
        values = json.loads(text, object_pairs_hook=_unique)
    except (ValueError, RecursionError):
        raise ValueError("Expected a flat JSON object with unique keys.") from None
    if not isinstance(values, dict):
        raise ValueError("Use a flat JSON object.")
    lines = []
    for key, value in values.items():
        if not isinstance(value, (str, int, float)):
            raise ValueError("Use only text, numeric or boolean JSON values.")
        if not isinstance(value, str):
            value = json.dumps(value, allow_nan=False)
        if "=" in key or not key.isprintable() or not value.isprintable():
            raise ValueError("Use printable single-line fields without '=' in names.")
        lines.append(f"{key} = {value}")
    return "\n".join(lines)


def from_files(expected, observed, *, title=None, scope="Local files", impact=""):
    """Build a portable case without storing absolute source paths."""
    return validate(dict(title=title if title is not None else observed.stem[:100], scope=scope,
                         expected=read_column(expected), observed=read_column(observed), impact=impact))


def decode_case(text):
    try:
        item = json.loads(text, object_pairs_hook=_unique)
    except (ValueError, RecursionError):
        raise ValueError("Invalid case JSON.") from None
    return item


def case_fields(item):
    if (not isinstance(item, dict) or set(item) != {"format", "case", "notes"}
            or item["format"] != "cybersnipe-local-1"):
        raise ValueError("Choose a CyberSnipe case file.")
    return validate(item["case"]), clean(item["notes"], 1000)


def read_case(path):
    return case_fields(decode_case(read_text(path)))
