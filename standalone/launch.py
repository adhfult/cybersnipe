"""Run the private CyberSnipe demo without an installation or an existing workspace."""

import hashlib
import io
import json
import os
from pathlib import Path
import secrets
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile

VERSION = "@VERSION@"
DIGEST = "@WHEEL_SHA256@"


def unpack(root):
    wheel = Path(__file__).resolve().with_name(f"workspace_care-{VERSION}-py3-none-any.whl")
    if wheel.is_symlink() or not wheel.is_file():
        raise ValueError("Extract the entire ZIP into a new folder before launching.")
    data = wheel.read_bytes()
    if hashlib.sha256(data).hexdigest() != DIGEST:
        raise ValueError("The package changed. Stop and request a fresh ZIP and checksum.")
    # Use the exact bytes just checked. The builder checks every wheel member.
    with ZipFile(io.BytesIO(data)) as archive:
        for member in archive.namelist():
            if member.startswith("workspace_care/"):
                archive.extract(member, root)


def demo(root, check):
    from datetime import datetime, timezone
    from workspace_care import dashboard
    from workspace_care.core import diagnostics, history

    workspace = root / "demo"
    workspace.mkdir(mode=0o700)
    report = diagnostics.status(workspace, include_controls=True)
    if not report["healthy"] or not diagnostics.restricted(report["configuration"]):
        raise ValueError("The demo safety checks failed. Request a fresh copy.")
    if os.name == "posix":
        history.record(workspace / "state/diagnostics.sqlite3", report, datetime.now(timezone.utc))
    if check:
        with dashboard.make_server(workspace, 0, None, secrets.token_urlsafe(24)):
            print(json.dumps({"version": VERSION, "build": DIGEST[:12], "platform": sys.platform,
                              "python": "%d.%d" % sys.version_info[:2], "check": "passed"}))
        return
    os.environ.pop("BOUNTY_DASHBOARD_PASSWORD", None)
    print("CyberSnipe " + VERSION + "   /   Private demo")
    print("Choose a one-time password of 20 to 256 visible ASCII characters without spaces.")
    print("Typing is hidden. Open the printed address on this computer and sign in as maintenance.")
    print("Keep this terminal open. Press Ctrl+C to stop and discard the demo.")
    dashboard.serve(workspace, 0, None)


def main():
    if not (sys.flags.isolated and sys.flags.no_site):
        raise ValueError("Use the supplied launcher or run Python with -I -S.")
    if not (3, 11) <= sys.version_info[:2] <= (3, 14):
        raise ValueError("Choose Python 3.11 through 3.14 with SQLite.")
    if sys.argv[1:] not in ([], ["--check"]):
        raise ValueError("Only --check is supported. This demo always uses a temporary workspace.")
    if len(sys.argv) == 1 and not sys.stdin.isatty():
        raise ValueError("Open the launcher in a terminal for hidden password entry.")
    with TemporaryDirectory(prefix="cybersnipe-") as temp:
        root = Path(temp).resolve()
        unpack(root)
        sys.path.insert(0, str(root))
        try:
            demo(root, len(sys.argv) == 2)
        finally:
            sys.path.pop(0)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nDemo stopped.")
    except (OSError, ImportError, EOFError):
        sys.exit("Check Python with SQLite, writable temporary storage and local loopback access.")
    except ValueError as error:
        sys.exit(str(error))
