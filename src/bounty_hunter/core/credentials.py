"""Optional Linux Secret Service storage for the local dashboard password only."""

import getpass
from hashlib import sha256
import os
import re
import subprocess
import sys
import warnings

_TOOL = "/usr/bin/secret-tool"


def _valid(value):
    return isinstance(value, str) and bool(re.fullmatch(r"[!-~]{20,256}", value))


def prompt(label):
    if not sys.stdin.isatty():
        raise ValueError("interactive terminal required")
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            value = getpass.getpass(label)
        except getpass.GetPassWarning:
            raise ValueError("hidden input unavailable") from None
    if not _valid(value):
        raise ValueError("invalid dashboard password")
    return value


def _service(workspace, action, value=None):
    if not sys.platform.startswith("linux") or not os.environ.get("DBUS_SESSION_BUS_ADDRESS"):
        raise ValueError("Linux Secret Service session required")
    key = sha256(os.fsencode(workspace.resolve())).hexdigest()
    command = [_TOOL, action]
    if action == "store":
        command.extend(["--label", "CyberSnipe local dashboard"])
    command.extend(["application", "cybersnipe-dashboard", "workspace", key])
    # Never send settings or provider credentials to a child process.
    env = {k: os.environ[k] for k in ("DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR", "HOME", "LANG")
           if k in os.environ}
    try:
        result = subprocess.run(command, input=value.encode("ascii") if value else b"",
                                capture_output=True, timeout=20, env=env, check=False)
    except (OSError, subprocess.TimeoutExpired):
        raise ValueError("secret service unavailable") from None
    if result.returncode:
        raise ValueError("credential operation unavailable")
    if action == "lookup":
        password = result.stdout.decode("ascii").removesuffix("\n")
        if not _valid(password):
            raise ValueError("invalid stored credential")
        return password


def lookup(workspace):
    return _service(workspace, "lookup")


def manage(workspace, action, *, apply=False):
    if action not in ("set", "rotate", "forget", "terminate"):
        raise ValueError("unsupported operation")
    if not apply:
        return {"action": action, "preview": True}
    if action == "terminate":
        terminate(workspace)
        return {"action": action, "preview": False, "restart_dashboard": True}
    if action == "forget":
        terminate(workspace)
        _service(workspace, "clear")
    else:
        previous = lookup(workspace) if action == "rotate" else None
        new = prompt("New dashboard password (20–256 visible ASCII characters): ")
        if previous == new or prompt("Confirm dashboard password: ") != new:
            raise ValueError("password unchanged or confirmation mismatch")
        terminate(workspace)
        _service(workspace, "store", new)
    terminate(workspace)
    return {"action": action, "preview": False, "restart_dashboard": True}


def generation(workspace):
    """Missing marker means no launch has been revoked yet."""
    folder = workspace / "state"
    marker = folder / "dashboard-generation"
    if folder.is_symlink() or marker.is_symlink():
        raise ValueError("unsafe credential marker")
    try:
        with marker.open("rb") as stream:
            value = stream.read(33)
    except FileNotFoundError:
        return None
    if len(value) != 32:
        raise ValueError("invalid credential marker")
    return value


def terminate(workspace):
    import tempfile
    folder = workspace / "state"
    folder.mkdir(mode=0o700, exist_ok=True)
    generation(workspace)
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        from pathlib import Path
        marker = Path(tmp) / "generation"
        marker.touch(mode=0o600)
        marker.write_bytes(os.urandom(32))
        os.replace(marker, folder / "dashboard-generation")
