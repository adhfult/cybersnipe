"""Regression tests for importing security modules on Windows-like platforms.

On Windows ``socketserver`` does not define ``ThreadingUnixStreamServer``.  Campaign
and runtime startup must not fail because of that, while an explicit request for the
Unix-socket proxy must fail closed with a clear error instead of an AttributeError.
"""

from __future__ import annotations

import os
import socket
import socketserver
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = REPO_ROOT / "src"

_DELETE_UNIX_SERVER = """
import socketserver
if hasattr(socketserver, "ThreadingUnixStreamServer"):
    delattr(socketserver, "ThreadingUnixStreamServer")
"""


def _run_fresh_python(
    body: str, *, hide_unix_server: bool = True
) -> subprocess.CompletedProcess[str]:
    code = (_DELETE_UNIX_SERVER + "\n" if hide_unix_server else "") + body
    env = os.environ.copy()
    pythonpath = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = (
        f"{SRC_ROOT}{os.pathsep}{pythonpath}" if pythonpath else str(SRC_ROOT)
    )
    return subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )


def test_campaign_runtime_and_security_import_without_unix_server() -> None:
    result = _run_fresh_python(
        """
import sys
import bounty_hunter.campaign
import bounty_hunter.runtime
import bounty_hunter.security as security

assert "bounty_hunter.security.scope_proxy" not in sys.modules, (
    "security package eagerly imported scope_proxy"
)
assert "scope_proxy" not in security.__dict__, (
    "scope_proxy was bound eagerly on the security package"
)
assert "scope_proxy" in security.__all__
assert "scope_proxy" in dir(security)
print("OK")
"""
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "OK"


def test_explicit_scope_proxy_import_succeeds_and_serve_fails_closed(tmp_path: Path) -> None:
    sock_path = tmp_path / "proxy.sock"
    result = _run_fresh_python(
        f"""
import sys
from bounty_hunter.security import scope_proxy

assert scope_proxy.__name__ == "bounty_hunter.security.scope_proxy"
assert sys.modules["bounty_hunter.security.scope_proxy"] is scope_proxy
try:
    scope_proxy.serve({str(sock_path)!r}, object())
except RuntimeError as exc:
    message = str(exc).lower()
    assert "unix" in message, message
    assert "unavailable" in message or "requires" in message, message
except AttributeError as exc:
    raise AssertionError(f"bare socketserver AttributeError: {{exc}}") from exc
else:
    raise AssertionError("scope_proxy.serve should fail without Unix sockets")

try:
    scope_proxy._Server("unused", object())
except RuntimeError as exc:
    assert "unix" in str(exc).lower(), str(exc)
except AttributeError as exc:
    raise AssertionError(f"bare socketserver AttributeError: {{exc}}") from exc
else:
    raise AssertionError("scope_proxy._Server should fail without Unix sockets")
print("OK")
"""
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "OK"
    assert not sock_path.exists()
    assert not sock_path.parent.joinpath("unused").exists()


def test_explicit_scope_proxy_import_surfaces_platform_error_without_bare_attribute_error() -> None:
    # Even if the guard were bypassed, callers must never see a raw AttributeError.
    result = _run_fresh_python(
        """
import socketserver
from bounty_hunter.security import scope_proxy
assert hasattr(scope_proxy, "ScopeProxy")
print("OK")
"""
    )
    assert result.returncode == 0, result.stderr
    assert "AttributeError" not in result.stderr
    assert result.stdout.strip() == "OK"


def test_posix_lazy_scope_proxy_access_still_works() -> None:
    if not (
        hasattr(socket, "AF_UNIX")
        and hasattr(socketserver, "ThreadingUnixStreamServer")
    ):
        return
    result = _run_fresh_python(
        """
import sys
import bounty_hunter.security as security

assert "bounty_hunter.security.scope_proxy" not in sys.modules
proxy = security.scope_proxy
assert proxy is sys.modules["bounty_hunter.security.scope_proxy"]
assert security.scope_proxy is proxy
assert proxy.ScopeProxy is not None
print("OK")
""",
        hide_unix_server=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "OK"
