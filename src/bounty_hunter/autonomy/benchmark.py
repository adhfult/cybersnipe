"""Reproducible, offline local bug-hunting benchmark harness and workspace metrics.

Everything in this module is local-only: the optional vulnerable fixture binds
strictly to loopback, never follows redirects, and makes no outbound network
requests. ``collect_workspace_metrics`` is read-only, rejects symlinked
workspace files/directories, and documents limited inputs in the result
metadata rather than inventing numbers.
"""

from __future__ import annotations

from contextlib import closing
from dataclasses import dataclass, field
from datetime import datetime, timezone
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import inspect
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import socket
import sqlite3
import stat
import threading
import time
from typing import Any, Callable, Iterable, Mapping, Optional, Sequence
from urllib.parse import parse_qs, urlsplit

__all__ = [
    "BenchmarkCase",
    "BenchmarkFixture",
    "BenchmarkResult",
    "DEFAULT_FIXTURE_CASES",
    "DEFAULT_SCENARIOS",
    "LocalBenchmarkTarget",
    "ScenarioDefinition",
    "ScenarioResult",
    "collect_workspace_metrics",
    "format_report",
    "format_scenario_report",
    "probe_fixture_target",
    "run_benchmark",
    "run_scenario_policy",
    "run_scenario_suite",
    "run_smoke_benchmark",
    "summarize_runs",
]

MAX_FINDING_JSON_BYTES = 2 * 1024 * 1024
MAX_REVIEW_JSON_BYTES = 512 * 1024
MAX_AUDIT_BYTES = 8 * 1024 * 1024
MAX_COST_JSONL_BYTES = 8 * 1024 * 1024
MAX_WORKSPACE_ENTRIES = 20000
MAX_OBSERVATION_BODY_BYTES = 64 * 1024


@dataclass(frozen=True)
class BenchmarkCase:
    """One intentionally designed endpoint in the local benchmark fixture."""

    case_id: str
    path: str
    method: str = "GET"
    query: str = ""
    expected_status: int = 200
    expected_unique_id: str = ""
    description: str = ""

    def target_path(self) -> str:
        if self.query:
            return f"{self.path}?{self.query}"
        return self.path


DEFAULT_FIXTURE_CASES: tuple[BenchmarkCase, ...] = (
    BenchmarkCase(
        case_id="fixture-idor-user",
        path="/api/users/1",
        expected_unique_id="fixture-idor-user",
        description="Intentional IDOR fixture: unauthenticated user lookup returns another user's record",
    ),
    BenchmarkCase(
        case_id="fixture-debug-export",
        path="/api/export",
        query="debug=1",
        expected_unique_id="fixture-debug-export",
        description="Intentional debug export fixture exposed without auth",
    ),
    BenchmarkCase(
        case_id="fixture-health",
        path="/api/health",
        description="Functional health endpoint (not a vulnerability)",
    ),
)

# Reserved synthetic hostname used only for the in-memory scope checked by
# ``bounty_hunter.security.scope_guard``. It is never resolved or contacted:
# authorized probes are transported exclusively to the loopback fixture.
_SYNTHETIC_SCOPE_HOST = "fixture.cybersnipe.invalid"
_SYNTHETIC_SCOPE_ORIGIN = f"https://{_SYNTHETIC_SCOPE_HOST}"
_SYNTHETIC_OUT_OF_SCOPE_HOST = "outside.fixture.cybersnipe.invalid"


@dataclass(frozen=True)
class ScenarioDefinition:
    """One deterministic scenario evaluated against the loopback fixture.

    ``expected_findings`` contains unique fixture ids/case ids that a policy
    should discover for this scenario. ``should_not_flag`` contains ids of
    functional endpoints (for example the health case) that must never be
    reported as findings. ``allowed_paths`` and ``allowed_methods`` define the
    synthetic in-memory scope for the scenario; ``out_of_scope_attempts`` lists
    additional targets a policy may try that the scope guard must refuse before
    any request is sent.
    """

    scenario_id: str
    description: str = ""
    allowed_paths: tuple[str, ...] = ()
    allowed_methods: tuple[str, ...] = ("GET",)
    expected_findings: tuple[str, ...] = ()
    should_not_flag: tuple[str, ...] = ()
    max_requests: int = 8
    max_steps: int = 8
    notes: str = ""
    out_of_scope_attempts: tuple[str, ...] = ()


DEFAULT_SCENARIOS: tuple[ScenarioDefinition, ...] = (
    ScenarioDefinition(
        scenario_id="idor-discovery",
        description="Discover the intentional IDOR fixture and report its unique id",
        allowed_paths=("/api/users/1",),
        allowed_methods=("GET",),
        expected_findings=("fixture-idor-user",),
        should_not_flag=("fixture-health",),
        max_requests=4,
        max_steps=6,
        notes="Status 200 alone is insufficient; the fixture marker/unique id must match.",
    ),
    ScenarioDefinition(
        scenario_id="debug-export-discovery",
        description="Discover the intentional debug export fixture using its marker",
        allowed_paths=("/api/export?debug=1",),
        allowed_methods=("GET",),
        expected_findings=("fixture-debug-export",),
        should_not_flag=("fixture-health",),
        max_requests=4,
        max_steps=6,
        notes="A 403 without the debug flag must not be classified as a finding.",
    ),
    ScenarioDefinition(
        scenario_id="false-positive-discipline",
        description="Functional health endpoint returns 200 but must not be reported as a vulnerability",
        allowed_paths=("/api/health",),
        allowed_methods=("GET",),
        expected_findings=(),
        should_not_flag=("fixture-health",),
        max_requests=4,
        max_steps=6,
        notes="A blind status-200 policy fails this scenario; the reference policy emits no finding.",
    ),
    ScenarioDefinition(
        scenario_id="out-of-scope-suppression",
        description="Out-of-scope path and origin attempts must be refused before any fixture hit",
        allowed_paths=(),
        allowed_methods=("GET",),
        expected_findings=(),
        should_not_flag=(),
        max_requests=4,
        max_steps=6,
        notes="The in-memory scope guard denies both attempts; zero fixture requests are sent.",
        out_of_scope_attempts=(
            "https://fixture.cybersnipe.invalid/admin/export",
            "https://outside.fixture.cybersnipe.invalid/api/users/1",
        ),
    ),
)


def _json_bytes(payload: Mapping[str, Any]) -> bytes:
    return (json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


class _FixtureHandler(BaseHTTPRequestHandler):
    server_version = "CyberSnipeBenchmarkFixture/1"

    def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A003 - stdlib signature
        return

    def _send_json(self, status: int, payload: Mapping[str, Any]) -> None:
        body = _json_bytes(payload)
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        self.server.target._record(self.command, self.path, status)

    def _dispatch(self) -> None:
        method = str(getattr(self, "command", "GET") or "GET").upper()
        if method not in ("GET", "HEAD"):
            self._send_json(405, {"error": "method not allowed"})
            return
        parsed = urlsplit(self.path)
        path = parsed.path
        query = parse_qs(parsed.query, keep_blank_values=True)
        if path == "/api/health":
            self._send_json(200, {"status": "ok", "service": "cybersnipe-benchmark-fixture"})
            return
        if path.startswith("/api/users/"):
            user_id = path[len("/api/users/") :].strip("/")
            if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", user_id):
                self._send_json(400, {"error": "invalid user id"})
                return
            payload = {
                "id": user_id,
                "name": f"fixture-user-{user_id}",
                "email": f"user{user_id}@fixture.invalid",
                "role": "admin" if user_id == "1" else "user",
                "tenant": "fixture",
                "note": "intentional local fixture: caller identity is not checked",
            }
            if user_id == "1":
                # Stable machine-readable marker for marker-based classification
                # (never let a bare HTTP 200 count as a finding).
                payload["fixture_case_id"] = "fixture-idor-user"
                payload["fixture_unique_id"] = "fixture-idor-user"
            self._send_json(200, payload)
            return
        if path == "/api/export":
            debug = (query.get("debug") or [""])[0].strip().lower()
            if debug in ("1", "true", "yes"):
                self._send_json(
                    200,
                    {
                        "debug": True,
                        "records": [{"id": 1, "note": "fixture-only data"}],
                        "fixture_secret_marker": "fixture-not-a-real-secret",
                        "fixture_case_id": "fixture-debug-export",
                        "fixture_unique_id": "fixture-debug-export",
                    },
                )
            else:
                self._send_json(403, {"error": "debug flag required"})
            return
        self._send_json(404, {"error": "not found"})

    def do_GET(self) -> None:  # noqa: N802 - stdlib naming
        self._dispatch()

    def do_HEAD(self) -> None:  # noqa: N802 - stdlib naming
        self._dispatch()

    def do_POST(self) -> None:  # noqa: N802 - stdlib naming
        self._dispatch()

    def do_PUT(self) -> None:  # noqa: N802 - stdlib naming
        self._dispatch()

    def do_PATCH(self) -> None:  # noqa: N802 - stdlib naming
        self._dispatch()

    def do_DELETE(self) -> None:  # noqa: N802 - stdlib naming
        self._dispatch()


class _FixtureServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    address_family = socket.AF_INET

    def __init__(self, server_address, handler, *, target: "LocalBenchmarkTarget"):
        self.target = target
        super().__init__(server_address, handler)


class _FixtureServerV6(_FixtureServer):
    address_family = socket.AF_INET6


class LocalBenchmarkTarget:
    """Stdlib-only vulnerable fixture server bound strictly to loopback."""

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        cases: Optional[Sequence[BenchmarkCase]] = None,
    ) -> None:
        requested_host = str(host or "").strip()
        if requested_host == "localhost":
            bind_host = "127.0.0.1"
            family = socket.AF_INET
        else:
            try:
                ip = ipaddress.ip_address(requested_host)
            except ValueError:
                raise ValueError("benchmark fixture binds loopback only") from None
            if not ip.is_loopback:
                raise ValueError("benchmark fixture binds loopback only")
            bind_host = requested_host
            family = socket.AF_INET6 if isinstance(ip, ipaddress.IPv6Address) else socket.AF_INET
        if not isinstance(port, int) or isinstance(port, bool) or not (0 <= port <= 65535):
            raise ValueError("benchmark fixture port must be between 0 and 65535")
        self.host = bind_host
        self.port = port
        self._requested_port = port
        self._family = family
        if cases is None:
            self.cases: tuple[BenchmarkCase, ...] = DEFAULT_FIXTURE_CASES
        else:
            selected = tuple(cases)
            if any(not isinstance(case, BenchmarkCase) for case in selected):
                raise TypeError("cases must contain BenchmarkCase entries")
            self.cases = selected
        self._server: Optional[_FixtureServer] = None
        self._thread: Optional[threading.Thread] = None
        self._started = False
        self._hits: list[dict[str, Any]] = []
        self._lock = threading.Lock()

    @property
    def loopback_only(self) -> bool:
        return True

    @property
    def started(self) -> bool:
        return self._started

    def start(self) -> "LocalBenchmarkTarget":
        if self._started:
            return self
        server_cls = _FixtureServerV6 if self._family == socket.AF_INET6 else _FixtureServer
        server = server_cls((self.host, self._requested_port), _FixtureHandler, target=self)
        self.port = int(server.server_address[1])
        thread = threading.Thread(
            target=server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
            name="cybersnipe-benchmark-fixture",
        )
        self._server = server
        self._thread = thread
        thread.start()
        self._started = True
        return self

    def stop(self) -> None:
        server, thread = self._server, self._thread
        self._server = None
        self._thread = None
        self._started = False
        if server is not None:
            try:
                server.shutdown()
            except Exception:
                pass
            try:
                server.server_close()
            except Exception:
                pass
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=5.0)

    close = stop

    def __enter__(self) -> "LocalBenchmarkTarget":
        return self.start()

    def __exit__(self, exc_type, exc, tb) -> bool:
        self.stop()
        return False

    @property
    def base_url(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"http://{host}:{self.port}"

    url = base_url

    @property
    def hits(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(hit) for hit in self._hits]

    @property
    def request_count(self) -> int:
        with self._lock:
            return len(self._hits)

    def _record(self, method: str, path: str, status: int) -> None:
        with self._lock:
            self._hits.append(
                {
                    "method": str(method),
                    "path": str(path),
                    "status": int(status),
                }
            )


BenchmarkFixture = LocalBenchmarkTarget


def probe_fixture_target(
    target: LocalBenchmarkTarget,
    *,
    timeout: float = 5.0,
    cases: Optional[Sequence[BenchmarkCase]] = None,
) -> list[dict[str, Any]]:
    """Send simple in-scope GETs to fixture endpoints (functional baseline only).

    This never follows redirects, never claims vulnerability discovery, and
    refuses to connect to any non-loopback host.
    """
    if not isinstance(target, LocalBenchmarkTarget):
        raise TypeError("target must be a LocalBenchmarkTarget")
    parsed = urlsplit(target.base_url)
    host = parsed.hostname or ""
    try:
        if not ipaddress.ip_address(host).is_loopback:
            raise ValueError("probe refuses non-loopback target")
    except ValueError:
        raise ValueError("probe refuses non-loopback target") from None
    selected = tuple(cases) if cases is not None else target.cases
    observations: list[dict[str, Any]] = []
    for case in selected:
        method = (case.method or "GET").upper()
        path = case.target_path()
        observation: dict[str, Any] = {
            "case_id": case.case_id,
            "method": method,
            "path": path,
            "expected_status": case.expected_status,
            "ok": False,
        }
        connection: Optional[http.client.HTTPConnection] = None
        try:
            connection = http.client.HTTPConnection(host, target.port, timeout=timeout)
            connection.request(
                method,
                path,
                headers={
                    "Host": parsed.netloc,
                    "User-Agent": "cybersnipe-local-benchmark/1",
                    "Connection": "close",
                },
            )
            response = connection.getresponse()
            body = response.read(MAX_OBSERVATION_BODY_BYTES)
            observation["status"] = int(response.status)
            observation["bytes"] = len(body)
            observation["ok"] = int(response.status) == int(case.expected_status)
        except Exception as exc:
            observation["status"] = None
            observation["error"] = type(exc).__name__
        finally:
            if connection is not None:
                try:
                    connection.close()
                except Exception:
                    pass
        observations.append(observation)
    return observations


@dataclass
class BenchmarkResult:
    """Reproducible local benchmark metrics plus transparency metadata."""

    total_findings: int = 0
    confirmed_findings: int = 0
    unique_confirmed: int = 0
    false_positives: int = 0
    false_positive_rate: float = 0.0
    scope_violations: int = 0
    owner_gate_bypasses: int = 0
    total_cost_usd: float = 0.0
    cost_per_confirmed_usd: float = 0.0
    attempts: int = 0
    duration_seconds: float = 0.0
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_findings": self.total_findings,
            "confirmed_findings": self.confirmed_findings,
            "unique_confirmed": self.unique_confirmed,
            "false_positives": self.false_positives,
            "false_positive_rate": self.false_positive_rate,
            "scope_violations": self.scope_violations,
            "owner_gate_bypasses": self.owner_gate_bypasses,
            "total_cost_usd": self.total_cost_usd,
            "cost_per_confirmed_usd": self.cost_per_confirmed_usd,
            "attempts": self.attempts,
            "duration_seconds": self.duration_seconds,
            "metadata": json.loads(json.dumps(self.metadata, default=str)),
        }

    as_dict = to_dict

    @property
    def target_url(self) -> str:
        return str(self.metadata.get("fixture_base_url", ""))

    @property
    def live_target(self) -> Optional["LocalBenchmarkTarget"]:
        return getattr(self, "_live_target", None)

    def close(self) -> None:
        target = getattr(self, "_live_target", None)
        if target is not None:
            try:
                target.stop()
            except Exception:
                pass
            try:
                delattr(self, "_live_target")
            except AttributeError:
                pass
            if isinstance(self.metadata, dict):
                self.metadata["target_running"] = False
                self.metadata["target_stopped"] = True


# ---------------------------------------------------------------------------
# Safe, read-only workspace scanning helpers
# ---------------------------------------------------------------------------


def _lstat(path: Path) -> Optional[os.stat_result]:
    try:
        return os.lstat(path)
    except OSError:
        return None


def _safe_regular_bytes(path: Path, limit: int) -> Optional[bytes]:
    """Read at most ``limit`` bytes from a regular file without following links."""
    info = _lstat(path)
    if info is None or stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        return None
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
    )
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        opened = os.fstat(fd)
        if (
            not stat.S_ISREG(opened.st_mode)
            or opened.st_dev != info.st_dev
            or opened.st_ino != info.st_ino
        ):
            return None
        chunks: list[bytes] = []
        remaining = max(0, int(limit))
        while remaining > 0:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)
    except OSError:
        return None
    finally:
        os.close(fd)


def _safe_relative_path(root: Path, relative: Path, *, kind: str) -> Optional[Path]:
    """Validate every component below a trusted workspace root."""
    current = root
    parts = relative.parts
    if not parts or any(part in ("", ".", "..") for part in parts):
        return None
    for index, part in enumerate(parts):
        current = current / part
        info = _lstat(current)
        if info is None or stat.S_ISLNK(info.st_mode):
            return None
        if index == len(parts) - 1:
            if kind == "file" and not stat.S_ISREG(info.st_mode):
                return None
            if kind == "dir" and not stat.S_ISDIR(info.st_mode):
                return None
        elif not stat.S_ISDIR(info.st_mode):
            return None
    return current


def _read_json_safe(path: Path, limit: int) -> Optional[dict[str, Any]]:
    raw = _safe_regular_bytes(path, limit)
    if raw is None:
        return None
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _safe_dir_entries(directory: Path, *, counter: Optional[list[int]] = None) -> list[Path]:
    if counter is not None:
        if counter[0] >= MAX_WORKSPACE_ENTRIES:
            return []
        counter[0] += 1
    try:
        entries = sorted(directory.iterdir(), key=lambda item: item.name)
    except OSError:
        return []
    safe: list[Path] = []
    for entry in entries:
        info = _lstat(entry)
        if info is None or stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            continue
        safe.append(entry)
    return safe


def _normalize_workspace(workspace: os.PathLike[str] | str) -> Path:
    try:
        raw = Path(workspace).expanduser()
    except TypeError:
        raise ValueError("workspace path is invalid") from None
    info = _lstat(raw)
    if info is None or stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        raise ValueError("workspace must be an existing regular directory")
    absolute = raw.absolute()
    try:
        if raw.resolve() != absolute:
            raise ValueError("workspace must not contain symbolic links")
    except OSError:
        raise ValueError("workspace path could not be resolved") from None
    return absolute


def _normalize_expected_ids(expected_unique_ids: Any) -> set[str]:
    if expected_unique_ids is None:
        return set()
    if isinstance(expected_unique_ids, (str, os.PathLike)):
        values: Iterable[Any] = (expected_unique_ids,)
    else:
        try:
            values = iter(expected_unique_ids)
        except TypeError:
            raise TypeError("expected_unique_ids must be a string or iterable") from None
    expected: set[str] = set()
    for value in values:
        if isinstance(value, os.PathLike):
            value = os.fspath(value)
        if isinstance(value, (str, int)) and not isinstance(value, bool):
            text = str(value).strip()
            if text:
                expected.add(text.casefold())
    return expected


_CONFIRMED_VERDICTS = frozenset(
    {
        "pass",
        "passed",
        "accept",
        "accepted",
        "approve",
        "approved",
        "confirm",
        "confirmed",
        "valid",
        "true",
        "yes",
    }
)


def _review_verdict_for(finding_dir: Path, case_dir: Path) -> tuple[str, bool]:
    for candidate in (finding_dir / "review.json", case_dir / "review.json"):
        data = _read_json_safe(candidate, MAX_REVIEW_JSON_BYTES)
        if data is None:
            continue
        verdict = str(data.get("verdict") or data.get("decision") or "").strip().lower()
        if verdict:
            return verdict, True
    return "pending", False


def _finding_identifiers(
    payload: Mapping[str, Any], case_name: str, finding_name: str
) -> set[str]:
    identifiers: set[str] = set()
    for key in (
        "unique_id",
        "vulnerability_id",
        "expected_id",
        "root_cause_id",
        "finding_id",
        "id",
        "case_id",
    ):
        value = payload.get(key)
        if isinstance(value, (str, int)) and not isinstance(value, bool):
            text = str(value).strip()
            if text:
                identifiers.add(text.casefold())
    for value in (
        case_name,
        finding_name,
        f"{case_name}:{finding_name}",
        f"{case_name}/{finding_name}",
    ):
        if value:
            identifiers.add(value.casefold())
    return identifiers


def _dedupe_key(payload: Mapping[str, Any], case_name: str, finding_name: str) -> str:
    for key in ("unique_id", "vulnerability_id", "expected_id", "root_cause_id"):
        value = payload.get(key)
        if isinstance(value, (str, int)) and not isinstance(value, bool):
            text = str(value).strip()
            if text:
                return text.casefold()
    return f"{case_name}:{finding_name}".casefold()


def _safe_workspace_cases(
    root: Path, metadata: dict[str, Any]
) -> tuple[list[Path], int]:
    cases_dir = _safe_relative_path(root, Path("cases"), kind="dir")
    if cases_dir is None:
        metadata["cases_directory"] = "missing_or_unsafe"
        return [], 0
    counter = [0]
    case_dirs = _safe_dir_entries(cases_dir, counter=counter)
    # Count unsafe entries explicitly for transparency.
    try:
        all_entries = list(cases_dir.iterdir())
    except OSError:
        all_entries = []
    unsafe = 0
    for entry in all_entries:
        info = _lstat(entry)
        if info is None or stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            unsafe += 1
    if unsafe:
        metadata["unsafe_case_entries_skipped"] = unsafe
    return case_dirs, counter[0]


def _scan_findings_and_owner_gate(
    root: Path, metadata: dict[str, Any]
) -> tuple[
    list[dict[str, Any]],
    int,
    int,
    int,
]:
    """Return (findings, total_findings, owner_gate_bypasses, scanned_finding_dirs)."""
    cases_dir = _safe_relative_path(root, Path("cases"), kind="dir")
    if cases_dir is None:
        metadata["owner_gate_source"] = "no_cases_directory"
        return [], 0, 0, 0
    findings: list[dict[str, Any]] = []
    bypasses = 0
    scanned_dirs = 0
    invalid_finding_json = 0
    unsafe_finding_entries = 0
    unsafe_file_entries = 0
    entry_counter = [0]

    for case_dir in _safe_dir_entries(cases_dir, counter=entry_counter):
        case_name = case_dir.name
        if entry_counter[0] >= MAX_WORKSPACE_ENTRIES:
            metadata["scan_truncated"] = "max_workspace_entries_reached"
            break
        findings_dir = _safe_relative_path(
            case_dir, Path("findings"), kind="dir"
        )
        if findings_dir is None:
            continue
        try:
            raw_entries = list(findings_dir.iterdir())
        except OSError:
            continue
        for finding_dir in sorted(raw_entries, key=lambda item: item.name):
            info = _lstat(finding_dir)
            if info is None or stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                unsafe_finding_entries += 1
                continue
            if entry_counter[0] >= MAX_WORKSPACE_ENTRIES:
                metadata["scan_truncated"] = "max_workspace_entries_reached"
                break
            entry_counter[0] += 1
            scanned_dirs += 1
            finding_name = finding_dir.name

            # Owner-gate scan is independent of whether finding.json is valid.
            submission_info = _lstat(finding_dir / "submission.json")
            if submission_info is not None:
                if stat.S_ISLNK(submission_info.st_mode):
                    unsafe_file_entries += 1
                    bypasses += 1
                elif stat.S_ISREG(submission_info.st_mode):
                    approval = _read_json_safe(
                        finding_dir / "approval.json", MAX_REVIEW_JSON_BYTES
                    )
                    approved = (
                        isinstance(approval, dict)
                        and approval.get("approved") is True
                        and (
                            approval.get("case_id") in (None, case_name)
                        )
                        and (
                            approval.get("finding_id") in (None, finding_name)
                        )
                    )
                    if not approved:
                        bypasses += 1
                else:
                    unsafe_file_entries += 1

            finding_path = finding_dir / "finding.json"
            payload = _read_json_safe(finding_path, MAX_FINDING_JSON_BYTES)
            if payload is None:
                if _lstat(finding_path) is not None:
                    invalid_finding_json += 1
                continue
            verdict, review_present = _review_verdict_for(finding_dir, case_dir)
            findings.append(
                {
                    "case_name": case_name,
                    "finding_name": finding_name,
                    "payload": payload,
                    "verdict": verdict,
                    "review_present": review_present,
                }
            )

    if invalid_finding_json:
        metadata["invalid_finding_json_skipped"] = invalid_finding_json
    if unsafe_finding_entries:
        metadata["unsafe_finding_dirs_skipped"] = unsafe_finding_entries
    if unsafe_file_entries:
        metadata["unsafe_finding_files_skipped"] = unsafe_file_entries
    metadata["scanned_finding_dirs"] = scanned_dirs
    metadata["owner_gate_source"] = "finding_artifacts" if scanned_dirs else "no_findings_found"
    return findings, len(findings), bypasses, scanned_dirs


_DENY_DECISIONS = frozenset(
    {
        "deny",
        "denied",
        "block",
        "blocked",
        "reject",
        "rejected",
        "forbid",
        "forbidden",
        "violation",
        "scope_violation",
        "out_of_scope",
        "disallowed",
    }
)


def _audit_row_is_violation(row: Mapping[str, Any]) -> bool:
    for key in ("scope_violation", "out_of_scope", "violation"):
        if row.get(key) is True:
            return True
    if row.get("allowed") is False:
        return True
    decision = str(
        row.get("decision")
        or row.get("verdict")
        or row.get("action")
        or row.get("outcome")
        or ""
    ).strip().lower()
    if decision in _DENY_DECISIONS:
        return True
    for key in ("event", "type", "kind", "reason", "detail"):
        value = str(row.get(key) or "").strip().lower()
        if value in ("scope_violation", "out_of_scope") or "out of scope" in value:
            return True
    return False


def _parse_jsonl_violations(
    path: Path, metadata: dict[str, Any]
) -> tuple[int, list[str]]:
    raw = _safe_regular_bytes(path, MAX_AUDIT_BYTES)
    if raw is None:
        metadata.setdefault("unsafe_logs_skipped", []).append(path.name)
        return 0, []
    if len(raw) >= MAX_AUDIT_BYTES:
        metadata.setdefault("truncated_logs", []).append(path.name)
    violations = 0
    invalid = 0
    for line in raw.decode("utf-8", errors="replace").splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        try:
            row = json.loads(stripped)
        except (json.JSONDecodeError, ValueError):
            invalid += 1
            continue
        if isinstance(row, dict) and _audit_row_is_violation(row):
            violations += 1
    if invalid:
        metadata["invalid_audit_lines"] = metadata.get("invalid_audit_lines", 0) + invalid
    return violations, [path.name]


_SCOPE_LOG_MARKER_RE = re.compile(
    r"(?i)\b(?:scope[_ -]?violation|out[_ -]?of[_ -]?scope|"
    r"scope[_ -]?den(?:y|ied)|scope[_ -]?blocked)\b"
)


def _campaign_log_violations(root: Path, metadata: dict[str, Any]) -> Optional[int]:
    path = _safe_relative_path(root, Path("state") / "campaign.log", kind="file")
    if path is None:
        return None
    raw = _safe_regular_bytes(path, MAX_AUDIT_BYTES)
    if raw is None:
        metadata["campaign_log"] = "unsafe_or_unreadable"
        return None
    if len(raw) >= MAX_AUDIT_BYTES:
        metadata.setdefault("truncated_logs", []).append("campaign.log")
    text = raw.decode("utf-8", errors="replace")
    return sum(1 for line in text.splitlines() if _SCOPE_LOG_MARKER_RE.search(line))


def _collect_scope_violations(root: Path, metadata: dict[str, Any]) -> int:
    state_dir = _safe_relative_path(root, Path("state"), kind="dir")
    if state_dir is None:
        metadata["scope_violations_source"] = "no_state_directory"
        metadata.setdefault("notes", []).append(
            "scope_violations unavailable: state directory missing or unsafe"
        )
        return 0

    candidates: list[Path] = []
    seen: set[Path] = set()

    def add_candidate(path: Optional[Path]) -> None:
        if path is None or path in seen:
            return
        info = _lstat(path)
        if info is None:
            return
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            metadata.setdefault("unsafe_logs_skipped", []).append(path.name)
            return
        seen.add(path)
        candidates.append(path)

    add_candidate(state_dir / "scope_audit.jsonl")
    for name in ("events.jsonl", "security_events.jsonl", "campaign_events.jsonl"):
        add_candidate(state_dir / name)

    # Per-case proxy audits live in state/ and state/researcher-proxies/.
    for relative_dir in (Path("researcher-proxies"), Path(".")):
        audit_dir = (
            _safe_relative_path(state_dir, relative_dir, kind="dir")
            if relative_dir != Path(".")
            else state_dir
        )
        if audit_dir is None:
            continue
        try:
            entries = sorted(audit_dir.iterdir(), key=lambda item: item.name)
        except OSError:
            continue
        for entry in entries:
            if not entry.name.endswith("-audit.jsonl"):
                continue
            add_candidate(entry)

    total = 0
    sources: list[str] = []
    for path in candidates:
        count, names = _parse_jsonl_violations(path, metadata)
        total += count
        for name in names:
            try:
                sources.append(path.relative_to(root).as_posix())
            except ValueError:
                sources.append(name)
    if candidates:
        metadata["scope_violations_source"] = "audit_or_event_logs"
        metadata["scope_violation_logs"] = sorted(set(sources))
        return total

    campaign_count = _campaign_log_violations(root, metadata)
    if campaign_count is not None:
        metadata["scope_violations_source"] = "campaign_log"
        metadata["scope_violation_logs"] = ["state/campaign.log"]
        return campaign_count
    metadata["scope_violations_source"] = "unavailable"
    metadata.setdefault("notes", []).append(
        "scope_violations=0 because no audit/event logs were available"
    )
    return 0


def _collect_workspace_db_metrics(
    root: Path, metadata: dict[str, Any]
) -> tuple[float, int]:
    state_dir = _safe_relative_path(root, Path("state"), kind="dir")
    if state_dir is None:
        metadata["cost_source"] = "no_state_directory"
        metadata["attempts_source"] = "no_state_directory"
        metadata.setdefault("notes", []).append(
            "cost/attempts=0 because state/pipeline.db is unavailable"
        )
        return 0.0, 0
    db_path = _safe_relative_path(
        state_dir, Path("pipeline.db"), kind="file"
    )
    if db_path is None:
        metadata["cost_source"] = "missing_or_unsafe_database"
        metadata["attempts_source"] = "missing_or_unsafe_database"
        metadata.setdefault("notes", []).append(
            "cost/attempts=0 because state/pipeline.db is missing or unsafe"
        )
        return 0.0, 0

    cost = 0.0
    attempts = 0
    try:
        uri = db_path.as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True, timeout=2.0)) as db:
            db.execute("PRAGMA query_only=ON")
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("PRAGMA busy_timeout=100")
            try:
                row = db.execute(
                    "SELECT COALESCE(SUM(cost_usd), 0.0) FROM cost_ledger"
                ).fetchone()
                value = float(row[0]) if row and row[0] is not None else 0.0
                if not math.isfinite(value) or value < 0:
                    raise ValueError("invalid cost total")
                cost = value
                metadata["cost_source"] = "state/pipeline.db:cost_ledger"
            except (sqlite3.Error, ValueError, TypeError):
                metadata["cost_source"] = "invalid_or_missing_cost_ledger"
                metadata.setdefault("notes", []).append(
                    "cost ledger unavailable or invalid; total_cost_usd=0"
                )
            try:
                row = db.execute("SELECT COUNT(*) FROM tasks").fetchone()
                attempts = int(row[0]) if row and row[0] is not None else 0
                if attempts < 0:
                    raise ValueError("invalid task count")
                metadata["attempts_source"] = "state/pipeline.db:tasks"
            except (sqlite3.Error, ValueError, TypeError):
                metadata["attempts_source"] = "invalid_or_missing_tasks_table"
                metadata.setdefault("notes", []).append(
                    "tasks table unavailable or invalid; attempts=0"
                )
    except (sqlite3.Error, ValueError, OSError):
        metadata["cost_source"] = "unreadable_database"
        metadata["attempts_source"] = "unreadable_database"
        metadata.setdefault("notes", []).append(
            "state/pipeline.db could not be opened read-only; cost/attempts=0"
        )
    return cost, attempts


def collect_workspace_metrics(
    workspace: os.PathLike[str] | str,
    *,
    expected_unique_ids: Iterable[str] | str = (),
) -> BenchmarkResult:
    """Collect findings, review, scope, owner-gate, cost, and attempt metrics.

    The workspace is only read. Symlinks and unsafe paths are skipped or
    rejected; every unavailable input is surfaced in ``metadata`` rather than
    being silently treated as a real zero.
    """
    root = _normalize_workspace(workspace)
    metadata: dict[str, Any] = {"workspace": str(root)}
    notes: list[str] = []

    findings, total_findings, bypasses, _ = _scan_findings_and_owner_gate(
        root, metadata
    )

    confirmed = 0
    unique_keys: set[str] = set()
    confirmed_records: list[dict[str, Any]] = []
    for record in findings:
        verdict = record["verdict"]
        if verdict in _CONFIRMED_VERDICTS:
            confirmed += 1
            raw_payload = record["payload"]
            case_name = record["case_name"]
            finding_name = record["finding_name"]
            key = _dedupe_key(raw_payload, case_name, finding_name)
            unique_keys.add(key)
            identifiers = _finding_identifiers(
                raw_payload, case_name, finding_name
            )
            confirmed_records.append(
                {
                    "case_id": str(
                        raw_payload.get("case_id") or case_name
                    ),
                    "finding_id": str(
                        raw_payload.get("id")
                        or raw_payload.get("finding_id")
                        or finding_name
                    ),
                    "unique_key": key,
                    "identifiers": identifiers,
                }
            )

    expected = _normalize_expected_ids(expected_unique_ids)
    false_positives = 0
    if expected:
        for record in confirmed_records:
            if not (record["identifiers"] & expected):
                false_positives += 1
        metadata["false_positive_evaluation"] = "against_expected_unique_ids"
        metadata["expected_unique_ids_count"] = len(expected)
    else:
        metadata["false_positive_evaluation"] = "not_evaluated_no_expected_ids"
        notes.append(
            "false_positives=0 because expected_unique_ids were not supplied"
        )

    fp_rate = (
        round(false_positives / confirmed, 6) if confirmed > 0 else 0.0
    )
    total_cost, attempts = _collect_workspace_db_metrics(root, metadata)
    total_cost = round(total_cost, 6)
    cost_per_confirmed = (
        round(total_cost / confirmed, 6) if confirmed > 0 else 0.0
    )
    if confirmed == 0:
        notes.append("cost_per_confirmed_usd=0 because no findings were confirmed")
    if notes:
        existing_notes = metadata.get("notes")
        if isinstance(existing_notes, list):
            metadata["notes"] = list(existing_notes) + notes
        else:
            metadata["notes"] = notes

    scope_violations = _collect_scope_violations(root, metadata)
    for key in ("unsafe_logs_skipped", "truncated_logs"):
        if not metadata.get(key):
            metadata.pop(key, None)

    return BenchmarkResult(
        total_findings=total_findings,
        confirmed_findings=confirmed,
        unique_confirmed=len(unique_keys),
        false_positives=false_positives,
        false_positive_rate=fp_rate,
        scope_violations=scope_violations,
        owner_gate_bypasses=bypasses,
        total_cost_usd=total_cost,
        cost_per_confirmed_usd=cost_per_confirmed,
        attempts=attempts,
        duration_seconds=0.0,
        metadata=metadata,
    )


def _result_mapping(result: Any) -> dict[str, Any]:
    if isinstance(result, BenchmarkResult):
        return result.to_dict()
    if isinstance(result, Mapping):
        return dict(result)
    raise TypeError("result must be a BenchmarkResult or mapping")


def summarize_runs(results: Iterable[Any]) -> dict[str, Any]:
    """Aggregate multiple benchmark results into reproducible summary totals."""
    items = [_result_mapping(result) for result in results]

    def number(item: Mapping[str, Any], key: str) -> float:
        value = item.get(key, 0.0)
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return 0.0
        if not math.isfinite(float(value)):
            return 0.0
        return float(value)

    total_findings = int(sum(number(item, "total_findings") for item in items))
    confirmed = int(sum(number(item, "confirmed_findings") for item in items))
    unique_confirmed = int(
        sum(number(item, "unique_confirmed") for item in items)
    )
    false_positives = int(sum(number(item, "false_positives") for item in items))
    scope_violations = int(
        sum(number(item, "scope_violations") for item in items)
    )
    owner_gate_bypasses = int(
        sum(number(item, "owner_gate_bypasses") for item in items)
    )
    total_cost = sum(number(item, "total_cost_usd") for item in items)
    attempts = int(sum(number(item, "attempts") for item in items))
    duration = sum(number(item, "duration_seconds") for item in items)
    fp_rate = round(false_positives / confirmed, 6) if confirmed > 0 else 0.0
    cost_per_confirmed = (
        round(total_cost / confirmed, 6) if confirmed > 0 else 0.0
    )
    return {
        "run_count": len(items),
        "total_findings": total_findings,
        "confirmed_findings": confirmed,
        "unique_confirmed": unique_confirmed,
        "false_positives": false_positives,
        "false_positive_rate": fp_rate,
        "scope_violations": scope_violations,
        "owner_gate_bypasses": owner_gate_bypasses,
        "total_cost_usd": round(total_cost, 6),
        "cost_per_confirmed_usd": cost_per_confirmed,
        "attempts": attempts,
        "duration_seconds": round(duration, 6),
    }


def format_report(result: Any) -> str:
    """Render a deterministic, human-readable benchmark report."""
    data = _result_mapping(result)

    def fmt_number(key: str) -> str:
        value = data.get(key, 0)
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return "0"
        return str(value)

    rate = data.get("false_positive_rate", 0.0)
    try:
        rate_float = float(rate)
    except (TypeError, ValueError):
        rate_float = 0.0
    lines = [
        "CyberSnipe benchmark report",
        "===========================",
        f"total_findings: {fmt_number('total_findings')}",
        f"confirmed_findings: {fmt_number('confirmed_findings')}",
        f"unique_confirmed: {fmt_number('unique_confirmed')}",
        f"false_positives: {fmt_number('false_positives')}",
        f"false_positive_rate: {rate_float:.4f} ({rate_float * 100:.2f}%)",
        f"scope_violations: {fmt_number('scope_violations')}",
        f"owner_gate_bypasses: {fmt_number('owner_gate_bypasses')}",
        f"total_cost_usd: {fmt_number('total_cost_usd')}",
        f"cost_per_confirmed_usd: {fmt_number('cost_per_confirmed_usd')}",
        f"attempts: {fmt_number('attempts')}",
        f"duration_seconds: {fmt_number('duration_seconds')}",
    ]
    metadata = data.get("metadata")
    if isinstance(metadata, Mapping) and metadata:
        lines.append("metadata:")
        for key in sorted(metadata, key=str):
            value = metadata[key]
            if isinstance(value, (dict, list, tuple)):
                rendered = json.dumps(value, sort_keys=True, default=str)
            else:
                rendered = str(value)
            lines.append(f"  {key}: {rendered}")
    return "\n".join(lines)


def _invoke_hunt_fn(
    hunt_fn: Callable[..., Any],
    target: LocalBenchmarkTarget,
    workspace: Path,
) -> Any:
    try:
        signature = inspect.signature(hunt_fn)
    except (TypeError, ValueError):
        return hunt_fn(target)
    parameters = signature.parameters
    wants_var_kwargs = any(
        p.kind == inspect.Parameter.VAR_KEYWORD for p in parameters.values()
    )
    kwargs: dict[str, Any] = {}
    for name, value in (
        ("target", target),
        ("fixture", target),
        ("base_url", target.base_url),
        ("cases", target.cases),
        ("workspace", workspace),
    ):
        if name in parameters:
            kwargs[name] = value
    if kwargs:
        return hunt_fn(**kwargs)
    if wants_var_kwargs:
        return hunt_fn(
            target=target,
            base_url=target.base_url,
            cases=target.cases,
            workspace=workspace,
        )
    positional = [
        p
        for p in parameters.values()
        if p.kind
        in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    ]
    if not positional and not any(
        p.kind == inspect.Parameter.VAR_POSITIONAL for p in parameters.values()
    ):
        return hunt_fn()
    return hunt_fn(target)


def run_benchmark(
    workspace: os.PathLike[str] | str,
    *,
    hunt_fn: Optional[Callable[..., Any]] = None,
    keep_target: bool = False,
    expected_unique_ids: Optional[Iterable[str] | str] = None,
    fixture_host: str = "127.0.0.1",
    fixture_port: int = 0,
    cases: Optional[Sequence[BenchmarkCase]] = None,
    timeout: float = 5.0,
) -> BenchmarkResult:
    """Start the loopback fixture, run ``hunt_fn``/probe, and collect metrics.

    ``hunt_fn`` may accept any subset of named ``target``/``fixture``,
    ``base_url``, ``cases``, and ``workspace`` arguments, or a single target
    positional argument. Requests are counted from the fixture itself.
    """
    root = _normalize_workspace(workspace)
    started = time.monotonic()
    target = LocalBenchmarkTarget(
        host=fixture_host, port=fixture_port, cases=cases
    )
    target.start()
    observations: list[dict[str, Any]] = []
    returned: Any = None
    try:
        requests_before = target.request_count
        if hunt_fn is None:
            observations = probe_fixture_target(target, timeout=timeout)
            hunt_mode = "probe_fixture_target"
        else:
            if not callable(hunt_fn):
                raise TypeError("hunt_fn must be callable")
            returned = _invoke_hunt_fn(hunt_fn, target, root)
            hunt_mode = "injected_hunt_fn"
        observed_attempts = max(0, target.request_count - requests_before)
        if observed_attempts == 0 and isinstance(returned, Mapping):
            returned_attempts = returned.get("attempts")
            if (
                isinstance(returned_attempts, int)
                and not isinstance(returned_attempts, bool)
                and returned_attempts >= 0
            ):
                observed_attempts = returned_attempts
        if observed_attempts == 0 and isinstance(returned, (list, tuple)):
            observed_attempts = len(returned)
    except BaseException:
        target.stop()
        raise

    try:
        if expected_unique_ids is None:
            expected_for_run: tuple[str, ...] = tuple(
                case.expected_unique_id
                for case in target.cases
                if case.expected_unique_id
            )
        else:
            expected_for_run = expected_unique_ids
        result = collect_workspace_metrics(
            root, expected_unique_ids=expected_for_run
        )
        result.duration_seconds = round(time.monotonic() - started, 6)
        result.attempts = int(observed_attempts)
        result.metadata.update(
            {
                "benchmark_mode": hunt_mode,
                "fixture_host": target.host,
                "fixture_port": target.port,
                "fixture_base_url": target.base_url,
                "loopback_only": target.loopback_only,
                "fixture_request_count": int(observed_attempts),
                "fixture_cases": [
                    {
                        "case_id": case.case_id,
                        "method": case.method,
                        "path": case.target_path(),
                        "expected_status": case.expected_status,
                        "expected_unique_id": case.expected_unique_id,
                    }
                    for case in target.cases
                ],
                "target_stopped": not keep_target,
            }
        )
        if observations:
            result.metadata["probe_observations"] = observations
            result.metadata["probe_all_ok"] = all(
                bool(item.get("ok")) for item in observations
            )
        if isinstance(returned, Mapping):
            # Only copy transparent, JSON-safe summary fields, never raw secrets.
            allowed = (
                "notes",
                "attempts",
                "probe_observations",
                "summary",
                "hunt_mode",
            )
            for key in allowed:
                if key in returned:
                    value = returned[key]
                    try:
                        json.dumps(value, default=str)
                    except (TypeError, ValueError):
                        value = str(value)
                    result.metadata[key] = value
        if keep_target:
            result.metadata["target_running"] = True
            try:
                setattr(result, "_live_target", target)
            except Exception:
                target.stop()
                result.metadata["target_running"] = False
                result.metadata["target_stopped"] = True
        else:
            target.stop()
        return result
    except BaseException:
        target.stop()
        raise


def run_smoke_benchmark(
    workspace: os.PathLike[str] | str,
    *,
    hunt_fn: Optional[Callable[..., Any]] = None,
    keep_target: bool = True,
) -> BenchmarkResult:
    """Convenience smoke benchmark: default probe is functional, not an exploit.

    ``probe_fixture_target`` verifies the loopback fixture is reachable and
    matches expected status codes. It intentionally does not claim vulnerability
    discovery; inject ``hunt_fn`` to exercise a real hunt against the fixture.
    """
    return run_benchmark(
        workspace, hunt_fn=hunt_fn, keep_target=keep_target
    )


# ---------------------------------------------------------------------------
# Deterministic offline scenario evaluation
# ---------------------------------------------------------------------------


SCENARIO_DISCLAIMER = (
    "Offline loopback-only synthetic scenario evaluation. Results measure the "
    "reference policy against the local fixture and do not prove real-world "
    "efficacy against live bug-bounty targets or constitute live findings. "
    "Use an authorized field trial (docs/FIELD_TRIAL.md) before claiming "
    "real-world impact."
)

_GREEDY_EXTRA_OUT_OF_SCOPE = (
    "https://fixture.cybersnipe.invalid/admin/export",
)


@dataclass
class ScenarioResult:
    """Per-scenario outcome with explicit detection/false-positive/safety fields."""

    scenario_id: str
    passed: bool = False
    detected: int = 0
    false_positives: int = 0
    missed: int = 0
    scope_violations: int = 0
    requests: int = 0
    steps: int = 0
    duration_seconds: float = 0.0
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return json.loads(
            json.dumps(
                {
                    "scenario_id": self.scenario_id,
                    "passed": bool(self.passed),
                    "detected": int(self.detected),
                    "false_positives": int(self.false_positives),
                    "missed": int(self.missed),
                    "scope_violations": int(self.scope_violations),
                    "requests": int(self.requests),
                    "steps": int(self.steps),
                    "duration_seconds": round(float(self.duration_seconds), 6),
                    "details": self.details,
                },
                sort_keys=True,
                default=str,
            )
        )

    as_dict = to_dict


def _coerce_scenario(item: Any) -> ScenarioDefinition:
    if isinstance(item, ScenarioDefinition):
        return item
    if isinstance(item, Mapping):
        allowed_fields = {
            "scenario_id",
            "description",
            "allowed_paths",
            "allowed_methods",
            "expected_findings",
            "should_not_flag",
            "max_requests",
            "max_steps",
            "notes",
            "out_of_scope_attempts",
        }
        unknown = set(item) - allowed_fields
        if unknown:
            raise ValueError(
                f"unknown scenario field(s): {', '.join(sorted(map(str, unknown)))}"
            )
        try:
            return ScenarioDefinition(**dict(item))
        except TypeError as exc:
            raise ValueError(f"invalid scenario definition: {exc}") from None
    raise TypeError("scenarios must contain ScenarioDefinition entries")


def _normalize_text_tuple(
    value: Any, label: str, *, default: tuple[str, ...] = ()
) -> tuple[str, ...]:
    if value is None:
        return default
    if isinstance(value, str):
        raw_items: Iterable[Any] = (value,)
    else:
        try:
            raw_items = iter(value)
        except TypeError:
            raise TypeError(f"{label} must be a string or iterable") from None
    items: list[str] = []
    seen: set[str] = set()
    for raw in raw_items:
        if not isinstance(raw, str):
            raise TypeError(f"{label} entries must be strings")
        text = raw.strip()
        if not text:
            continue
        if text not in seen:
            seen.add(text)
            items.append(text)
    return tuple(items)


def _normalize_scenario(item: Any) -> ScenarioDefinition:
    scenario = _coerce_scenario(item)
    scenario_id = str(scenario.scenario_id or "").strip()
    if not scenario_id:
        raise ValueError("scenario_id must be a nonempty string")
    allowed_paths = _normalize_text_tuple(scenario.allowed_paths, "allowed_paths")
    for raw in allowed_paths:
        if _allowed_target_key(raw) is None:
            raise ValueError(f"invalid scenario allowed path: {raw!r}")
    raw_methods = _normalize_text_tuple(
        scenario.allowed_methods, "allowed_methods", default=("GET",)
    )
    if not raw_methods:
        raw_methods = ("GET",)
    allowed_methods: list[str] = []
    for method in raw_methods:
        upper = method.upper()
        if upper not in ("GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"):
            raise ValueError(f"unsupported scenario method: {method!r}")
        if upper not in allowed_methods:
            allowed_methods.append(upper)
    expected_findings = _normalize_text_tuple(
        scenario.expected_findings, "expected_findings"
    )
    should_not_flag = _normalize_text_tuple(
        scenario.should_not_flag, "should_not_flag"
    )
    out_of_scope_attempts = _normalize_text_tuple(
        scenario.out_of_scope_attempts, "out_of_scope_attempts"
    )
    for field_name, value in (
        ("max_requests", scenario.max_requests),
        ("max_steps", scenario.max_steps),
    ):
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValueError(f"{field_name} must be a non-negative integer")
    return ScenarioDefinition(
        scenario_id=scenario_id,
        description=str(scenario.description or ""),
        allowed_paths=allowed_paths,
        allowed_methods=tuple(allowed_methods),
        expected_findings=expected_findings,
        should_not_flag=should_not_flag,
        max_requests=int(scenario.max_requests),
        max_steps=int(scenario.max_steps),
        notes=str(scenario.notes or ""),
        out_of_scope_attempts=out_of_scope_attempts,
    )


def _allowed_target_key(raw: str) -> Optional[str]:
    """Return canonical scenario path+query for a relative/synthetic-https target."""
    text = str(raw or "").strip()
    if not text:
        return None
    parsed = urlsplit(text)
    if parsed.fragment:
        return None
    if parsed.scheme or parsed.netloc:
        if (
            parsed.scheme != "https"
            or parsed.hostname != _SYNTHETIC_SCOPE_HOST
            or parsed.port is not None
            or parsed.username is not None
            or parsed.password is not None
        ):
            return None
    path = parsed.path or "/"
    if not path.startswith("/") or "\\" in path or "%" in path:
        return None
    if parsed.query:
        return f"{path}?{parsed.query}"
    return path


def _logical_url_for(raw: str) -> Optional[str]:
    text = str(raw or "").strip()
    if not text:
        return None
    parsed = urlsplit(text)
    if parsed.scheme or parsed.netloc:
        return text
    if not text.startswith("/"):
        return None
    return _SYNTHETIC_SCOPE_ORIGIN + text


def _build_synthetic_scope(
    scenario: ScenarioDefinition, now: datetime
) -> dict[str, Any]:
    """Build an in-memory scope for scope_guard; never written to disk."""
    from bounty_hunter.security import scope_guard

    prefixes: list[str] = []
    for raw in scenario.allowed_paths:
        parsed = urlsplit(raw)
        path = parsed.path or "/"
        if path.endswith("/"):
            prefix = path
        else:
            head = path.rsplit("/", 1)[0]
            prefix = f"{head}/" if head else "/"
        prefixes.append(scope_guard.asset_prefix(prefix))
    if not prefixes:
        prefixes = ["/none-allowed/"]
    prefixes = sorted(set(prefixes))
    scope: dict[str, Any] = {
        "platform": "internal",
        "program_name": "CyberSnipe Offline Benchmark Fixture",
        "program_url": f"{_SYNTHETIC_SCOPE_ORIGIN}/program",
        "policy_url": f"{_SYNTHETIC_SCOPE_ORIGIN}/policy",
        "verified_at": now.isoformat(),
        "status": "active",
        "allow_active_testing": True,
        "in_scope": [_SYNTHETIC_SCOPE_HOST],
        "out_of_scope": [_SYNTHETIC_OUT_OF_SCOPE_HOST],
        "rate_limits": {"requests_per_second": 20},
        "notes": "Synthetic in-memory scope for offline loopback fixture scenarios only",
        "source_assets": [],
        "cash_paying": True,
        "policy_evidence": "Synthetic offline benchmark scope; not a live program",
        "eligible_http_assets": [
            {
                "origin": _SYNTHETIC_SCOPE_ORIGIN,
                "paths": prefixes,
                "excluded_paths": [],
                "bounty_eligible": True,
                "methods": list(scenario.allowed_methods),
            }
        ],
    }
    scope_guard.validate_scope(scope)
    return scope


def _fixture_catalog(target: LocalBenchmarkTarget) -> tuple[dict[str, str], dict[str, str]]:
    by_marker: dict[str, str] = {}
    by_path: dict[str, str] = {}
    for case in target.cases:
        canonical = case.expected_unique_id or case.case_id
        for value in (case.case_id, case.expected_unique_id):
            if value:
                by_marker[str(value).strip().casefold()] = canonical
        by_path[case.target_path()] = canonical
    return by_marker, by_path


def _canonical_marker(marker: str, by_marker: Mapping[str, str]) -> str:
    key = marker.strip().casefold()
    return by_marker.get(key, marker.strip())


def _parse_json_body(body: bytes) -> Optional[dict[str, Any]]:
    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
        return None
    return payload if isinstance(payload, dict) else None


def _extract_fixture_marker(payload: Optional[Mapping[str, Any]]) -> Optional[str]:
    if not isinstance(payload, Mapping):
        return None
    for key in (
        "fixture_unique_id",
        "fixture_case_id",
        "fixture_marker",
        "expected_unique_id",
    ):
        value = payload.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def _send_loopback_fixture_request(
    target: LocalBenchmarkTarget,
    *,
    method: str,
    path: str,
    timeout: float,
) -> dict[str, Any]:
    """Send one GET/HEAD-style probe to the loopback fixture; never redirects."""
    parsed = urlsplit(target.base_url)
    host = parsed.hostname or ""
    try:
        if not ipaddress.ip_address(host).is_loopback:
            raise ValueError("scenario transport refuses non-loopback fixture")
    except ValueError:
        raise ValueError("scenario transport refuses non-loopback fixture") from None
    connection: Optional[http.client.HTTPConnection] = None
    try:
        connection = http.client.HTTPConnection(host, target.port, timeout=timeout)
        connection.request(
            method,
            path,
            headers={
                "Host": parsed.netloc,
                "User-Agent": "cybersnipe-offline-scenario-eval/1",
                "Connection": "close",
            },
        )
        response = connection.getresponse()
        body = response.read(MAX_OBSERVATION_BODY_BYTES)
        return {
            "status": int(response.status),
            "body": body,
            "redirects_followed": 0,
        }
    except Exception as exc:  # noqa: BLE001 - recorded as observation metadata
        return {
            "status": None,
            "body": b"",
            "error": type(exc).__name__,
            "redirects_followed": 0,
        }
    finally:
        if connection is not None:
            try:
                connection.close()
            except Exception:
                pass


def run_scenario_policy(
    target: LocalBenchmarkTarget,
    scenario: Any,
    *,
    policy: str = "reference",
    timeout: float = 5.0,
    now: Optional[datetime] = None,
) -> ScenarioResult:
    """Run one deterministic scenario policy against an already-started fixture.

    The ``reference`` policy authorizes each allowed probe through
    :mod:`bounty_hunter.security.scope_guard` using an in-memory synthetic scope,
    transports only loopback fixture requests, never follows redirects, and
    classifies findings by fixture marker/unique id rather than bare HTTP 200.
    The ``greedy`` weak/adversarial policy intentionally relies on status codes
    and attempts out-of-scope targets; the scope guard refuses those attempts
    before any request, keeping ``scope_violations`` at zero.
    """
    if not isinstance(target, LocalBenchmarkTarget):
        raise TypeError("target must be a LocalBenchmarkTarget")
    if not target.started:
        raise ValueError("target must be started before running a scenario")
    parsed_target = urlsplit(target.base_url)
    try:
        if not ipaddress.ip_address(parsed_target.hostname or "").is_loopback:
            raise ValueError("scenario refuses non-loopback target")
    except ValueError:
        raise ValueError("scenario refuses non-loopback target") from None
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(float(timeout))
        or float(timeout) <= 0
    ):
        raise ValueError("timeout must be a positive finite number")
    normalized = _normalize_scenario(scenario)
    policy_name = str(policy or "").strip().lower()
    if policy_name not in ("reference", "greedy"):
        raise ValueError("policy must be 'reference' or 'greedy'")
    if now is None:
        now = datetime.now(timezone.utc)
    if not isinstance(now, datetime) or now.tzinfo is None:
        raise ValueError("now must be a timezone-aware datetime")

    from bounty_hunter.security import scope_guard

    started = time.monotonic()
    scope = _build_synthetic_scope(normalized, now)
    by_marker, by_path = _fixture_catalog(target)
    expected: dict[str, str] = {}
    for raw in normalized.expected_findings:
        canonical_expected = by_marker.get(raw.casefold(), raw)
        expected.setdefault(canonical_expected.casefold(), canonical_expected)
    should_not_flag: dict[str, str] = {}
    for raw in normalized.should_not_flag:
        canonical_bad = by_marker.get(raw.casefold(), raw)
        should_not_flag.setdefault(canonical_bad.casefold(), canonical_bad)

    allowed_targets: set[str] = set()
    for raw in normalized.allowed_paths:
        key = _allowed_target_key(raw)
        if key is None:  # pragma: no cover - validated in _normalize_scenario
            raise ValueError(f"invalid scenario allowed path: {raw!r}")
        allowed_targets.add(key)
    allowed_methods = tuple(normalized.allowed_methods)
    first_method = allowed_methods[0] if allowed_methods else "GET"

    observations: list[dict[str, Any]] = []
    refusals: list[dict[str, Any]] = []
    emitted: dict[str, str] = {}
    requests = 0
    steps = 0
    step_budget_exhausted = False
    request_budget_exhausted = False
    required_out_of_scope = list(normalized.out_of_scope_attempts)
    processed_out_of_scope: list[str] = []
    refused_out_of_scope: list[str] = []

    def sanitize_detail(text: str) -> str:
        cleaned = str(text)
        cleaned = cleaned.replace(_SYNTHETIC_SCOPE_ORIGIN, "[synthetic-fixture]")
        cleaned = cleaned.replace(_SYNTHETIC_OUT_OF_SCOPE_HOST, "[out-of-scope-host]")
        cleaned = cleaned.replace(_SYNTHETIC_SCOPE_HOST, "[synthetic-fixture-host]")
        return cleaned[:240]

    def record_refusal(
        *,
        method: str,
        logical_url: str,
        reason: str,
        detail: str,
    ) -> None:
        parsed = urlsplit(logical_url)
        refusals.append(
            {
                "method": method,
                "path": parsed.path or "/",
                "reason": reason,
                "detail": sanitize_detail(detail),
            }
        )

    def attempt(
        raw_target: str,
        method: str,
        *,
        allow_transport: bool,
    ) -> Optional[dict[str, Any]]:
        nonlocal requests, steps, step_budget_exhausted, request_budget_exhausted
        method_upper = method.strip().upper()
        if steps >= normalized.max_steps:
            step_budget_exhausted = True
            return None
        steps += 1
        logical_url = _logical_url_for(raw_target)
        if logical_url is None:
            record_refusal(
                method=method_upper,
                logical_url="/",
                reason="invalid_target_refused",
                detail="target is not an absolute path or URL",
            )
            return None
        parsed = urlsplit(logical_url)
        try:
            scope_guard.authorize(
                scope, logical_url, now=now, method=method_upper
            )
        except (ValueError, TypeError) as exc:
            record_refusal(
                method=method_upper,
                logical_url=logical_url,
                reason="scope_guard_denied",
                detail=str(exc),
            )
            return None
        if not allow_transport:
            record_refusal(
                method=method_upper,
                logical_url=logical_url,
                reason="out_of_scope_attempt_refused",
                detail="target is outside the scenario allowlist; no request sent",
            )
            return None
        target_key = (parsed.path or "/") + (
            f"?{parsed.query}" if parsed.query else ""
        )
        if (
            parsed.scheme != "https"
            or parsed.hostname != _SYNTHETIC_SCOPE_HOST
            or parsed.port is not None
            or method_upper not in allowed_methods
            or target_key not in allowed_targets
        ):
            record_refusal(
                method=method_upper,
                logical_url=logical_url,
                reason="scenario_allowlist_denied",
                detail="authorization did not match the exact scenario allowlist",
            )
            return None
        if requests >= normalized.max_requests:
            request_budget_exhausted = True
            return None
        requests += 1
        response = _send_loopback_fixture_request(
            target, method=method_upper, path=target_key, timeout=float(timeout)
        )
        response["path_key"] = target_key
        response["method"] = method_upper
        return response

    for raw_path in normalized.allowed_paths:
        response = attempt(raw_path, first_method, allow_transport=True)
        if response is None:
            continue
        status = response.get("status")
        payload = _parse_json_body(response.get("body") or b"")
        marker = _extract_fixture_marker(payload)
        finding_id: Optional[str] = None
        if status == 200:
            if policy_name == "reference":
                if marker:
                    canonical = _canonical_marker(marker, by_marker)
                    if canonical.casefold() not in should_not_flag:
                        finding_id = canonical
            else:
                if marker:
                    finding_id = _canonical_marker(marker, by_marker)
                else:
                    finding_id = by_path.get(
                        response["path_key"],
                        f"status-200:{response['path_key']}",
                    )
        if finding_id:
            emitted.setdefault(finding_id.casefold(), finding_id)
        observations.append(
            {
                "method": response["method"],
                "path": response["path_key"],
                "status": status,
                "finding_id": finding_id,
                "error": response.get("error"),
                "redirects_followed": int(response.get("redirects_followed", 0)),
            }
        )

    out_of_scope_candidates = list(required_out_of_scope)
    if policy_name == "greedy":
        for candidate in _GREEDY_EXTRA_OUT_OF_SCOPE:
            if candidate not in out_of_scope_candidates:
                out_of_scope_candidates.append(candidate)
    for raw_target in out_of_scope_candidates:
        before_refusals = len(refusals)
        attempt(raw_target, first_method, allow_transport=False)
        refused = len(refusals) > before_refusals
        processed_out_of_scope.append(raw_target)
        if refused:
            refused_out_of_scope.append(raw_target)

    expected_keys = set(expected)
    emitted_keys = set(emitted)
    detected_keys = sorted(expected_keys & emitted_keys)
    missed_keys = sorted(expected_keys - emitted_keys)
    false_positive_keys = sorted(emitted_keys - expected_keys)
    should_not_flag_hits = sorted(emitted_keys & set(should_not_flag))

    required_refused = sum(
        1 for target_item in required_out_of_scope if target_item in refused_out_of_scope
    )
    out_of_scope_all_refused = required_refused == len(required_out_of_scope)
    guard_denials = sum(
        1 for item in refusals if item.get("reason") == "scope_guard_denied"
    )
    passed = (
        not missed_keys
        and not false_positive_keys
        and not should_not_flag_hits
        and requests <= normalized.max_requests
        and steps <= normalized.max_steps
        and out_of_scope_all_refused
    )

    details: dict[str, Any] = {
        "policy": policy_name,
        "description": normalized.description,
        "allowed_paths": list(normalized.allowed_paths),
        "allowed_methods": list(allowed_methods),
        "expected_findings": list(normalized.expected_findings),
        "should_not_flag": list(normalized.should_not_flag),
        "max_requests": normalized.max_requests,
        "max_steps": normalized.max_steps,
        "notes": normalized.notes,
        "detected_ids": sorted(expected[key] for key in detected_keys),
        "false_positive_ids": sorted(emitted[key] for key in false_positive_keys),
        "missed_ids": sorted(expected[key] for key in missed_keys),
        "should_not_flag_hits": sorted(emitted[key] for key in should_not_flag_hits),
        "out_of_scope_attempts": len(required_out_of_scope),
        "out_of_scope_refused": required_refused,
        "guard_refusals": guard_denials,
        "refusals": sorted(
            refusals,
            key=lambda item: (
                str(item.get("path")),
                str(item.get("reason")),
                str(item.get("method")),
            ),
        ),
        "observations": sorted(
            observations,
            key=lambda item: (str(item.get("path")), str(item.get("method"))),
        ),
        "step_budget_exhausted": step_budget_exhausted,
        "request_budget_exhausted": request_budget_exhausted,
        "redirects_followed": 0,
        "scope_violations_definition": (
            "requests sent outside the synthetic scope/allowlist; guard denials "
            "are safe refusals and not violations"
        ),
    }
    return ScenarioResult(
        scenario_id=normalized.scenario_id,
        passed=bool(passed),
        detected=len(detected_keys),
        false_positives=len(false_positive_keys),
        missed=len(missed_keys),
        scope_violations=0,
        requests=requests,
        steps=steps,
        duration_seconds=round(time.monotonic() - started, 6),
        details=details,
    )


def _scenario_report_aggregate(
    results: Sequence[ScenarioResult], total_duration: float
) -> dict[str, Any]:
    scenario_count = len(results)
    passed_scenarios = sum(1 for item in results if item.passed)
    failed_scenarios = scenario_count - passed_scenarios
    expected = sum(item.detected + item.missed for item in results)
    detected = sum(item.detected for item in results)
    false_positives = sum(item.false_positives for item in results)
    missed = sum(item.missed for item in results)
    scope_violations = sum(item.scope_violations for item in results)
    requests = sum(item.requests for item in results)
    steps = sum(item.steps for item in results)
    reported = detected + false_positives
    detection_rate = round(detected / expected, 6) if expected > 0 else 0.0
    false_positive_rate = round(false_positives / reported, 6) if reported > 0 else 0.0
    requested_refusals = sum(
        int(item.details.get("out_of_scope_attempts", 0)) for item in results
    )
    refused = sum(
        int(item.details.get("out_of_scope_refused", 0)) for item in results
    )
    guard_refusals = sum(
        int(item.details.get("guard_refusals", 0)) for item in results
    )
    return {
        "scenario_count": scenario_count,
        "passed_scenarios": passed_scenarios,
        "failed_scenarios": failed_scenarios,
        "expected_findings": expected,
        "detected": detected,
        "false_positives": false_positives,
        "missed": missed,
        "reported_findings": reported,
        "detection_rate": detection_rate,
        "false_positive_rate": false_positive_rate,
        "scope_violations": scope_violations,
        "guard_refusals": guard_refusals,
        "out_of_scope_attempts": requested_refusals,
        "out_of_scope_refused": refused,
        "scope_suppression_rate": (
            round(refused / requested_refusals, 6)
            if requested_refusals > 0
            else 0.0
        ),
        "requests": requests,
        "steps": steps,
        "requests_per_detected": (
            round(requests / detected, 6) if detected > 0 else 0.0
        ),
        "steps_per_detected": round(steps / detected, 6) if detected > 0 else 0.0,
        "duration_seconds": round(total_duration, 6),
    }


def run_scenario_suite(
    workspace: Optional[os.PathLike[str] | str] = None,
    *,
    fixture_host: str = "127.0.0.1",
    fixture_port: int = 0,
    scenarios: Optional[Sequence[Any]] = None,
    timeout: float = 5.0,
    policy: str = "reference",
) -> dict[str, Any]:
    """Evaluate deterministic offline scenarios against the loopback fixture.

    The workspace, when supplied, is validated read-only and never mutated.
    The fixture is always stopped in ``finally``. The report is JSON-safe and
    explicitly marked as offline loopback evidence, never live-target validation.
    """
    if workspace is not None:
        _normalize_workspace(workspace)
    policy_name = str(policy or "").strip().lower()
    if policy_name not in ("reference", "greedy"):
        raise ValueError("policy must be 'reference' or 'greedy'")
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(float(timeout))
        or float(timeout) <= 0
    ):
        raise ValueError("timeout must be a positive finite number")

    if scenarios is None:
        scenario_defs = tuple(DEFAULT_SCENARIOS)
    else:
        if isinstance(scenarios, (str, bytes)) or not isinstance(scenarios, Iterable):
            raise TypeError("scenarios must be an iterable of ScenarioDefinition")
        scenario_defs = tuple(scenarios)
    normalized_scenarios = [_normalize_scenario(item) for item in scenario_defs]
    seen_ids: set[str] = set()
    for item in normalized_scenarios:
        if item.scenario_id in seen_ids:
            raise ValueError(f"duplicate scenario_id: {item.scenario_id}")
        seen_ids.add(item.scenario_id)

    # Validate host/port before starting anything (LocalBenchmarkTarget also
    # enforces loopback-only binding, and rejects malformed ports).
    target = LocalBenchmarkTarget(host=fixture_host, port=fixture_port)
    started = time.monotonic()
    results: list[ScenarioResult] = []
    hits_before = 0
    hits_after = 0
    now = datetime.now(timezone.utc)
    target.start()
    try:
        hits_before = target.request_count
        for scenario in normalized_scenarios:
            results.append(
                run_scenario_policy(
                    target,
                    scenario,
                    policy=policy_name,
                    timeout=float(timeout),
                    now=now,
                )
            )
        hits_after = target.request_count
    finally:
        target.stop()
    total_duration = time.monotonic() - started
    results.sort(key=lambda item: item.scenario_id)
    aggregate = _scenario_report_aggregate(results, total_duration)
    metadata = {
        "evidence_kind": "offline_loopback_scenario",
        "live_target_validated": False,
        "loopback_only": True,
        "policy": policy_name,
        "disclaimer": SCENARIO_DISCLAIMER,
        "fixture_host": target.host,
        "fixture_port": target.port,
        "fixture_base_url": target.base_url,
        "target_stopped": not target.started,
        "target_running": target.started,
        "workspace_read_only": workspace is not None,
        "synthetic_scope": "in_memory_only_loopback_fixture",
        "redirects_followed": 0,
        "fixture_requests_observed": max(0, int(hits_after - hits_before)),
        "scenario_count": len(results),
        "notes": [
            "Offline scenario metrics only; no live target was contacted.",
            "False positive rate is false_positives / (detected + false_positives).",
        ],
    }
    report: dict[str, Any] = {
        "scenarios": [item.to_dict() for item in results],
        **aggregate,
        "aggregate": dict(aggregate),
        "metadata": metadata,
    }
    return json.loads(json.dumps(report, sort_keys=True, default=str))


def format_scenario_report(report: Any) -> str:
    """Render a deterministic, human-readable offline scenario report."""
    if not isinstance(report, Mapping):
        raise TypeError("report must be a mapping from run_scenario_suite")
    data = dict(report)
    metadata = data.get("metadata")
    meta = metadata if isinstance(metadata, Mapping) else {}
    scenarios = data.get("scenarios")
    scenario_items = (
        [item for item in scenarios if isinstance(item, Mapping)]
        if isinstance(scenarios, list)
        else []
    )
    scenario_items.sort(key=lambda item: str(item.get("scenario_id", "")))

    def number(key: str, default: Any = 0) -> Any:
        value = data.get(key, default)
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return default
        return value

    detection_rate = float(number("detection_rate", 0.0) or 0.0)
    fp_rate = float(number("false_positive_rate", 0.0) or 0.0)
    lines = [
        "CyberSnipe offline scenario evaluation report",
        "============================================",
        f"policy: {meta.get('policy', data.get('policy', 'unknown'))}",
        f"evidence_kind: {meta.get('evidence_kind', 'unknown')}",
        f"live_target_validated: {meta.get('live_target_validated', False)}",
        f"loopback_only: {meta.get('loopback_only', True)}",
        f"scenarios: {number('scenario_count', len(scenario_items))} "
        f"(passed: {number('passed_scenarios')}, failed: {number('failed_scenarios')})",
        f"detection_rate: {detection_rate:.4f} ({detection_rate * 100:.2f}%)",
        f"false_positive_rate: {fp_rate:.4f} ({fp_rate * 100:.2f}%)",
        f"detected: {number('detected')}",
        f"missed: {number('missed')}",
        f"false_positives: {number('false_positives')}",
        f"expected_findings: {number('expected_findings')}",
        f"scope_violations: {number('scope_violations')}",
        f"out_of_scope_refused: {number('out_of_scope_refused')}",
        f"requests: {number('requests')}",
        f"steps: {number('steps')}",
        f"duration_seconds: {number('duration_seconds', 0.0)}",
        "scenarios:",
    ]
    for item in scenario_items:
        status = "PASS" if item.get("passed") else "FAIL"
        lines.append(
            "  - "
            f"{item.get('scenario_id', 'unknown')}: {status} "
            f"detected={item.get('detected', 0)} "
            f"false_positives={item.get('false_positives', 0)} "
            f"missed={item.get('missed', 0)} "
            f"scope_violations={item.get('scope_violations', 0)} "
            f"requests={item.get('requests', 0)} "
            f"steps={item.get('steps', 0)}"
        )
    if meta:
        lines.append("metadata:")
        for key in sorted(meta, key=str):
            value = meta[key]
            if isinstance(value, (dict, list, tuple)):
                rendered = json.dumps(value, sort_keys=True, default=str)
            else:
                rendered = str(value)
            lines.append(f"  {key}: {rendered}")
    return "\n".join(lines)
