"""Pure-stdlib JSON-RPC 2.0 Scoped MCP Server (stdio + optional loopback HTTP).

Traps any external agent harness (OpenCode, ACP/T3 Code, Hermes, GenericCLI) inside
the fail-closed ExecutionSandbox + scope_guard + Watchdog + BudgetScaler boundary.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Mapping, Optional, TextIO

from bounty_hunter.core.budget_scaler import BudgetError, BudgetScaler, BudgetState
from bounty_hunter.core.checklist import HypothesisChecklist
from bounty_hunter.core.models import BudgetTier, Hypothesis, WatchdogAction
from bounty_hunter.core.watchdog import Watchdog
from bounty_hunter.harnesses.base import sanitize_http_headers
from bounty_hunter.sandboxes.base import ExecutionSandbox
from bounty_hunter.sandboxes.bwrap import PROXY_SOCKET_ENV, SANDBOX_HELPERS, SandboxPolicyError
from bounty_hunter.security import contracts, fix_guard, scope_guard

PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "bounty-hunter-scoped-mcp"
SERVER_VERSION = "0.4.2"

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})

TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "name": "sandbox_exec",
        "description": "Execute a shell command strictly inside the isolated ExecutionSandbox.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "command": {"type": "string", "minLength": 1},
                "cwd": {"type": "string"},
                "timeout": {"type": "integer", "minimum": 1, "maximum": 600},
            },
            "required": ["command"],
            "additionalProperties": False,
        },
    },
    {
        "name": "scope_fetch",
        "description": "Fetch an HTTPS URL through scope_guard and the sandboxed scope_proxy socket.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "minLength": 8},
                "method": {"type": "string", "enum": ["GET", "HEAD", "POST", "OPTIONS"]},
                "headers": {"type": "object"},
            },
            "required": ["url"],
            "additionalProperties": False,
        },
    },
    {
        "name": "checklist_update",
        "description": "Update hypothesis state in checklist.json / ledger.md and optionally request earned BudgetTier unlock.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "hypothesis_id": {"type": "string", "minLength": 1},
                "status": {
                    "type": "string",
                    "enum": ["untested", "testing", "confirmed", "falsified", "blocked", "won_t_pursue"],
                },
                "statement": {"type": "string"},
                "approach": {"type": "string"},
                "sink": {"type": "string"},
                "entry_point": {"type": "string"},
                "evidence_refs": {"type": "array", "items": {"type": "string"}},
                "summary": {"type": "string"},
                "unlock_tier": {"type": "string", "enum": ["tier_1", "tier_2", "tier_3"]},
                "reachable_sink": {"type": "boolean"},
                "has_hypothesis": {"type": "boolean"},
                "poc_confirmed": {"type": "boolean"},
                "reliable_poc": {"type": "boolean"},
                "non_duplicate": {"type": "boolean"},
                "cash_eligible": {"type": "boolean"},
            },
            "required": ["hypothesis_id", "status"],
            "additionalProperties": False,
        },
    },
    {
        "name": "fix_verify",
        "description": "Validate a finding's fix packet (fix.json, fix.patch, fix-test/) with fix_guard.",
        "inputSchema": {
            "type": "object",
            "properties": {"finding_id": {"type": "string", "minLength": 1}},
            "required": ["finding_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "submit_gate_check",
        "description": "Check pipeline readiness only. Does not verify owner approval or submit.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "finding_id": {"type": "string", "minLength": 1},
            },
            "required": ["finding_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "browser_job",
        "description": "Invoke a scoped read-only or active-grant browser inspection job.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "minLength": 8},
                "action": {"type": "string", "enum": ["inspect", "extract_links", "screenshot"]},
            },
            "required": ["url"],
            "additionalProperties": False,
        },
    },
]

_TOOL_NAMES = frozenset(t["name"] for t in TOOL_SCHEMAS)


class MCPServer:
    """Fail-closed JSON-RPC 2.0 MCP server trapping tools inside sandbox & Watchdog."""

    def __init__(
        self,
        *,
        case_dir: Path | str,
        sandbox: Optional[ExecutionSandbox] = None,
        watchdog: Optional[Watchdog] = None,
        budget_scaler: Optional[BudgetScaler] = None,
        task_id: str = "mcp-task",
        branch_id: str = "br-1",
        fetch_handler: Optional[Callable[[str, str, dict[str, str]], tuple[int, str]]] = None,
        browser_handler: Optional[Callable[[str, str], dict[str, Any]]] = None,
    ) -> None:
        self.case_dir = Path(case_dir).resolve()
        self.sandbox = sandbox
        self.watchdog = watchdog or Watchdog()
        self.budget_scaler = budget_scaler or BudgetScaler()
        self.budget_state: BudgetState = self.budget_scaler.initial_budget()
        self.task_id = task_id
        self.branch_id = branch_id
        self._fetch_handler = fetch_handler
        self._browser_handler = browser_handler
        self._killed_branches: set[str] = set()
        self._warned_calls: dict[tuple[str, str, str], str] = {}
        self._seen_outputs: set[str] = set()
        self._http_server: Optional[ThreadingHTTPServer] = None
        self._http_thread: Optional[threading.Thread] = None

    @staticmethod
    def _jsonrpc_result(req_id: Any, result: Any) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    @staticmethod
    def _jsonrpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}

    @staticmethod
    def _tool_ok(payload: Any) -> dict[str, Any]:
        text = payload if isinstance(payload, str) else json.dumps(payload, indent=2, default=str)
        return {"content": [{"type": "text", "text": text}], "isError": False}

    @staticmethod
    def _tool_err(message: str) -> dict[str, Any]:
        return {"content": [{"type": "text", "text": message}], "isError": True}

    def _load_scope(self) -> dict[str, Any]:
        for fname in ("scope.json", "researcher-scope.json"):
            cand = self.case_dir / fname
            if cand.is_file() and not cand.is_symlink():
                data = json.loads(cand.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    return data
        raise ValueError(f"missing scope.json in {self.case_dir}")

    def _resolve_contained(self, rel_path: str) -> Path:
        if not isinstance(rel_path, str) or not rel_path.strip() or "\x00" in rel_path:
            raise SandboxPolicyError(f"invalid relative path: {rel_path!r}")
        p = Path(rel_path)
        if p.is_absolute() or ".." in p.parts:
            raise SandboxPolicyError(f"path escapes case_dir: {rel_path!r}")
        cursor = self.case_dir
        for part in p.parts:
            if part in ("", "."):
                continue
            cursor = cursor / part
            if cursor.is_symlink():
                raise SandboxPolicyError(f"symlink rejected: {cursor}")
        resolved = (self.case_dir / p).resolve(strict=False)
        resolved.relative_to(self.case_dir)
        return resolved

    def _canonical_key(self, tool: str, args: Mapping[str, Any]) -> tuple[str, str, str]:
        return (self.branch_id, tool, json.dumps(args, sort_keys=True, separators=(",", ":"), default=str))

    def _handle_sandbox_exec(self, args: Mapping[str, Any]) -> dict[str, Any]:
        cmd = args.get("command")
        if not isinstance(cmd, str) or not cmd.strip():
            return self._tool_err("sandbox_exec requires a non-empty string 'command'")
        if self.sandbox is None:
            return self._tool_err("sandbox_exec denied: no ExecutionSandbox attached")
        if self.branch_id in self._killed_branches:
            return self._tool_err("KILL_BRANCH: branch already terminated by Watchdog")

        call_key = self._canonical_key("sandbox_exec", {"command": cmd})
        if call_key in self._warned_calls:
            wd_ev = self.watchdog.record_action(
                self.task_id,
                self.branch_id,
                "sandbox_exec",
                {"command": cmd},
                self._warned_calls[call_key],
                has_progress=False,
            )
            if wd_ev.action == WatchdogAction.KILL_BRANCH:
                self._killed_branches.add(self.branch_id)
                return self._tool_err(f"KILL_BRANCH: {wd_ev.reason}")

        cwd = args.get("cwd")
        timeout = args.get("timeout")
        res = self.sandbox.execute(
            cmd,
            cwd=str(cwd) if isinstance(cwd, str) and cwd else None,
            timeout=int(timeout) if isinstance(timeout, int) else None,
        )
        output = res.output[:16384]
        digest = hashlib.sha256(f"{res.returncode}\x1f{output}".encode("utf-8", "replace")).hexdigest()
        progress = (
            res.returncode == 0
            and not res.timed_out
            and bool(output.strip())
            and digest not in self._seen_outputs
        )
        if output.strip():
            self._seen_outputs.add(digest)
        wd_ev = self.watchdog.record_action(
            self.task_id,
            self.branch_id,
            "sandbox_exec",
            {"command": cmd},
            res.output[:160],
            has_progress=progress,
        )
        if wd_ev.action == WatchdogAction.WARN:
            self._warned_calls[call_key] = res.output[:160]
        elif wd_ev.action == WatchdogAction.KILL_BRANCH:
            self._killed_branches.add(self.branch_id)
            return self._tool_err(f"KILL_BRANCH: {wd_ev.reason}")
        else:
            # Clear warned keys from other commands when a new command executes
            for k in [k for k in self._warned_calls if k != call_key]:
                self._warned_calls.pop(k, None)

        return self._tool_ok(
            {
                "returncode": res.returncode,
                "output": res.output[:16384],
                "timed_out": res.timed_out,
                "watchdog": wd_ev.action.value,
            }
        )

    def _handle_scope_fetch(self, args: Mapping[str, Any]) -> dict[str, Any]:
        url = args.get("url")
        method = str(args.get("method") or "GET").strip().upper()
        if not isinstance(url, str) or not url.startswith("https://"):
            return self._tool_err("scope_fetch requires an https:// URL")
        try:
            clean_headers = sanitize_http_headers(args.get("headers"))
        except ValueError as exc:
            return self._tool_err(f"invalid scope_fetch headers: {exc}")

        try:
            scope = self._load_scope()
            scope_guard.authorize(scope, url, method=method)
        except (ValueError, TypeError) as exc:
            wd_ev = self.watchdog.record_error(
                self.task_id,
                self.branch_id,
                status_code=403,
                message=f"scope refusal: {exc}",
            )
            return self._tool_err(f"scope_fetch denied ({wd_ev.action.value}): {exc}")

        if self._fetch_handler is not None:
            status, body = self._fetch_handler(url, method, clean_headers)
            self.watchdog.record_action(
                self.task_id,
                self.branch_id,
                "scope_fetch",
                {"url": url, "method": method},
                str(status),
                has_progress=True,
            )
            return self._tool_ok({"status": status, "body": body[:16384]})

        if self.sandbox is None:
            return self._tool_err("scope_fetch denied: no ExecutionSandbox attached")

        payload = json.dumps({"url": url, "method": method, "headers": clean_headers})
        py_cmd = (
            f"python3 -c 'import json, sys; "
            f"sys.path.insert(0, {SANDBOX_HELPERS!r}); "
            f"import scope_client; "
            f"req = json.load(sys.stdin); "
            f"st, _, body = scope_client.fetch(req[\"url\"], method=req[\"method\"], headers=req[\"headers\"]); "
            f"print(json.dumps({{\"status\": st, \"body\": body.decode(\"utf-8\", \"replace\")[:16384]}}))'"
        )
        res = self.sandbox.execute(py_cmd, stdin_data=payload)
        if res.returncode != 0:
            self.watchdog.record_error(
                self.task_id,
                self.branch_id,
                status_code=403 if "DENIED" in res.output else None,
                message=res.output[:240],
            )
            return self._tool_err(f"scope_fetch failed (rc={res.returncode}): {res.output[:500]}")
        self.watchdog.record_action(
            self.task_id,
            self.branch_id,
            "scope_fetch",
            {"url": url, "method": method},
            res.output[:160],
            has_progress=True,
        )
        return self._tool_ok(res.output.strip())

    def _handle_checklist_update(self, args: Mapping[str, Any]) -> dict[str, Any]:
        hid = args.get("hypothesis_id")
        status = args.get("status")
        if not isinstance(hid, str) or not hid.strip():
            return self._tool_err("hypothesis_id is required")
        if status not in ("untested", "testing", "confirmed", "falsified", "blocked", "won_t_pursue"):
            return self._tool_err(f"invalid status: {status!r}")

        chk = HypothesisChecklist.from_case_dir(self.case_dir)
        hyp = chk.get_hypothesis(hid)
        refs = [str(r) for r in (args.get("evidence_refs") or ()) if str(r).strip()]
        # Mechanically verify any claimed evidence files are contained & non-empty
        for ref in refs:
            try:
                p = self._resolve_contained(ref)
            except (SandboxPolicyError, ValueError) as exc:
                return self._tool_err(f"invalid evidence_ref {ref!r}: {exc}")
            if not p.is_file() or p.stat().st_size == 0:
                return self._tool_err(f"evidence_ref missing or empty: {ref!r}")

        if hyp is None:
            chk.add_hypothesis(
                Hypothesis(
                    id=hid,
                    statement=str(args.get("statement") or hid),
                    approach=str(args.get("approach") or ""),
                    sink=str(args.get("sink") or ""),
                    entry_point=str(args.get("entry_point") or ""),
                    status=status,
                    evidence_refs=refs,
                    next_step=str(args.get("summary") or ""),
                    branch_id=self.branch_id,
                )
            )
        else:
            if args.get("statement"):
                hyp.statement = str(args["statement"])
            if args.get("approach"):
                hyp.approach = str(args["approach"])
            if args.get("sink"):
                hyp.sink = str(args["sink"])
            if args.get("entry_point"):
                hyp.entry_point = str(args["entry_point"])
            chk.settle_hypothesis(
                hid,
                status=status,
                evidence_refs=refs,
                summary=str(args.get("summary") or ""),
            )
        chk.save(self.case_dir)

        tier_unlocked: Optional[str] = None
        unlock_raw = args.get("unlock_tier")
        if unlock_raw:
            try:
                target = BudgetTier(str(unlock_raw))
                self.budget_state = self.budget_scaler.unlock_tier(
                    self.budget_state,
                    target,
                    reachable_sink=bool(args.get("reachable_sink", False)),
                    has_hypothesis=bool(args.get("has_hypothesis", False)),
                    poc_confirmed=bool(args.get("poc_confirmed", False)),
                    evidence_refs=refs or (hyp.evidence_refs if hyp else ()),
                    reliable_poc=bool(args.get("reliable_poc", False)),
                    non_duplicate=bool(args.get("non_duplicate", False)),
                    cash_eligible=bool(args.get("cash_eligible", False)),
                )
                tier_unlocked = self.budget_state.tier.value
            except (ValueError, BudgetError) as exc:
                return self._tool_err(f"budget tier unlock denied: {exc}")

        self.watchdog.record_action(
            self.task_id,
            self.branch_id,
            "checklist_update",
            {"hypothesis_id": hid, "status": status},
            tier_unlocked or status,
            has_progress=True,
        )
        return self._tool_ok(
            {
                "hypothesis_id": hid,
                "status": status,
                "tier": self.budget_state.tier.value,
                "allocated_seconds": self.budget_state.allocated_seconds,
                "max_turns": self.budget_state.max_turns,
                "tier_unlocked": tier_unlocked,
            }
        )

    def _handle_fix_verify(self, args: Mapping[str, Any]) -> dict[str, Any]:
        fid = args.get("finding_id")
        if not isinstance(fid, str) or not fid.strip() or "/" in fid or "\\" in fid or ".." in fid:
            return self._tool_err(f"invalid finding_id: {fid!r}")
        try:
            fdir = self._resolve_contained(f"findings/{fid}")
        except (SandboxPolicyError, ValueError) as exc:
            return self._tool_err(str(exc))
        try:
            fix = fix_guard.verify_fix(fdir)
        except fix_guard.FixError as exc:
            return self._tool_err(f"fix_verify failed: {exc}")
        return self._tool_ok({"verified": True, "finding_id": fix["finding_id"], "pinned_ref": fix["pinned_ref"]})

    def _handle_submit_gate_check(self, args: Mapping[str, Any]) -> dict[str, Any]:
        if set(args) - {"finding_id"}:
            return self._tool_err("submit_gate_check only accepts finding_id")
        fid = args.get("finding_id")
        if not isinstance(fid, str) or not fid.strip() or "/" in fid or "\\" in fid or ".." in fid:
            return self._tool_err(f"invalid finding_id: {fid!r}")
        try:
            fdir = self._resolve_contained(f"findings/{fid}")
            fid_ok = contracts.check_pipeline(self.case_dir, fdir)
        except (SandboxPolicyError, ValueError, contracts.ContractDenied) as exc:
            return self._tool_err(f"submit_gate_check denied: {exc}")
        return self._tool_ok({"pipeline_ready": True, "finding_id": fid_ok, "submitted": False})

    def _handle_browser_job(self, args: Mapping[str, Any]) -> dict[str, Any]:
        url = args.get("url")
        action = str(args.get("action") or "inspect")
        if not isinstance(url, str) or not url.startswith("https://"):
            return self._tool_err("browser_job requires an https:// URL")
        try:
            scope = self._load_scope()
            scope_guard.authorize(scope, url)
        except (ValueError, TypeError) as exc:
            return self._tool_err(f"browser_job denied by scope_guard: {exc}")
        if self._browser_handler is None:
            return self._tool_err("browser_job denied: no scoped browser worker configured")
        res = self._browser_handler(url, action)
        return self._tool_ok(res)

    def dispatch_tool(self, name: str, arguments: Mapping[str, Any]) -> dict[str, Any]:
        if name not in _TOOL_NAMES:
            return self._tool_err(f"unknown or disallowed tool: {name!r}")
        if name == "sandbox_exec":
            return self._handle_sandbox_exec(arguments)
        if name == "scope_fetch":
            return self._handle_scope_fetch(arguments)
        if name == "checklist_update":
            return self._handle_checklist_update(arguments)
        if name == "fix_verify":
            return self._handle_fix_verify(arguments)
        if name == "submit_gate_check":
            return self._handle_submit_gate_check(arguments)
        if name == "browser_job":
            return self._handle_browser_job(arguments)
        return self._tool_err(f"unhandled tool: {name!r}")

    def handle_request(self, payload: Mapping[str, Any]) -> Optional[dict[str, Any]]:
        req_id = payload.get("id")
        method = payload.get("method")
        params = payload.get("params") or {}

        if method == "notifications/initialized":
            return None
        if not isinstance(method, str):
            return self._jsonrpc_error(req_id, -32600, "Invalid Request: missing method")

        if method == "ping":
            return self._jsonrpc_result(req_id, {})

        if method == "initialize":
            return self._jsonrpc_result(
                req_id,
                {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                },
            )

        if method == "tools/list":
            return self._jsonrpc_result(req_id, {"tools": TOOL_SCHEMAS})

        if method == "tools/call":
            if not isinstance(params, Mapping):
                return self._jsonrpc_error(req_id, -32602, "Invalid params")
            tool_name = params.get("name")
            tool_args = params.get("arguments") or {}
            if not isinstance(tool_name, str) or not isinstance(tool_args, Mapping):
                return self._jsonrpc_error(req_id, -32602, "Invalid tool call params")
            result = self.dispatch_tool(tool_name, tool_args)
            return self._jsonrpc_result(req_id, result)

        if req_id is None:
            return None
        return self._jsonrpc_error(req_id, -32601, f"Method not found: {method}")

    def handle_json_line(self, line: str) -> Optional[str]:
        stripped = line.strip()
        if not stripped:
            return None
        try:
            payload = json.loads(stripped)
        except ValueError as exc:
            return json.dumps(self._jsonrpc_error(None, -32700, f"Parse error: {exc}"))
        if not isinstance(payload, Mapping):
            return json.dumps(self._jsonrpc_error(None, -32600, "Invalid Request"))
        resp = self.handle_request(payload)
        if resp is None:
            return None
        return json.dumps(resp)

    def serve_stdio(self, stdin: Optional[TextIO] = None, stdout: Optional[TextIO] = None) -> int:
        in_stream = stdin or sys.stdin
        out_stream = stdout or sys.stdout
        for line in in_stream:
            reply = self.handle_json_line(line)
            if reply is not None:
                out_stream.write(reply + "\n")
                out_stream.flush()
        return 0

    def start_http(self, *, host: str = "127.0.0.1", port: int = 0) -> tuple[str, int]:
        """Start optional loopback-only JSON-RPC HTTP endpoint (refuses non-loopback)."""
        if host not in _LOOPBACK_HOSTS:
            raise ValueError(f"MCPServer HTTP refuses non-loopback bind host: {host!r}")
        server_ref = self

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return None

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length") or 0)
                if length <= 0 or length > 1_048_576:
                    self.send_response(400)
                    self.end_headers()
                    return
                body = self.rfile.read(length).decode("utf-8", "replace")
                reply = server_ref.handle_json_line(body) or ""
                data = reply.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self._http_server = ThreadingHTTPServer((host, port), _Handler)
        bound_host, bound_port = self._http_server.server_address[:2]
        self._http_thread = threading.Thread(target=self._http_server.serve_forever, daemon=True)
        self._http_thread.start()
        return str(bound_host), int(bound_port)

    def stop_http(self) -> None:
        if self._http_server is not None:
            self._http_server.shutdown()
            self._http_server.server_close()
            self._http_server = None
        if self._http_thread is not None:
            self._http_thread.join(timeout=2.0)
            self._http_thread = None


def mcp_stdio_descriptor(
    case_dir: Path | str,
    *,
    profile: str = "source_python",
    proxy_socket: Optional[Path | str] = None,
) -> dict[str, Any]:
    """Return a portable stdio MCP client entry pointing at this module."""
    args = [
        "-m",
        "bounty_hunter.harnesses.mcp_server",
        "--case-dir",
        str(Path(case_dir).resolve()),
        "--profile",
        profile,
    ]
    if proxy_socket is not None:
        args.extend(["--proxy-socket", str(Path(proxy_socket))])
    return {
        "command": sys.executable,
        "args": args,
    }


def _build_main_sandbox_spec(args: argparse.Namespace) -> Any:
    from bounty_hunter.sandboxes.base import SandboxSpec

    case_dir = Path(args.case_dir).resolve()
    raw_sock = (
        args.proxy_socket
        or os.environ.get("BOUNTY_SCOPE_PROXY_SOCKET")
        or os.environ.get(PROXY_SOCKET_ENV)
        or None
    )
    proxy_sock = Path(raw_sock) if isinstance(raw_sock, str) and raw_sock.strip() else None
    return SandboxSpec(
        task_id=args.task_id,
        profile_name=args.profile,
        workspace=case_dir if args.profile not in ("reviewer_ro", "submitter_ro") else None,
        case_dir=case_dir if args.profile in ("reviewer_ro", "submitter_ro") else None,
        review_dir=(case_dir / "review") if args.profile in ("reviewer_ro", "submitter_ro") else None,
        proxy_socket=proxy_sock,
    )


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Scoped JSON-RPC 2.0 MCP server for bounty-hunter.")
    parser.add_argument("--case-dir", required=True, help="Absolute path to the case directory")
    parser.add_argument("--profile", default="source_python", help="Sandbox profile name")
    parser.add_argument("--task-id", default="mcp-worker", help="Task ID")
    parser.add_argument("--proxy-socket", default=None, help="Optional AF_UNIX scope_proxy socket path")
    args = parser.parse_args(argv)

    from bounty_hunter.sandboxes.profiles import ProfiledBubblewrapSandbox

    case_dir = Path(args.case_dir).resolve()
    spec = _build_main_sandbox_spec(args)
    with ProfiledBubblewrapSandbox(spec) as sb:
        srv = MCPServer(case_dir=case_dir, sandbox=sb, task_id=args.task_id)
        return srv.serve_stdio()


if __name__ == "__main__":
    raise SystemExit(main())
