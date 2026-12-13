"""Comprehensive offline unit and loopback tests for bounty_hunter.security."""

from __future__ import annotations

import json
import os
import shutil
import socket
import stat
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

NOW = datetime(2026, 12, 13, 12, 0, 0, tzinfo=timezone.utc)


def _make_scope(
    *,
    platform: str | None = "hackerone",
    program_url: str = "https://hackerone.com/acme",
    policy_url: str = "https://hackerone.com/acme/policy_scopes",
    verified_at: datetime = NOW - timedelta(hours=1),
    ends_at: datetime | None = None,
    allow_active_testing: bool = True,
    in_scope: list[str] | None = None,
    out_of_scope: list[str] | None = None,
    eligible_http_assets: list[dict] | None = None,
    source_assets: list[dict] | None = None,
    required_headers: dict[str, str] | None = None,
    rate_limits: dict | str | None = None,
    cash_paying: bool = True,
    cash_bounty_verified: bool = True,
    policy_evidence: str = "Bounties range from $500 to $10,000 USD.",
    status: str = "active",
    platform_program_id: str | None = "prog-123",
    handle: str | None = None,
    program_key: str | None = None,
    notes: str = "Test scope",
) -> dict:
    doc: dict = {
        "status": status,
        "allow_active_testing": allow_active_testing,
        "program_name": "Acme Corp",
        "program_url": program_url,
        "policy_url": policy_url,
        "verified_at": verified_at.isoformat(),
        "in_scope": ["api.acme.test"] if in_scope is None else in_scope,
        "out_of_scope": [] if out_of_scope is None else out_of_scope,
        "rate_limits": {"requests_per_second": 2} if rate_limits is None else rate_limits,
        "notes": notes,
        "source_assets": [] if source_assets is None else source_assets,
        "cash_paying": cash_paying,
        "cash_bounty_verified": cash_bounty_verified,
        "policy_evidence": policy_evidence,
    }
    if eligible_http_assets is not None:
        doc["eligible_http_assets"] = eligible_http_assets
    elif allow_active_testing:
        doc["eligible_http_assets"] = [
            {
                "origin": "https://api.acme.test",
                "paths": ["/v1/"],
                "excluded_paths": ["/v1/admin/"],
                "bounty_eligible": True,
            }
        ]
    if platform is not None:
        doc["platform"] = platform
    if platform_program_id is not None:
        doc["platform_program_id"] = platform_program_id
    if required_headers is not None:
        doc["required_headers"] = required_headers
    if ends_at is not None:
        doc["ends_at"] = ends_at.isoformat()
    if handle is not None:
        doc["handle"] = handle
    if program_key is not None:
        doc["program_key"] = program_key
    return doc


class ScopeGuardTests(unittest.TestCase):
    def test_legacy_hackerone_platform_inferred_only_for_hackerone_host(self):
        from bounty_hunter.security import scope_guard

        h1_scope = _make_scope(
            platform=None,
            program_url="https://hackerone.com/acme",
            policy_url="https://hackerone.com/acme/policy",
        )
        self.assertEqual(scope_guard.infer_platform(h1_scope), "hackerone")
        self.assertEqual(scope_guard.program_key(h1_scope), "hackerone:acme")
        scope_guard.validate_scope(h1_scope)

        www_h1 = _make_scope(
            platform=None,
            program_url="https://www.hackerone.com/acme",
            policy_url="https://www.hackerone.com/acme/policy",
        )
        self.assertEqual(scope_guard.infer_platform(www_h1), "hackerone")

    def test_missing_platform_fails_closed_for_non_hackerone_url(self):
        from bounty_hunter.security import scope_guard

        non_h1 = _make_scope(
            platform=None,
            program_url="https://bugcrowd.com/engagements/acme",
            policy_url="https://bugcrowd.com/engagements/acme",
        )
        with self.assertRaises(ValueError):
            scope_guard.infer_platform(non_h1)
        with self.assertRaises(ValueError):
            scope_guard.validate_scope(non_h1)

        spoof_h1 = _make_scope(
            platform=None,
            program_url="https://hackerone.com.evil.test/acme",
            policy_url="https://hackerone.com/acme",
        )
        with self.assertRaises(ValueError):
            scope_guard.infer_platform(spoof_h1)

    def test_program_key_and_platform_program_id_validation(self):
        from bounty_hunter.security import scope_guard

        s = _make_scope(
            platform="intigriti",
            program_url="https://app.intigriti.com/programs/acme/app",
            policy_url="https://app.intigriti.com/programs/acme/app",
            handle="acme-app",
            program_key="intigriti:acme-app",
            platform_program_id="uuid-1234",
        )
        scope_guard.validate_scope(s)
        self.assertEqual(scope_guard.program_key(s), "intigriti:acme-app")

        bad_key = dict(s, program_key="hackerone:acme-app")
        with self.assertRaises(ValueError):
            scope_guard.validate_scope(bad_key)

        bad_pid = dict(s, platform_program_id=True)
        with self.assertRaises(ValueError):
            scope_guard.validate_scope(bad_pid)

    def test_ends_at_expiry_fails_closed(self):
        from bounty_hunter.security import scope_guard

        active_contest = _make_scope(
            platform="immunefi",
            program_url="https://immunefi.com/bounty/defi/",
            policy_url="https://immunefi.com/bounty/defi/",
            ends_at=NOW + timedelta(hours=6),
        )
        self.assertEqual(
            scope_guard.authorize(active_contest, "https://api.acme.test/v1/pool", now=NOW),
            "api.acme.test",
        )

        ended_contest = _make_scope(
            platform="immunefi",
            program_url="https://immunefi.com/bounty/defi/",
            policy_url="https://immunefi.com/bounty/defi/",
            ends_at=NOW - timedelta(seconds=1),
        )
        with self.assertRaises(ValueError):
            scope_guard.check_fresh(ended_contest, now=NOW)
        with self.assertRaises(ValueError):
            scope_guard.authorize(ended_contest, "https://api.acme.test/v1/pool", now=NOW)

    def test_scope_freshness_24h_and_future_refused(self):
        from bounty_hunter.security import scope_guard

        stale = _make_scope(verified_at=NOW - timedelta(hours=24, seconds=1))
        with self.assertRaises(ValueError):
            scope_guard.authorize(stale, "https://api.acme.test/v1/items", now=NOW)

        future = _make_scope(verified_at=NOW + timedelta(minutes=1))
        with self.assertRaises(ValueError):
            scope_guard.authorize(future, "https://api.acme.test/v1/items", now=NOW)

    def test_authorize_exact_prefix_excluded_path_and_methods(self):
        from bounty_hunter.security import scope_guard

        s = _make_scope(
            eligible_http_assets=[
                {
                    "origin": "https://api.acme.test",
                    "paths": ["/v1/"],
                    "excluded_paths": ["/v1/admin/"],
                    "bounty_eligible": True,
                    "methods": ["GET", "POST"],
                }
            ]
        )
        self.assertEqual(
            scope_guard.authorize(s, "https://api.acme.test/v1/users?id=1", now=NOW, method="POST"),
            "api.acme.test",
        )
        with self.assertRaises(ValueError):
            scope_guard.authorize(s, "https://api.acme.test/v1/users", now=NOW, method="DELETE")
        with self.assertRaises(ValueError):
            scope_guard.authorize(s, "https://api.acme.test/v10/users", now=NOW)
        with self.assertRaises(ValueError):
            scope_guard.authorize(s, "https://api.acme.test/v1/admin/reset", now=NOW)

    def test_authorize_chain_refuses_single_bad_hop(self):
        from bounty_hunter.security import scope_guard

        s = _make_scope()
        with self.assertRaises(ValueError):
            scope_guard.authorize_chain(
                s,
                ["https://api.acme.test/v1/a", "https://evil.test/steal"],
                now=NOW,
            )

    def test_source_hosts_supports_github_gitlab_codeberg_bitbucket(self):
        from bounty_hunter.security import scope_guard

        s = _make_scope(
            platform="huntr",
            program_url="https://huntr.com/bounties/123",
            policy_url="https://huntr.com/rules",
            allow_active_testing=False,
            in_scope=[],
            eligible_http_assets=[],
            source_assets=[
                {"url": "https://github.com/org/repo1", "ref": "v1.0.0", "bounty_eligible": True},
                {"url": "https://gitlab.com/org/repo2", "ref": "v2.0.0", "bounty_eligible": True},
                {"url": "https://codeberg.org/org/repo3", "ref": "v3.0.0", "bounty_eligible": True},
                {"url": "https://bitbucket.org/org/repo4", "ref": "v4.0.0", "bounty_eligible": True},
            ],
        )
        hosts = scope_guard.source_hosts(s)
        for expected in (
            "github.com",
            "api.github.com",
            "raw.githubusercontent.com",
            "gitlab.com",
            "codeberg.org",
            "bitbucket.org",
            "api.bitbucket.org",
            "proxy.golang.org",
            "huntr.com",
        ):
            self.assertIn(expected, hosts)

    def test_required_headers_injection_rejected_and_scope_hash_deterministic(self):
        from bounty_hunter.security import scope_guard

        bad = _make_scope(required_headers={"X-Test\r\nEvil": "1"})
        with self.assertRaises(ValueError):
            scope_guard.validate_scope(bad)

        s1 = _make_scope(required_headers={"X-Bug-Bounty": "Bugcrowd-me"})
        s2 = dict(reversed(list(s1.items())))
        self.assertEqual(scope_guard.scope_hash(s1), scope_guard.scope_hash(s2))

    def test_rate_limiter_enforces_interval(self):
        from bounty_hunter.security import scope_guard

        now_t = [100.0]
        sleeps: list[float] = []

        def sleep(dt: float) -> None:
            sleeps.append(dt)
            now_t[0] += dt

        limiter = scope_guard.RateLimiter(0.5, clock=lambda: now_t[0], sleep=sleep)
        self.assertEqual(limiter.wait("api.acme.test"), 0.0)
        waited = limiter.wait("api.acme.test")
        self.assertAlmostEqual(waited, 0.5)
        self.assertEqual(sleeps, [0.5])


class RegistryGuardTests(unittest.TestCase):
    def test_exact_host_get_head_ports_only(self):
        from bounty_hunter.security import registry_guard

        for host in (
            "pypi.org",
            "files.pythonhosted.org",
            "registry.npmjs.org",
            "rubygems.org",
            "proxy.golang.org",
            "crates.io",
            "repo.packagist.org",
            "repo1.maven.org",
        ):
            self.assertEqual(registry_guard.authorize_registry(host, "GET", 443), host)
            self.assertEqual(registry_guard.authorize_registry(host, "HEAD", 80), host)

        for bad_host in ("evil.pypi.org", "pypi.org.evil.test", "example.com"):
            with self.assertRaises(registry_guard.RegistryDenied):
                registry_guard.authorize_registry(bad_host, "GET", 443)

        with self.assertRaises(registry_guard.RegistryDenied):
            registry_guard.authorize_registry("pypi.org", "POST", 443)
        with self.assertRaises(registry_guard.RegistryDenied):
            registry_guard.authorize_registry("pypi.org", "CONNECT", 443)
        with self.assertRaises(registry_guard.RegistryDenied):
            registry_guard.authorize_registry("pypi.org", "GET", 8443)


class ActiveGrantTests(unittest.TestCase):
    def _grant_doc(self, *, program: str = "acme", platform: str | None = None, program_key: str | None = None, methods=None):
        doc: dict = {
            "program": program,
            "owner_approved": True,
            "policy_evidence": "Authorized testing on api.acme.test.",
            "granted_at": (NOW - timedelta(minutes=10)).isoformat(),
            "expires_at": (NOW + timedelta(hours=2)).isoformat(),
            "in_scope": ["api.acme.test"],
            "eligible_http_assets": [
                {
                    "origin": "https://api.acme.test",
                    "paths": ["/v1/"],
                    "excluded_paths": [],
                    "bounty_eligible": True,
                }
            ],
        }
        if methods is not None:
            doc["eligible_http_assets"][0]["methods"] = methods
        if platform is not None:
            doc["platform"] = platform
        if program_key is not None:
            doc["program_key"] = program_key
        return doc

    def test_cross_platform_isolation_and_hackerone_legacy_fallback(self):
        from bounty_hunter.security import active_grant

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            gdir = ws / "state" / "active-testing"
            gdir.mkdir(parents=True)
            # Legacy <handle>.json is ONLY valid for hackerone
            (gdir / "acme.json").write_text(json.dumps(self._grant_doc(program="acme")), encoding="utf-8")

            h1_grant = active_grant.load_grant("hackerone:acme", workspace=ws, now=NOW)
            self.assertEqual(h1_grant["program_key"], "hackerone:acme")

            # Must NOT leak to bugcrowd:acme!
            with self.assertRaises(active_grant.GrantError):
                active_grant.load_grant("bugcrowd:acme", workspace=ws, now=NOW)

            # Separate bugcrowd__acme.json stays isolated from intigriti:acme
            (gdir / "bugcrowd__acme.json").write_text(
                json.dumps(self._grant_doc(program="acme", platform="bugcrowd", program_key="bugcrowd:acme")),
                encoding="utf-8",
            )
            bc_grant = active_grant.load_grant("bugcrowd:acme", workspace=ws, now=NOW)
            self.assertEqual(bc_grant["platform"], "bugcrowd")
            self.assertEqual(bc_grant["program_key"], "bugcrowd:acme")

            with self.assertRaises(active_grant.GrantError):
                active_grant.load_grant("intigriti:acme", workspace=ws, now=NOW)

    def test_connect_disallowed_and_two_tier_narrowing(self):
        from bounty_hunter.security import active_grant

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            gdir = ws / "state" / "active-testing"
            gdir.mkdir(parents=True)
            (gdir / "bugcrowd__acme.json").write_text(
                json.dumps(self._grant_doc(program="acme", platform="bugcrowd", methods=["CONNECT"])),
                encoding="utf-8",
            )
            with self.assertRaises(active_grant.GrantError):
                active_grant.load_grant("bugcrowd:acme", workspace=ws, now=NOW)

            auth = {
                "owner_approved": True,
                "created_at": (NOW - timedelta(hours=1)).isoformat(),
                "expires_at": (NOW + timedelta(hours=24)).isoformat(),
                "max_grant_hours": 4,
                "max_requests_per_second": 0.5,
                "allowed_programs": ["intigriti:widget"],
                "default_methods": ["GET", "HEAD"],
            }
            (gdir / "AUTHORIZATION.json").write_text(json.dumps(auth), encoding="utf-8")
            handoff = {
                "selected": {
                    "platform": "intigriti",
                    "program": "widget",
                    "program_key": "intigriti:widget",
                    "cash_paying": True,
                    "bounty_eligible": True,
                    "active_testing_evidence": "In scope",
                    "in_scope_assets": [
                        {
                            "origin": "https://app.widget.test",
                            "paths": ["/api/"],
                            "methods": ["GET", "POST"],
                        }
                    ],
                }
            }
            # Widening beyond authorization ceiling fails closed (returns None in ensure_grant_for)
            self.assertIsNone(active_grant.ensure_grant_for("intigriti:widget", handoff, workspace=ws, now=NOW))

            # Narrowing to GET succeeds and writes intigriti__widget.json
            handoff["selected"]["in_scope_assets"][0]["methods"] = ["GET"]
            derived = active_grant.ensure_grant_for("intigriti:widget", handoff, workspace=ws, now=NOW)
            self.assertIsNotNone(derived)
            self.assertTrue((gdir / "intigriti__widget.json").is_file())
            self.assertEqual(derived["eligible_http_assets"][0]["methods"], ["GET"])


class ScopeProxyAndClientTests(unittest.TestCase):
    def _pair_connect(self, received: list[bytes], response: bytes):
        def connect(addr, timeout=None):
            a, b = socket.socketpair()
            def serve_fake():
                try:
                    b.settimeout(2.0)
                    chunks = []
                    while True:
                        try:
                            data = b.recv(4096)
                        except socket.timeout:
                            break
                        if not data:
                            break
                        chunks.append(data)
                        # Stop reading once we have full headers (+ small body if any)
                        joined = b"".join(chunks)
                        if b"\r\n\r\n" in joined:
                            head_part, _, body_part = joined.partition(b"\r\n\r\n")
                            cl = 0
                            for ln in head_part.split(b"\r\n")[1:]:
                                if ln.lower().startswith(b"content-length:"):
                                    cl = int(ln.split(b":", 1)[1].strip())
                            if len(body_part) >= cl:
                                break
                    received.append(b"".join(chunks))
                    b.sendall(response)
                finally:
                    b.close()

            threading.Thread(target=serve_fake, daemon=True).start()
            return a

        return connect

    def test_unix_socket_0600_refuses_non_socket_and_audits(self):
        from bounty_hunter.security import scope_proxy

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            regular = tdir / "not_a_socket.sock"
            regular.write_text("hi", encoding="utf-8")
            proxy = scope_proxy.ScopeProxy(_make_scope(), now=NOW)
            with self.assertRaises(RuntimeError):
                scope_proxy.serve(str(regular), proxy)

            audit_path = tdir / "audit.jsonl"
            sock_path = tdir / "proxy.sock"
            with audit_path.open("a", encoding="utf-8") as audit_fh:
                proxy2 = scope_proxy.ScopeProxy(_make_scope(), now=NOW, audit=audit_fh)
                server = scope_proxy.serve(str(sock_path), proxy2)
                try:
                    mode = stat.S_IMODE(os.lstat(sock_path).st_mode)
                    self.assertEqual(mode, 0o600)
                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as cli:
                        cli.connect(str(sock_path))
                        cli.sendall(b"CONNECT evil.test:443 HTTP/1.1\r\nHost: evil.test\r\n\r\n")
                        resp = cli.recv(4096)
                    self.assertTrue(resp.startswith(b"HTTP/1.1 403"))
                finally:
                    server.shutdown()
                    server.server_close()
            lines = [json.loads(ln) for ln in audit_path.read_text(encoding="utf-8").splitlines() if ln]
            self.assertTrue(any(entry["decision"] == "deny" for entry in lines))

    def test_relay_body_once_blocks_request_smuggling(self):
        from bounty_hunter.security import scope_proxy

        received: list[bytes] = []
        scope = _make_scope(
            eligible_http_assets=[
                {
                    "origin": "https://api.acme.test",
                    "paths": ["/v1/"],
                    "excluded_paths": [],
                    "bounty_eligible": True,
                    "methods": ["GET", "POST"],
                }
            ]
        )
        # Verify _relay_body_once forwards strictly Content-Length bytes and drops smuggled tail
        c_sock, s_cli = socket.socketpair()
        u_sock, u_srv = socket.socketpair()
        try:
            smuggled = b"POST /v1/a HTTP/1.1\r\nHost: api.acme.test\r\nContent-Length: 5\r\n\r\nHELLO" + \
                       b"POST /v1/admin/nuke HTTP/1.1\r\nHost: api.acme.test\r\n\r\n"
            c_sock.sendall(smuggled)
            c_sock.shutdown(socket.SHUT_WR)
            head, leftover = scope_proxy._read_head_and_leftover(s_cli)
            u_sock.sendall(head)
            scope_proxy._relay_body_once(head, s_cli, u_sock, leftover=leftover)
            u_sock.shutdown(socket.SHUT_WR)
            forwarded = b""
            while True:
                chunk = u_srv.recv(4096)
                if not chunk:
                    break
                forwarded += chunk
            self.assertIn(b"HELLO", forwarded)
            self.assertNotIn(b"nuke", forwarded)
        finally:
            for s in (c_sock, s_cli, u_sock, u_srv):
                s.close()

        # Also reject CL+TE ambiguity on the wire
        with tempfile.TemporaryDirectory() as tmp:
            sock_path = Path(tmp) / "p.sock"
            proxy = scope_proxy.ScopeProxy(
                scope,
                now=NOW,
                connect=self._pair_connect(received, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"),
            )
            server = scope_proxy.serve(str(sock_path), proxy)
            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as cli:
                    cli.connect(str(sock_path))
                    cli.sendall(
                        b"POST http://api.acme.test/v1/x HTTP/1.1\r\n"
                        b"Host: api.acme.test\r\n"
                        b"Content-Length: 5\r\n"
                        b"Transfer-Encoding: chunked\r\n\r\nHELLO"
                    )
                    resp = cli.recv(4096)
                self.assertTrue(resp.startswith(b"HTTP/1.1 403"))
                self.assertEqual(received, [])
            finally:
                server.shutdown()
                server.server_close()

    def test_dynamic_directory_hosts_preserved_across_hot_reload(self):
        from bounty_hunter.security import scope_proxy

        with tempfile.TemporaryDirectory() as tmp:
            scope_file = Path(tmp) / "scope.json"
            s1 = _make_scope(
                platform="intigriti",
                program_url="https://app.intigriti.com/programs/acme/app",
                policy_url="https://app.intigriti.com/programs/acme/app",
                allow_active_testing=False,
                in_scope=[],
                eligible_http_assets=[],
                notes="v1",
            )
            scope_file.write_text(json.dumps(s1), encoding="utf-8")
            proxy = scope_proxy.ScopeProxy(
                s1,
                now=NOW,
                directory_hosts=("api.intigriti.com", "api.yeswehack.com"),
                watch=scope_file,
            )
            self.assertEqual(proxy.authorize_request("https://api.intigriti.com/programs", "GET"), "api.intigriti.com")
            self.assertEqual(proxy.authorize_request("https://api.yeswehack.com/programs", "GET"), "api.yeswehack.com")
            with self.assertRaises(scope_proxy.ProxyDenied):
                proxy.authorize_request("https://hackerone.com/directory", "GET")

            # Hot-reload scope.json and ensure dynamic directory_hosts were NOT wiped
            s2 = dict(s1, notes="v2")
            time.sleep(0.02)
            scope_file.write_text(json.dumps(s2), encoding="utf-8")
            os.utime(scope_file, ns=(time.time_ns() + 10_000_000, time.time_ns() + 10_000_000))
            self.assertEqual(proxy.authorize_request("https://api.yeswehack.com/programs", "GET"), "api.yeswehack.com")
            self.assertEqual(proxy.scope["notes"], "v2")

    def test_pinned_repo_lock_all_forges_and_host_auth_and_safe_harbor_headers(self):
        from bounty_hunter.security import scope_proxy

        scope = _make_scope(
            platform="huntr",
            program_url="https://huntr.com/bounties/1",
            policy_url="https://huntr.com/rules",
            allow_active_testing=False,
            in_scope=[],
            eligible_http_assets=[],
            source_assets=[
                {"url": "https://github.com/acme/widget", "ref": "v1.0", "bounty_eligible": True},
                {"url": "https://gitlab.com/acme/gl-app", "ref": "v2.0", "bounty_eligible": True},
                {"url": "https://codeberg.org/acme/cb-app", "ref": "v3.0", "bounty_eligible": True},
                {"url": "https://bitbucket.org/acme/bb-app", "ref": "v4.0", "bounty_eligible": True},
            ],
        )
        proxy = scope_proxy.ScopeProxy(
            scope,
            now=NOW,
            directory_hosts=tuple(scope_proxy._directory_hosts(scope, None) or ()),
        )
        # Pinned repos allowed
        self.assertEqual(proxy.authorize_request("https://raw.githubusercontent.com/acme/widget/main/a.py", "GET"), "raw.githubusercontent.com")
        self.assertEqual(proxy.authorize_request("https://gitlab.com/acme/gl-app/-/raw/main/a.py", "GET"), "gitlab.com")
        self.assertEqual(proxy.authorize_request("https://codeberg.org/acme/cb-app/raw/branch/main/a.py", "GET"), "codeberg.org")
        self.assertEqual(proxy.authorize_request("https://api.bitbucket.org/2.0/repositories/acme/bb-app/src", "GET"), "api.bitbucket.org")
        # Git smart-HTTP upload-pack allowed, receive-pack denied
        self.assertEqual(proxy.authorize_request("https://github.com/acme/widget.git/git-upload-pack", "POST"), "github.com")
        with self.assertRaises(scope_proxy.ProxyDenied):
            proxy.authorize_request("https://github.com/acme/widget.git/git-receive-pack", "POST")
        # Public search exemptions allowed
        self.assertEqual(proxy.authorize_request("https://api.github.com/search/issues?q=widget", "GET"), "api.github.com")
        self.assertEqual(proxy.authorize_request("https://gitlab.com/api/v4/search?scope=issues&search=gl-app", "GET"), "gitlab.com")
        self.assertEqual(proxy.authorize_request("https://codeberg.org/api/v1/repos/search?q=cb-app", "GET"), "codeberg.org")
        # Unrelated repos and prefix-bypass denied
        for bad_url in (
            "https://raw.githubusercontent.com/other/secret/main/a.py",
            "https://github.com/acme/widget-evil/blob/main/a.py",
            "https://gitlab.com/other/secret/-/raw/main/a.py",
            "https://codeberg.org/other/secret/raw/branch/main/a.py",
            "https://api.bitbucket.org/2.0/repositories/other/secret/src",
        ):
            with self.assertRaises(scope_proxy.ProxyDenied):
                proxy.authorize_request(bad_url, "GET")

        # Host-side header & auth injection
        with tempfile.TemporaryDirectory() as tmp:
            gh_tok = Path(tmp) / "gh"
            gl_tok = Path(tmp) / "gl"
            gh_tok.write_text("ghp_secret_test\n", encoding="utf-8")
            gl_tok.write_text("glpat_secret_test\n", encoding="utf-8")
            auth_map = {
                "api.github.com": ("BOUNTY_GITHUB_TOKEN_FILE", str(gh_tok), "Authorization", "Bearer "),
                "gitlab.com": ("BOUNTY_GITLAB_TOKEN_FILE", str(gl_tok), "PRIVATE-TOKEN", ""),
            }
            raw_head = b"GET /search/code HTTP/1.1\r\nHost: api.github.com\r\n\r\n"
            injected_gh = scope_proxy._with_host_auth(raw_head, "api.github.com", host_auth_map=auth_map)
            self.assertIn(b"Authorization: Bearer ghp_secret_test\r\n", injected_gh)
            # Never leaks to unrelated host
            self.assertEqual(scope_proxy._with_host_auth(raw_head, "api.acme.test", host_auth_map=auth_map), raw_head)
            injected_gl = scope_proxy._with_host_auth(b"GET /api/v4/projects HTTP/1.1\r\nHost: gitlab.com\r\n\r\n", "gitlab.com", host_auth_map=auth_map)
            self.assertIn(b"PRIVATE-TOKEN: glpat_secret_test\r\n", injected_gl)

        active_scope = _make_scope(required_headers={"X-Bug-Bounty": "Bugcrowd-researcher"})
        in_scope_head = scope_proxy._with_scope_headers(b"GET /v1/ HTTP/1.1\r\nHost: api.acme.test\r\n\r\n", active_scope, "api.acme.test")
        self.assertIn(b"X-Bug-Bounty: Bugcrowd-researcher\r\n", in_scope_head)
        out_head = scope_proxy._with_scope_headers(b"GET / HTTP/1.1\r\nHost: other.test\r\n\r\n", active_scope, "other.test")
        self.assertNotIn(b"X-Bug-Bounty", out_head)

    def test_scope_client_env_dechunk_connect_and_loopback_relay(self):
        from bounty_hunter.security import scope_client, scope_proxy

        # _dechunk decodes chunked body and leaves plain body untouched
        self.assertEqual(scope_client._dechunk(b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"), b"hello world")
        self.assertEqual(scope_client._dechunk(b'{"ok":true}'), b'{"ok":true}')

        with tempfile.TemporaryDirectory() as tmp:
            sock_path = Path(tmp) / "proxy.sock"
            # Path-restricted asset (/v1/) must refuse CONNECT because CONNECT hides the path
            restricted_scope = _make_scope()
            restricted_proxy = scope_proxy.ScopeProxy(restricted_scope, now=NOW)
            with self.assertRaises(scope_proxy.ProxyDenied):
                restricted_proxy.authorize_connect("api.acme.test:443")

            scope = _make_scope(
                eligible_http_assets=[
                    {
                        "origin": "https://api.acme.test",
                        "paths": ["/"],
                        "excluded_paths": [],
                        "bounty_eligible": True,
                    }
                ]
            )

            # Test connect_tunnel + loopback relay + Denied on out-of-scope
            received: list[bytes] = []
            proxy = scope_proxy.ScopeProxy(
                scope,
                now=NOW,
                connect=self._pair_connect(received, b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npong"),
            )
            server = scope_proxy.serve(str(sock_path), proxy)
            old_bounty = os.environ.get("BOUNTY_SCOPE_PROXY_SOCKET")
            old_hermes = os.environ.get("HERMES_SCOPE_PROXY_SOCKET")
            try:
                os.environ.pop("BOUNTY_SCOPE_PROXY_SOCKET", None)
                os.environ["HERMES_SCOPE_PROXY_SOCKET"] = str(sock_path)
                self.assertEqual(scope_client.socket_path(), str(sock_path))

                os.environ["BOUNTY_SCOPE_PROXY_SOCKET"] = str(sock_path)
                tun = scope_client.connect_tunnel("api.acme.test", 443)
                tun.sendall(b"PING / HTTP/1.1\r\nHost: api.acme.test\r\n\r\n")
                self.assertIn(b"pong", tun.recv(4096))
                tun.close()

                with self.assertRaises(scope_client.Denied):
                    scope_client.connect_tunnel("evil.test", 443)

                with scope_client.LoopbackRelay() as relay:
                    host, port = relay.address
                    with socket.create_connection((host, port), timeout=2.0) as cli:
                        cli.sendall(b"CONNECT evil.test:443 HTTP/1.1\r\nHost: evil.test\r\n\r\n")
                        resp = cli.recv(4096)
                    self.assertTrue(resp.startswith(b"HTTP/1.1 403"))
            finally:
                if old_bounty is None:
                    os.environ.pop("BOUNTY_SCOPE_PROXY_SOCKET", None)
                else:
                    os.environ["BOUNTY_SCOPE_PROXY_SOCKET"] = old_bounty
                if old_hermes is None:
                    os.environ.pop("HERMES_SCOPE_PROXY_SOCKET", None)
                else:
                    os.environ["HERMES_SCOPE_PROXY_SOCKET"] = old_hermes
                server.shutdown()
                server.server_close()


class FixGuardTests(unittest.TestCase):
    def _write_valid_fix_packet(self, finding_dir: Path) -> None:
        finding_dir.mkdir(parents=True, exist_ok=True)
        (finding_dir / "fix.patch").write_text(
            "--- a/src/auth.py\n+++ b/src/auth.py\n@@ -1,3 +1,4 @@\n-return True\n+return user.is_admin\n",
            encoding="utf-8",
        )
        test_dir = finding_dir / "fix-test"
        test_dir.mkdir(exist_ok=True)
        (test_dir / "test_auth_fix.py").write_text("assert True\n", encoding="utf-8")
        fix_doc = {
            "finding_id": finding_dir.name,
            "pinned_ref": "v1.2.3",
            "files_changed": ["src/auth.py"],
            "rationale": "Enforce explicit admin role check before returning authorization.",
            "before": {"exit_code": 1, "output": "AssertionError: bypass allowed"},
            "after": {"exit_code": 0, "output": "1 passed"},
            "test_command": "pytest fix-test/test_auth_fix.py",
        }
        (finding_dir / "fix.json").write_text(json.dumps(fix_doc), encoding="utf-8")

    def test_verify_fix_before_after_and_fail_closed_checks(self):
        from bounty_hunter.security import fix_guard

        with tempfile.TemporaryDirectory() as tmp:
            fdir = Path(tmp) / "f-1"
            self._write_valid_fix_packet(fdir)
            ok, msg = fix_guard.verify_or_explain(fdir)
            self.assertTrue(ok, msg)

            # before.exit_code == 0 must fail (test didn't fail unfixed)
            fix_doc = json.loads((fdir / "fix.json").read_text(encoding="utf-8"))
            bad_before = dict(fix_doc, before={"exit_code": 0, "output": "ok"})
            (fdir / "fix.json").write_text(json.dumps(bad_before), encoding="utf-8")
            with self.assertRaises(fix_guard.FixError):
                fix_guard.verify_fix(fdir)

            # after.exit_code != 0 must fail
            bad_after = dict(fix_doc, after={"exit_code": 1, "output": "fail"})
            (fdir / "fix.json").write_text(json.dumps(bad_after), encoding="utf-8")
            with self.assertRaises(fix_guard.FixError):
                fix_guard.verify_fix(fdir)

            # Moving ref like 'main' must fail
            bad_ref = dict(fix_doc, pinned_ref="main")
            (fdir / "fix.json").write_text(json.dumps(bad_ref), encoding="utf-8")
            with self.assertRaises(fix_guard.FixError):
                fix_guard.verify_fix(fdir)

            # Path traversal in files_changed must fail
            bad_file = dict(fix_doc, files_changed=["../src/auth.py"])
            (fdir / "fix.json").write_text(json.dumps(bad_file), encoding="utf-8")
            with self.assertRaises(fix_guard.FixError):
                fix_guard.verify_fix(fdir)

    def test_fixability_supports_all_eight_languages(self):
        from bounty_hunter.security import fix_guard

        self.assertTrue(fix_guard.is_generated("dist/bundle.min.js"))
        self.assertFalse(fix_guard.is_generated("contracts/Vault.sol"))

        result = fix_guard.assess_fixability(
            [
                "app.py",
                "index.ts",
                "main.go",
                "server.rb",
                "src/lib.rs",
                "contracts/Vault.sol",
                "src/Controller.php",
                "src/Main.java",
            ]
        )
        self.assertEqual(
            set(result["languages"]),
            {"python", "node", "go", "ruby", "rust", "solidity", "php", "java"},
        )
        self.assertEqual(result["score"], 1.0)
        self.assertIn("fixable:", fix_guard.fixability_note(result))

        penalized = fix_guard.assess_fixability(
            ["contracts/Vault.sol"],
            available_toolchains={"python", "node"},
        )
        self.assertEqual(penalized["unbuildable"], ["solidity"])
        self.assertLess(penalized["score"], 0.5)


class ContractsTests(unittest.TestCase):
    def _build_full_case(self, root: Path, *, scope_overrides: dict | None = None):
        case_id = "case-bugcrowd-1"
        case_dir = root / case_id
        finding_id = "finding-01"
        finding_dir = case_dir / "findings" / finding_id
        evidence_dir = finding_dir / "evidence"
        evidence_dir.mkdir(parents=True)

        scope = _make_scope(
            platform="bugcrowd",
            program_url="https://bugcrowd.com/engagements/acme",
            policy_url="https://bugcrowd.com/engagements/acme",
            program_key="bugcrowd:acme",
            handle="acme",
            **(scope_overrides or {}),
        )
        (case_dir / "scope.json").write_text(json.dumps(scope), encoding="utf-8")
        (evidence_dir / "poc.txt").write_text("HTTP/1.1 200 OK\nleaked=1\n", encoding="utf-8")
        (finding_dir / "report.md").write_text("# Finding Report\nDetailed impact.\n", encoding="utf-8")
        (finding_dir / "reproduction.md").write_text("# Repro\n1. Run curl.\n", encoding="utf-8")
        finding = {
            "id": finding_id,
            "title": "IDOR in /v1/users",
            "asset": "https://api.acme.test/v1/users?id=2",
            "scope_entry": "api.acme.test",
            "summary": "Unauthenticated access to user records.",
            "confirmed_impact": "Reads arbitrary user emails.",
            "bounty_eligible": True,
            "reproduction_steps": ["Send GET /v1/users?id=2"],
            "duplicate_check": {
                "status": "completed",
                "queries": ["acme /v1/users idor"],
                "sources": "bugcrowd+osv",
                "results": "0 duplicates found",
            },
            "evidence": ["evidence/poc.txt"],
        }
        (finding_dir / "finding.json").write_text(json.dumps(finding), encoding="utf-8")
        review = {
            "case_id": case_id,
            "finding_id": finding_id,
            "verdict": "pass",
            "decision": "pass",
            "reviewer": "bounty-reviewer",
            "reviewer_family": "anthropic",
            "researcher_family": "openai",
            "independent": True,
            "independent_reproduction": True,
            "scope_confirmed": True,
            "duplicate_check_confirmed": True,
            "evidence_confirmed": True,
            "notes": "Independently reproduced against pinned target.",
            "reviewed_at": (NOW - timedelta(minutes=30)).isoformat(),
        }
        (finding_dir / "review.json").write_text(json.dumps(review), encoding="utf-8")
        (case_dir / "verdict.md").write_text("VERDICT: CONFIRMED\n", encoding="utf-8")
        time.sleep(0.01)
        (case_dir / "review.md").write_text("## DECISION: PASS\nVerified.\n", encoding="utf-8")
        time.sleep(0.01)
        (case_dir / "second-opinion.md").write_text(
            "# Second opinion\n"
            "## gpt-6.2-sol (openai)\nReproducible.\nSECOND OPINION: CONCUR\n\n"
            "## gemini-3-flash (google)\nIn scope.\nSECOND OPINION: CONCUR\n",
            encoding="utf-8",
        )
        return case_id, case_dir, finding_dir, scope, review

    def test_scout_handoff_v2_platform_neutral_and_fail_closed(self):
        from bounty_hunter.security import contracts

        with tempfile.TemporaryDirectory() as tmp:
            case_dir = Path(tmp) / "scout-1"
            case_dir.mkdir()
            scope = _make_scope(
                platform="yeswehack",
                program_url="https://yeswehack.com/programs/acme",
                policy_url="https://yeswehack.com/programs/acme",
                allow_active_testing=False,
                in_scope=[],
                eligible_http_assets=[],
                source_assets=[{"url": "https://github.com/acme/app", "ref": "v1", "bounty_eligible": True}],
            )
            (case_dir / "scope.json").write_text(json.dumps(scope), encoding="utf-8")
            handoff = {
                "idempotency_key": "scout:scout-1",
                "selected": {
                    "platform": "yeswehack",
                    "program": "acme",
                    "program_key": "yeswehack:acme",
                    "url": "https://yeswehack.com/programs/acme",
                    "cash_paying": True,
                    "bounty_eligible": True,
                },
            }
            (case_dir / "handoff.json").write_text(json.dumps(handoff), encoding="utf-8")
            out = contracts.verify_scout_handoff(case_dir, "scout-1")
            self.assertEqual(out["selected"]["program_key"], "yeswehack:acme")

            # Missing platform on non-HackerOne URL must fail closed
            bad = json.loads(json.dumps(handoff))
            del bad["selected"]["platform"]
            del bad["selected"]["program_key"]
            (case_dir / "handoff.json").write_text(json.dumps(bad), encoding="utf-8")
            with self.assertRaises(contracts.ContractDenied):
                contracts.verify_scout_handoff(case_dir, "scout-1")

    def test_review_family_and_second_opinion_distinct_family_gates(self):
        from bounty_hunter.security import contracts

        with tempfile.TemporaryDirectory() as tmp:
            case_id, case_dir, finding_dir, scope, review = self._build_full_case(Path(tmp))

            # Same family between researcher and reviewer must fail
            same_family = dict(review, reviewer_family="openai", researcher_family="openai")
            with self.assertRaises(contracts.ContractDenied):
                contracts.check_review(same_family, case_id, "bounty", now=NOW, researcher_family="openai")

            # Second opinion with only 1 distinct family (2 models from openai) must fail
            (case_dir / "second-opinion.md").write_text(
                "## gpt-6.2-sol (openai)\nSECOND OPINION: CONCUR\n"
                "## gpt-5-mini (openai)\nSECOND OPINION: CONCUR\n",
                encoding="utf-8",
            )
            with self.assertRaises(contracts.ContractDenied):
                contracts.check_second_opinion(case_dir, reviewer_family="anthropic")

            # Second opinion overlapping reviewer_family ("anthropic") leaves only 1 non-reviewer family -> fail
            (case_dir / "second-opinion.md").write_text(
                "## claude-sonnet-5-5 (anthropic)\nSECOND OPINION: CONCUR\n"
                "## gpt-6.2-sol (openai)\nSECOND OPINION: CONCUR\n",
                encoding="utf-8",
            )
            with self.assertRaises(contracts.ContractDenied):
                contracts.check_second_opinion(case_dir, reviewer_family="anthropic")

            # Dissent must fail even with >=2 families
            (case_dir / "second-opinion.md").write_text(
                "## gpt-6.2-sol (openai)\nSECOND OPINION: CONCUR\n"
                "## gemini-3-flash (google)\nSECOND OPINION: DISSENT\n",
                encoding="utf-8",
            )
            with self.assertRaises(contracts.ContractDenied):
                contracts.check_second_opinion(case_dir, reviewer_family="anthropic")

    def test_submit_gate_scope_hash_binding_and_approval_consumption(self):
        from bounty_hunter.security import contracts, scope_guard

        with tempfile.TemporaryDirectory() as tmp:
            case_id, case_dir, finding_dir, scope, review = self._build_full_case(Path(tmp))
            sh = scope_guard.scope_hash(scope)
            approval = {
                "approver": "owner",
                "case_id": case_id,
                "finding_id": finding_dir.name,
                "action": "submit-public-report",
                "approved": True,
                "approval_id": "appr-001",
                "consumed": False,
                "scope_hash": sh,
                "approved_at": (NOW - timedelta(minutes=15)).isoformat(),
            }
            fid, aid = contracts.submit_gate(
                case_dir,
                finding_dir,
                review,
                approval,
                case_id,
                "bounty",
                now=NOW,
            )
            self.assertEqual((fid, aid), (finding_dir.name, "appr-001"))

            # Consuming approval blocks reuse
            contracts.consume_approval(approval, now=NOW)
            with self.assertRaises(contracts.ContractDenied):
                contracts.submit_gate(case_dir, finding_dir, review, approval, case_id, "bounty", now=NOW)

            # Changing scope invalidates scope_hash binding
            fresh_approval = dict(approval, consumed=False)
            modified_scope = dict(scope, notes="Changed payout rule")
            (case_dir / "scope.json").write_text(json.dumps(modified_scope), encoding="utf-8")
            with self.assertRaises(contracts.ContractDenied):
                contracts.submit_gate(case_dir, finding_dir, review, fresh_approval, case_id, "bounty", now=NOW)

    def test_pipeline_guard_attempt_marker_and_board_handoff(self):
        from bounty_hunter.security import board_store, contracts

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            case_id, case_dir, finding_dir, scope, review = self._build_full_case(root)
            (finding_dir / "submission.json").write_text(
                json.dumps({"status": "draft", "attempted_at": NOW.isoformat()}),
                encoding="utf-8",
            )
            with self.assertRaises(contracts.ContractDenied):
                contracts.check_pipeline(case_dir, finding_dir, now=NOW)

            # Isolated board lineage verification
            kanban_home = root / "kanban-home"
            old_home = os.environ.get("HERMES_KANBAN_HOME")
            os.environ["HERMES_KANBAN_HOME"] = str(kanban_home)
            try:
                board_store.create_board("bug-bounty")
                conn = contracts.open_board("bug-bounty")
                try:
                    ws_path = str(root / case_id)
                    scout_id = board_store.create_task(
                        conn,
                        title="Scout",
                        assignee="bounty-scout",
                        workspace_kind="dir",
                        workspace_path=ws_path,
                        idempotency_key=f"scout:{case_id}",
                    )
                    res_id = board_store.create_task(
                        conn,
                        title="Research",
                        assignee="bounty",
                        workspace_kind="dir",
                        workspace_path=ws_path,
                        idempotency_key=f"researcher:{case_id}",
                    )
                    rev_id = board_store.create_task(
                        conn,
                        title="Review",
                        assignee="bounty-reviewer",
                        workspace_kind="dir",
                        workspace_path=ws_path,
                        idempotency_key=f"reviewer:{case_id}",
                    )
                    board_store.link_tasks(conn, scout_id, res_id)
                    board_store.link_tasks(conn, res_id, rev_id)
                    board_store.complete_task(conn, scout_id)
                    board_store.complete_task(conn, res_id)
                    board_store.complete_task(conn, rev_id)
                    found = contracts.check_handoff(conn, case_id, "bounty", root=root)
                    self.assertEqual(set(found.keys()), {"scout", "researcher", "reviewer"})
                finally:
                    conn.close()
            finally:
                if old_home is None:
                    os.environ.pop("HERMES_KANBAN_HOME", None)
                else:
                    os.environ["HERMES_KANBAN_HOME"] = old_home


class ProxyManagerTests(unittest.TestCase):
    def test_96_byte_af_unix_path_shortening_for_proxy_and_cdp(self):
        from bounty_hunter.security import proxy_manager

        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "state"
            long_case = "research-" + ("very-long-program-handle-" * 6)
            proxy_sock = proxy_manager.socket_for(long_case, state_dir=state)
            cdp_sock = proxy_manager.cdp_socket_for(long_case, state_dir=state)

            self.assertLessEqual(len(str(proxy_sock).encode("utf-8")), 96)
            self.assertLessEqual(len(str(cdp_sock).encode("utf-8")), 96)
            self.assertEqual(proxy_sock.name, "proxy.sock")
            self.assertEqual(cdp_sock.name, "cdp.sock")
            # Deterministic across repeated calls
            self.assertEqual(proxy_sock, proxy_manager.socket_for(long_case, state_dir=state))
            self.assertEqual(cdp_sock, proxy_manager.cdp_socket_for(long_case, state_dir=state))
            # Different long cases don't collide
            other_sock = proxy_manager.socket_for(long_case + "-b", state_dir=state)
            self.assertNotEqual(proxy_sock, other_sock)

    def test_proxy_lifecycle_exclusive_dir_and_dynamic_scout_hosts(self):
        from bounty_hunter.security import proxy_manager, scope_client

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            case_dir = ws / "cases" / "research-intigriti-1"
            case_dir.mkdir(parents=True)
            scope = _make_scope(
                platform="intigriti",
                program_url="https://app.intigriti.com/programs/acme/app",
                policy_url="https://app.intigriti.com/programs/acme/app",
                allow_active_testing=False,
                in_scope=[],
                eligible_http_assets=[],
                verified_at=datetime.now(timezone.utc) - timedelta(minutes=5),
            )
            scope_file = case_dir / "researcher-scope.json"
            scope_file.write_text(json.dumps(scope), encoding="utf-8")

            # Stray file in socket dir must be cleaned before spawn
            sock = proxy_manager.socket_for(case_dir.name, state_dir=ws / "state" / "researcher-proxies")
            sock.parent.mkdir(parents=True, exist_ok=True)
            stray = sock.parent / "stray.txt"
            stray.write_text("junk", encoding="utf-8")

            # Empty directory_hosts on ensure_scout_proxy fails closed
            ok_empty, _ = proxy_manager.ensure_scout_proxy(case_dir, directory_hosts=[], scope_path=scope_file)
            self.assertFalse(ok_empty)

            ok, msg = proxy_manager.ensure_scout_proxy(
                case_dir,
                directory_hosts=["api.intigriti.com", "api.yeswehack.com"],
                scope_path=scope_file,
            )
            self.assertTrue(ok, msg)
            try:
                self.assertFalse(stray.exists())
                healthy, hmsg = proxy_manager.health_check(case_dir)
                self.assertTrue(healthy, hmsg)

                # Adding a stray file violates exclusive socket dir invariant
                stray.write_text("intruder", encoding="utf-8")
                healthy2, _ = proxy_manager.health_check(case_dir)
                self.assertFalse(healthy2)
                stray.unlink()

                # Out-of-allowlist host (hackerone.com) is denied when only intigriti/yeswehack enabled
                old_env = os.environ.get("BOUNTY_SCOPE_PROXY_SOCKET")
                os.environ["BOUNTY_SCOPE_PROXY_SOCKET"] = str(sock)
                try:
                    with self.assertRaises(scope_client.Denied):
                        scope_client.get("https://hackerone.com/directory")
                finally:
                    if old_env is None:
                        os.environ.pop("BOUNTY_SCOPE_PROXY_SOCKET", None)
                    else:
                        os.environ["BOUNTY_SCOPE_PROXY_SOCKET"] = old_env
            finally:
                stopped_ok, stop_msg = proxy_manager.stop_proxy(case_dir)
                self.assertTrue(stopped_ok, stop_msg)

            # Stale pidfile reaping
            orphan_dir = ws / "cases" / "research-orphan"
            orphan_dir.mkdir(parents=True)
            state = ws / "state" / "researcher-proxies"
            pidfile = proxy_manager.pidfile_for("research-orphan", state_dir=state)
            pidfile.parent.mkdir(parents=True, exist_ok=True)
            pidfile.write_text("999999", encoding="utf-8")
            reaped = proxy_manager.reap_stale_proxies(keep=set(), workspace=ws)
            self.assertIn("research-orphan", reaped)
            self.assertFalse(pidfile.exists())


class VerifierRegressionTests(unittest.TestCase):
    def test_directory_path_traversal_and_double_encoding_denied(self):
        from bounty_hunter.security import scope_proxy

        scope = _make_scope(
            platform="huntr",
            program_url="https://huntr.com/bounties/1",
            policy_url="https://huntr.com/rules",
            allow_active_testing=False,
            in_scope=[],
            eligible_http_assets=[],
            source_assets=[
                {"url": "https://github.com/acme/widget", "ref": "v1.0", "bounty_eligible": True},
                {"url": "https://gitlab.com/acme/gl-app", "ref": "v2.0", "bounty_eligible": True},
            ],
        )
        proxy = scope_proxy.ScopeProxy(
            scope,
            now=NOW,
            directory_hosts=tuple(scope_proxy._directory_hosts(scope, None) or ()),
        )
        # Valid GitLab %2F encoded project path must still work
        self.assertEqual(
            proxy.authorize_request("https://gitlab.com/api/v4/projects/acme%2Fgl-app/issues", "GET"),
            "gitlab.com",
        )
        # Path traversal and encoded traversal must fail closed
        for bad_url in (
            "https://api.github.com/repos/acme/widget/../../other-org/private/contents/.env",
            "https://api.github.com/repos/acme/widget/%2e%2e/other/contents/.env",
            "https://api.github.com/repos/acme/widget/%252e%252e/other/contents/.env",
            "https://gitlab.com/api/v4/projects/acme%2Fgl-app/../../other/issues",
            "https://raw.githubusercontent.com/acme/widget/main//etc/passwd",
        ):
            with self.assertRaises(scope_proxy.ProxyDenied, msg=bad_url):
                proxy.authorize_request(bad_url, "GET")

    def test_connect_refused_when_root_asset_has_excluded_paths(self):
        from bounty_hunter.security import scope_proxy

        scope = _make_scope(
            eligible_http_assets=[
                {
                    "origin": "https://api.acme.test",
                    "paths": ["/"],
                    "excluded_paths": ["/admin/"],
                    "bounty_eligible": True,
                }
            ]
        )
        proxy = scope_proxy.ScopeProxy(scope, now=NOW)
        with self.assertRaises(scope_proxy.ProxyDenied):
            proxy.authorize_connect("api.acme.test:443")

    def test_empty_method_fails_closed_in_scope_guard_authorize(self):
        from bounty_hunter.security import scope_guard

        s = _make_scope()
        for bad_method in ("", "   ", None):
            with self.assertRaises(ValueError):
                scope_guard.authorize(s, "https://api.acme.test/v1/x", now=NOW, method=bad_method)  # type: ignore[arg-type]

    def test_scope_client_fetch_header_validation_and_loopback_bad_port_and_abs_uri(self):
        from bounty_hunter.security import scope_client, scope_proxy

        with self.assertRaises(ValueError):
            scope_client.fetch("https://api.acme.test/v1/x", headers={"X-Bad": "a\r\nb"})

        with tempfile.TemporaryDirectory() as tmp:
            sock_path = Path(tmp) / "proxy.sock"
            scope = _make_scope(
                platform="intigriti",
                program_url="https://app.intigriti.com/programs/acme/app",
                policy_url="https://app.intigriti.com/programs/acme/app",
                allow_active_testing=False,
                in_scope=[],
                eligible_http_assets=[],
            )
            proxy = scope_proxy.ScopeProxy(
                scope,
                now=NOW,
                directory_hosts=("api.intigriti.com",),
            )
            server = scope_proxy.serve(str(sock_path), proxy)
            old_bounty = os.environ.get("BOUNTY_SCOPE_PROXY_SOCKET")
            os.environ["BOUNTY_SCOPE_PROXY_SOCKET"] = str(sock_path)
            try:
                with scope_client.LoopbackRelay() as relay:
                    host, port = relay.address
                    # Non-digit port in CONNECT must fail closed with 403
                    with socket.create_connection((host, port), timeout=2.0) as cli:
                        cli.sendall(b"CONNECT api.acme.test:badport HTTP/1.1\r\nHost: api.acme.test\r\n\r\n")
                        resp = cli.recv(4096)
                    self.assertTrue(resp.startswith(b"HTTP/1.1 403"), resp)

                    # Plain absolute-URI request forwards to proxy socket (which denies non-allowed host with 403)
                    with socket.create_connection((host, port), timeout=2.0) as cli:
                        cli.sendall(b"GET https://evil.test/steal HTTP/1.1\r\nHost: evil.test\r\n\r\n")
                        resp2 = cli.recv(4096)
                    self.assertTrue(resp2.startswith(b"HTTP/1.1 403"), resp2)
            finally:
                if old_bounty is None:
                    os.environ.pop("BOUNTY_SCOPE_PROXY_SOCKET", None)
                else:
                    os.environ["BOUNTY_SCOPE_PROXY_SOCKET"] = old_bounty
                server.shutdown()
                server.server_close()

    def test_contracts_distinct_family_default_dissent_paren_and_newer_finding_review(self):
        from bounty_hunter.security import contracts, scope_guard

        with tempfile.TemporaryDirectory() as tmp:
            ct = ContractsTests()
            case_id, case_dir, finding_dir, scope, review = ct._build_full_case(Path(tmp))
            approval = {
                "approver": "owner",
                "case_id": case_id,
                "finding_id": finding_dir.name,
                "action": "submit-public-report",
                "approved": True,
                "approval_id": "appr-002",
                "consumed": False,
                "scope_hash": scope_guard.scope_hash(scope),
                "approved_at": (NOW - timedelta(minutes=10)).isoformat(),
            }

            # Missing researcher_family/reviewer_family must fail closed by default
            no_fam_review = dict(review)
            del no_fam_review["researcher_family"]
            del no_fam_review["reviewer_family"]
            with self.assertRaises(contracts.ContractDenied):
                contracts.submit_gate(case_dir, finding_dir, no_fam_review, approval, case_id, "bounty", now=NOW)

            # Dissent whose reasoning starts with '(' must NOT be treated as unavailable
            (case_dir / "second-opinion.md").write_text(
                "## gpt-6.2-sol (openai)\n(Note: verified)\nSECOND OPINION: CONCUR\n\n"
                "## gemini-3-flash (google)\n(Note: out of scope)\nSECOND OPINION: DISSENT\n",
                encoding="utf-8",
            )
            with self.assertRaises(contracts.ContractDenied):
                contracts.check_second_opinion(case_dir, finding_dir=finding_dir, reviewer_family="anthropic")

            # Newer review.json in finding_dir must NOT be masked by older review.md in case_dir
            (case_dir / "second-opinion.md").write_text(
                "## gpt-6.2-sol (openai)\nSECOND OPINION: CONCUR\n\n"
                "## gemini-3-flash (google)\nSECOND OPINION: CONCUR\n",
                encoding="utf-8",
            )
            time.sleep(0.02)
            # Touch finding_dir/review.json to be newer than case_dir/second-opinion.md
            future_ns = time.time_ns() + 50_000_000
            os.utime(finding_dir / "review.json", ns=(future_ns, future_ns))
            with self.assertRaises(contracts.ContractDenied):
                contracts.check_second_opinion(case_dir, finding_dir=finding_dir, reviewer_family="anthropic")

    def test_contracts_check_handoff_catches_retry_fork_cards(self):
        from bounty_hunter.security import board_store, contracts

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            case_id = "case-fork-1"
            kanban_home = root / "kanban-home"
            old_home = os.environ.get("HERMES_KANBAN_HOME")
            os.environ["HERMES_KANBAN_HOME"] = str(kanban_home)
            try:
                board_store.create_board("bug-bounty")
                conn = contracts.open_board("bug-bounty")
                try:
                    ws_path = str(root / case_id)
                    s_id = board_store.create_task(
                        conn, title="Scout", assignee="bounty-scout",
                        workspace_kind="dir", workspace_path=ws_path,
                        idempotency_key=f"scout:{case_id}",
                    )
                    r_id = board_store.create_task(
                        conn, title="Research", assignee="bounty",
                        workspace_kind="dir", workspace_path=ws_path,
                        idempotency_key=f"researcher:{case_id}",
                    )
                    # Retry-forked researcher card sharing same workspace
                    board_store.create_task(
                        conn, title="Research Retry", assignee="bounty",
                        workspace_kind="dir", workspace_path=ws_path,
                        idempotency_key=f"researcher:{case_id}-retry",
                    )
                    v_id = board_store.create_task(
                        conn, title="Review", assignee="bounty-reviewer",
                        workspace_kind="dir", workspace_path=ws_path,
                        idempotency_key=f"reviewer:{case_id}",
                    )
                    board_store.link_tasks(conn, s_id, r_id)
                    board_store.link_tasks(conn, r_id, v_id)
                    board_store.complete_task(conn, s_id)
                    board_store.complete_task(conn, r_id)
                    board_store.complete_task(conn, v_id)
                    with self.assertRaises(contracts.ContractDenied):
                        contracts.check_handoff(conn, case_id, "bounty", root=root)
                finally:
                    conn.close()
            finally:
                if old_home is None:
                    os.environ.pop("HERMES_KANBAN_HOME", None)
                else:
                    os.environ["HERMES_KANBAN_HOME"] = old_home


if __name__ == "__main__":
    unittest.main()
