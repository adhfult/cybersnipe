"""Dependency-free smoke tests for scheduler-facing maintenance on desktop operating systems."""

from contextlib import closing, redirect_stdout
import io
import os
import time
import json
from pathlib import Path
import sqlite3
import sys
from tempfile import TemporaryDirectory
import unittest

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from bounty_hunter import maintenance
from bounty_hunter.core.migrations import SCHEMA_VERSION, migrate


class PortableMaintenance(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.workspace = self.root / "private workspace #1"
        self.workspace.mkdir()
        self.live = self.workspace / "state" / "pipeline.db"
        self.backup = self.root / "private copy #1.db"

    def invoke(self, expected, *args):
        output = io.StringIO()
        with redirect_stdout(output):
            code = maintenance.main([str(x) for x in args] + ["--json"])
        self.assertEqual(code, expected)
        text = output.getvalue()
        self.assertNotIn("private", text)
        self.assertNotIn("synthetic-payload", text)
        result = json.loads(text)
        self.assertEqual(result["schema_version"], 1)
        self.assertEqual(result["operation"], args[0])
        return result

    def checkup(self, expected):
        return self.invoke(expected, "checkup", "--workspace", self.workspace, "--backup", self.backup,
                           "--max-age-hours", 24)

    def test_empty_workspace_is_not_recoverable(self):
        report = self.invoke(0, "status", "--workspace", self.workspace)
        self.assertEqual(report["configuration"]["providers"]["declared"], 0)
        self.assertTrue(report["healthy"])
        check = self.checkup(1)
        self.assertFalse(check["healthy"])
        self.assertEqual(check["recovery"]["state"], "source_not_current")
        self.assertFalse(list(self.workspace.iterdir()))

    def test_restore_from_backup(self):
        self.live.parent.mkdir()
        with closing(sqlite3.connect(self.live)) as conn:
            migrate(conn)
            conn.execute("INSERT INTO notifications_outbox(event_id,kind,fingerprint,payload_json,created_at) "
                         "VALUES ('event','sample','value','synthetic-payload','2026-01-01T00:00:00Z')")
            conn.commit()
        missing = self.checkup(1)
        self.assertEqual(missing["recovery"]["state"], "invalid_or_unavailable")
        self.invoke(0, "backup", self.live, self.backup)
        before = self.backup.read_bytes(), self.live.read_bytes()
        duplicate = self.invoke(1, "backup", self.live, self.backup)
        self.assertEqual(duplicate["error"], "destination_exists")
        for _ in range(2):
            report = self.checkup(0)
            self.assertTrue(report["healthy"])
            self.assertEqual(report["database"]["notifications"]["pending"], 1)
            self.assertEqual(report["recovery"]["version"], SCHEMA_VERSION)
            self.assertEqual(report["recovery"]["state"], "verified")
        self.assertEqual(before, (self.backup.read_bytes(), self.live.read_bytes()))
        self.assertEqual(set(self.root.iterdir()), {self.workspace, self.backup, Path(str(self.backup) + ".manifest.json")})
        self.assertEqual(set(self.live.parent.iterdir()), {self.live, self.live.with_name("backup-identity")})

    def test_recovery_rejects_stale_future_corrupt_and_live_copies(self):
        self.live.parent.mkdir()
        with closing(sqlite3.connect(self.live)) as conn:
            migrate(conn)
        self.invoke(0, "backup", self.live, self.backup)
        original = self.live.read_bytes()
        for age, expected in [(48, "stale"), (-2, "future_timestamp")]:
            with self.subTest(hours=age):
                timestamp = time.time() - age * 3600
                os.utime(self.backup, (timestamp, timestamp))
                self.assertEqual(self.checkup(1)["recovery"]["state"], expected)
        self.backup.write_bytes(b"synthetic-payload")
        self.assertEqual(self.checkup(1)["recovery"]["state"], "invalid_or_unavailable")
        result = self.invoke(1, "checkup", "--workspace", self.workspace,
                             "--backup", self.live, "--max-age-hours", 24)
        self.assertEqual(result["recovery"]["state"], "same_as_live")
        self.assertEqual(self.live.read_bytes(), original)

    def test_schema_upgrade_and_backup_quarantine(self):
        from bounty_hunter.core.migrations import v001, v002
        from bounty_hunter.core.recovery import on_hold
        self.live.parent.mkdir()
        with closing(sqlite3.connect(self.live)) as conn:
            v001.upgrade(conn, v001.CORE_SCHEMA_SQL)
            v002.upgrade(conn)
            conn.execute("PRAGMA user_version=2")
            conn.commit()
        before = self.live.read_bytes()
        status = self.invoke(1, "status", "--workspace", self.workspace)
        self.assertEqual(status["database"]["state"], "upgrade_required")
        self.assertEqual(self.live.read_bytes(), before)
        with closing(sqlite3.connect(self.live)) as conn:
            migrate(conn)
            self.assertEqual(conn.execute("PRAGMA user_version").fetchone()[0], SCHEMA_VERSION)
            self.assertFalse(on_hold(conn))
        self.invoke(0, "backup", self.live, self.backup)
        with closing(sqlite3.connect(self.backup)) as conn:
            self.assertTrue(on_hold(conn))
        self.assertEqual(self.checkup(0)["recovery"]["state"], "verified")

    def test_dashboard_blocks_unauthenticated_reads_and_redacts_export(self):
        from base64 import b64encode
        from http.client import HTTPConnection
        import secrets
        from threading import Thread
        from bounty_hunter.dashboard import make_server

        password = secrets.token_urlsafe(32)
        auth = "Basic " + b64encode(("maintenance:" + password).encode()).decode()
        with make_server(self.workspace, 0, None, password) as server:
            worker = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            worker.start()
            try:
                for route, headers, expected in [
                    ("/", {}, 401),
                    ("/diagnostics.json", {}, 401),
                    ("/", {"Authorization": auth, "Host": "external.invalid"}, 403),
                    ("/?theme=light", {"Authorization": auth}, 200),
                    ("/diagnostics.json", {"Authorization": auth}, 200),
                ]:
                    with self.subTest(route=route, status=expected):
                        with closing(HTTPConnection(*server.server_address, timeout=5)) as client:
                            client.request("GET", route, headers=headers)
                            response = client.getresponse()
                            body = response.read().decode()
                            self.assertEqual(response.status, expected)
                            self.assertEqual(response.getheader("Cache-Control"), "no-store")
                            self.assertFalse(password in body or auth in body or self.workspace.name in body)
                            if expected == 200 and route.endswith(".json"):
                                report = json.loads(body)
                                self.assertNotIn("security", report)
                                self.assertNotIn("controls", report["configuration"])
            finally:
                server.shutdown()
                worker.join(timeout=5)
                self.assertFalse(worker.is_alive())

    def test_runtime_report_needs_no_workspace(self):
        report = self.invoke(0, "doctor")
        self.assertEqual(report["sqlite"], sqlite3.sqlite_version)
        self.assertIsInstance(report["native_scheduling"], bool)
        self.assertFalse(list(self.workspace.iterdir()))

    def test_loopback_dashboard_starts_without_integrations(self):
        import secrets
        from bounty_hunter.dashboard import make_server
        with make_server(self.workspace, 0, None, secrets.token_urlsafe(32)) as server:
            self.assertEqual(server.server_address[0], "127.0.0.1")
            self.assertIn(b".metric", server.assets["/dashboard.css"][0])
        self.assertFalse(list(self.workspace.iterdir()))

    def test_invalid_configuration_hides_values(self):
        folder = self.workspace / "config"
        folder.mkdir()
        (folder / "pipeline.json").write_text('{"private":', encoding="utf-8")
        report = self.invoke(1, "status", "--workspace", self.workspace)
        self.assertFalse(report["healthy"])
        self.assertEqual(report["configuration"]["failures"], 1)


if __name__ == "__main__":
    print(f"Platform {sys.platform}, Python {sys.version.split()[0]}, SQLite {sqlite3.sqlite_version}")
    unittest.main()
