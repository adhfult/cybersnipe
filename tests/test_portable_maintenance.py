"""Dependency-free smoke tests for scheduler-facing maintenance on desktop operating systems."""

from contextlib import closing, redirect_stdout
import io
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
        self.assertEqual(set(self.root.iterdir()), {self.workspace, self.backup})
        self.assertEqual(list(self.live.parent.iterdir()), [self.live])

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
