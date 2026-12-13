"""Wave 0 standalone verification tests for bwrap, board_store, and CLI."""

from __future__ import annotations

import ast
import shutil
import tempfile
import unittest
from pathlib import Path

from bounty_hunter import cli
from bounty_hunter.sandboxes import bwrap
from bounty_hunter.security import board_store

WORKSPACE = Path(__file__).resolve().parents[1]


class Wave0StandaloneTests(unittest.TestCase):
    def test_bwrap_and_board_store_have_zero_hermes_imports(self):
        for rel in (
            "src/bounty_hunter/sandboxes/bwrap.py",
            "src/bounty_hunter/security/board_store.py",
        ):
            tree = ast.parse((WORKSPACE / rel).read_text(encoding="utf-8"))
            imported: list[str] = []
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imported.extend(alias.name for alias in node.names)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    imported.append(node.module)
            for mod in imported:
                self.assertFalse(
                    mod.startswith(("hermes", "agent.", "tools.", "terminal_backends")),
                    f"{rel} must not import Hermes module {mod!r}",
                )

    def test_pythonsafepath_and_readonly_helpers_in_real_bwrap(self):
        with tempfile.TemporaryDirectory(prefix="bwrap-w0-") as tmp:
            root = Path(tmp).resolve()
            state = root / "state"
            helpers = root / "helpers"
            helpers.mkdir()
            (helpers / "helper.py").write_text("VALUE = 42\n", encoding="utf-8")

            provider = bwrap.BubblewrapProvider(
                state_root=state,
                protected_paths=(root / "protected",),
                helpers_dir=helpers,
            )
            env = provider.create_environment(cwd="/workspace", timeout=30, task_id="w0-helpers")
            try:
                res = env.execute(
                    "echo safe=$PYTHONSAFEPATH; "
                    "cat /sandbox/helpers/helper.py; "
                    "touch /sandbox/helpers/ro_probe 2>/dev/null && echo WRITABLE || echo READONLY"
                )
                self.assertEqual(res["returncode"], 0, res["output"])
                self.assertIn("safe=1", res["output"])
                self.assertIn("VALUE = 42", res["output"])
                self.assertIn("READONLY", res["output"])
            finally:
                env.cleanup()

    def test_helpers_dir_overlapping_protected_path_is_refused(self):
        with tempfile.TemporaryDirectory(prefix="bwrap-w0-prot-") as tmp:
            root = Path(tmp).resolve()
            prot = root / "secret"
            prot.mkdir()
            provider = bwrap.BubblewrapProvider(
                state_root=root / "state",
                protected_paths=(prot,),
                helpers_dir=prot,
            )
            with self.assertRaises(bwrap.SandboxPolicyError):
                provider.create_environment(cwd="/workspace", timeout=10, task_id="w0-prot")

    def test_board_store_round_trip_and_binding(self):
        with tempfile.TemporaryDirectory(prefix="board-w0-") as tmp:
            home = Path(tmp) / "home"
            import os
            saved = os.environ.get("HERMES_KANBAN_HOME")
            os.environ["HERMES_KANBAN_HOME"] = str(home)
            try:
                board_store.create_board("bug-bounty")
                conn = board_store.connect(board="bug-bounty")
                try:
                    self.assertEqual(
                        board_store.check_bound(conn, "bug-bounty"),
                        board_store.dedicated_db_path("bug-bounty"),
                    )
                    t1 = board_store.create_task(conn, title="scout", assignee="bounty-scout")
                    t2 = board_store.create_task(conn, title="scout", assignee="bounty-scout", idempotency_key="scout:c1")
                    t3 = board_store.create_task(conn, title="scout", assignee="bounty-scout", idempotency_key="scout:c1")
                    self.assertNotEqual(t1, t2)
                    self.assertEqual(t2, t3)
                finally:
                    conn.close()
            finally:
                if saved is None:
                    os.environ.pop("HERMES_KANBAN_HOME", None)
                else:
                    os.environ["HERMES_KANBAN_HOME"] = saved

    def test_cli_help_and_version_parser(self):
        parser = cli.build_parser()
        self.assertEqual(parser.prog, "bounty-hunter")

    def test_host_cwd_file_symlink_is_ignored_fail_closed(self):
        with tempfile.TemporaryDirectory(prefix="bwrap-cwd-sym-") as tmp:
            root = Path(tmp).resolve()
            secret = root / "host_secret.txt"
            secret.write_text("/etc/passwd\n", encoding="utf-8")

            class _FakeEnv(bwrap.StandaloneBaseEnvironment):
                def _run_bash(self, cmd_string, *, login=False, timeout=120, stdin_data=None):
                    raise NotImplementedError

                def cleanup(self) -> None:
                    return None

            env = _FakeEnv(cwd="/workspace", timeout=10, persist_env=True)
            env.host_tmp = root / "tmp"
            env.host_tmp.mkdir()
            cwd_link = env.host_tmp / f".bh_cwd.{env._session_token}"
            cwd_link.symlink_to(secret)
            env._run_bash = lambda *a, **kw: None  # type: ignore[assignment]
            env._wait_for_process = lambda *a, **kw: {"returncode": 0, "output": ""}  # type: ignore[assignment]
            env.execute("true")
            self.assertEqual(env.cwd, "/workspace")


if __name__ == "__main__":
    unittest.main()
