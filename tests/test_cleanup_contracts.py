"""Read commands and database upgrades on disposable workspaces."""

import json
import sqlite3
from contextlib import closing
from datetime import datetime, timezone

import pytest

from bounty_hunter.cli import main
from bounty_hunter.core.checklist import _map_status
from bounty_hunter.core.config import load_workspace_config
from bounty_hunter.core.config_io import _stdlib_yaml_load
from bounty_hunter.core.migrations import migrate, v001, v002, v003
from bounty_hunter.core.models import CostEntry
from bounty_hunter.core.store import Store, StoreBindingError
from bounty_hunter.llm.cost_tracker import CostTracker


def legacy_db(path):
    path.parent.mkdir(exist_ok=True)
    with closing(sqlite3.connect(path)) as db:
        v001.upgrade(db, v001.CORE_SCHEMA_SQL)
        v002.upgrade(db)
        v003.upgrade(db)
        db.execute("PRAGMA user_version = 3")
        db.execute("""INSERT INTO programs(program_key, platform, handle, name, program_url, policy_url,
                      submission_state, updated_at, detail_json) VALUES ('p','x','x','x','','','closed','','{}')""")
        db.execute("INSERT INTO cases VALUES ('c','p','ws','hash','closed',0,'{}','','')")
        db.execute("""INSERT INTO cost_ledger VALUES (
            'old','c','task','role','provider','model','family',3,7,0,0.5,0,'2025-01-02T00:59:59.999999+01:00')""")
        db.commit()


def test_cost_upgrade_preserves_history_and_unassigned_usage(tmp_path):
    db = tmp_path / "pipeline.db"
    legacy_db(db)
    day = datetime(2025, 1, 1, tzinfo=timezone.utc)
    with closing(Store(db)) as store:
        assert store.get_daily_tokens(day) == 10
        assert store.get_case_spend("c") == 0.5
        store.record_cost(CostEntry("new", "", "task", "role", "provider", "model", "family",
                                    input_tokens=1, output_tokens=2, cost_usd=0.25, created_at=day))
        with pytest.raises(sqlite3.IntegrityError):
            store.record_cost(CostEntry("bad", "missing", "task", "role", "p", "m", "f"))
    with closing(Store(db)) as reopened:
        tracker = CostTracker(store=reopened)
        assert tracker.get_daily_tokens(day) == 13
        assert tracker.get_daily_spend(day) == 0.75
        assert tracker.get_case_spend("c") == 0.5
        assert reopened.conn.execute("PRAGMA foreign_key_check").fetchall() == []


@pytest.mark.parametrize("change", [
    "CREATE INDEX extension ON cost_ledger(model)",
    "CREATE TABLE extension (ref TEXT REFERENCES cost_ledger(entry_id))",
    "ALTER TABLE cost_ledger ADD COLUMN annotation TEXT",
])
def test_ledger_upgrade_rolls_back_custom_layout(tmp_path, change):
    path = tmp_path / "pipeline.db"
    legacy_db(path)
    with closing(sqlite3.connect(path)) as db:
        db.execute(change)
        db.commit()
        before = list(db.iterdump())
        with pytest.raises(StoreBindingError):
            migrate(db)
        assert list(db.iterdump()) == before
        assert db.execute("PRAGMA user_version").fetchone()[0] == 3


@pytest.mark.parametrize("command", ["status", "diff", "board"])
def test_cli_reads_never_initialize_or_migrate(tmp_path, command, capsys):
    ws = tmp_path / "workspace"
    args = [command, "--json", "--workspace", str(ws)]
    assert main(args) == 0
    assert not ws.exists()
    capsys.readouterr()
    ws.mkdir()
    db = ws / "state" / "pipeline.db"
    legacy_db(db)
    before = db.read_bytes()
    assert main(args) == 1
    assert json.loads(capsys.readouterr().out) == {"error": "preview_unavailable"}
    assert db.read_bytes() == before
    assert list(db.parent.iterdir()) == [db]


def test_yaml_list_rejects_conflicting_keys():
    with pytest.raises(ValueError, match="duplicate"):
        _stdlib_yaml_load("items:\n  - enabled: false\n    'enabled': true")
    assert _stdlib_yaml_load("items:\n  - enabled: false\n    metadata:\n      safe: true") == {
        "items": [{"enabled": False, "metadata": {"safe": True}}]
    }


def test_disabled_fallback_does_not_read_another_workspace(tmp_path):
    repo = tmp_path / "other"
    (repo / "config").mkdir(parents=True)
    (repo / "config" / "routing.yaml").write_text("other: true")
    workspace = tmp_path / "workspace"
    assert load_workspace_config(workspace, repo_root=repo).routing == {"other": True}
    assert not load_workspace_config(workspace, repo_root=repo, allow_example_fallback=False).routing


def test_settled_checklist_value_round_trips():
    settled = _map_status("won't pursue")
    assert settled == "won_t_pursue"
    assert _map_status(settled) == settled


def test_board_path_never_removes_the_process_pin(tmp_path, monkeypatch):
    import os
    from bounty_hunter.security import board_store

    monkeypatch.setenv("HERMES_KANBAN_HOME", str(tmp_path))
    monkeypatch.setenv("HERMES_KANBAN_DB", "unrelated.db")
    original = board_store.board_dir

    def check_pin(board):
        assert os.environ["HERMES_KANBAN_DB"] == "unrelated.db"
        return original(board)

    monkeypatch.setattr(board_store, "board_dir", check_pin)
    assert board_store.dedicated_db_path() == tmp_path / "kanban/boards/bug-bounty/kanban.db"


def test_dependency_cycle_check_is_in_the_write_transaction(tmp_path, monkeypatch):
    from bounty_hunter.security import board_store

    original = board_store._reachable

    def checked(conn, *args):
        assert conn.in_transaction
        return original(conn, *args)

    monkeypatch.setattr(board_store, "_reachable", checked)
    with closing(board_store.connect(tmp_path / "board.db")) as db:
        first, second = [board_store.create_task(db, title=name) for name in ("a", "b")]
        board_store.link_tasks(db, first, second)
        with pytest.raises(ValueError, match="cycle"):
            board_store.link_tasks(db, second, first)
        assert db.execute("SELECT COUNT(*) FROM task_links").fetchone()[0] == 1


def test_invalid_review_shapes_and_conflicting_opinions_are_denied(tmp_path):
    from bounty_hunter.security import contracts

    (tmp_path / "review.json").write_text('[{"decision": "pass"}]')
    result, reason = contracts.read_review_verdict(tmp_path)
    assert result is None and "JSON object" in reason
    assert contracts.second_opinion_verdict("SECOND OPINION:") == "DISSENT"
    assert contracts.second_opinion_verdict("SECOND OPINION: CONCUR\nSECOND OPINION: DISSENT") == "DISSENT"


def test_peer_close_still_disposes_reader_and_writer():
    import asyncio
    from unittest.mock import AsyncMock, Mock
    from bounty_hunter.browser.cdp import CDPClient

    async def exercise():
        writer = Mock(drain=AsyncMock(), wait_closed=AsyncMock())
        client = CDPClient(asyncio.StreamReader(), writer, initial_buffer=b"\x88\x00")
        client._start_reader()
        await asyncio.wait_for(client._reader_task, 1)
        await client.close()
        await client.close()
        writer.close.assert_called_once()
        writer.wait_closed.assert_awaited_once()

    asyncio.run(exercise())


def test_provider_failures_stay_local_and_do_not_print_diagnostics(monkeypatch):
    from unittest.mock import MagicMock
    from bounty_hunter.platforms import base, direct_vendor

    httpx = pytest.importorskip("httpx")
    client = MagicMock()
    client.return_value.__enter__.return_value.request.side_effect = httpx.ConnectError("private detail")
    monkeypatch.setattr(httpx, "Client", client)
    with pytest.raises(base.PlatformError) as error:
        base.default_http_fetch("https://example.test/")
    assert "private detail" not in str(error.value)
    if direct_vendor._yaml is not None:
        with pytest.raises(ValueError, match="invalid YAML"):
            direct_vendor.parse_spec_text("example: [")
